import AppKit

/// Native AppKit settings window for editing `[advanced]` tuning knobs and `[node].expose_sinks`.
/// All bounds and security invariants are validated by Rust via `ab_pool_save` (0600 atomic TOML).
@MainActor
public final class AdvancedSettingsWindowController: NSWindowController {
    private var pool: PoolConfigModel
    private let onSaved: (PoolConfigModel) -> Void

    private let frameCountPopup = NSPopUpButton()
    private let targetLatencyField = NSTextField()
    private let ringCapacityPopup = NSPopUpButton()
    private let driftModePopup = NSPopUpButton()
    private let maxDriftPpmField = NSTextField()
    private let contentionPopup = NSPopUpButton()
    private let clockSkewField = NSTextField()
    private let exposeSinksField = NSTextField()
    private let errorLabel = NSTextField(labelWithString: "")

    private static let frameCounts: [UInt16] = [128, 256, 288]
    private static let ringCapacities: [Int] = [1024, 2048, 4096, 8192, 16384, 32768]
    private static let driftModes: [(String, String)] = [("auto", "Auto (PI Resampler)"), ("off", "Off")]
    private static let contentionPolicies: [(String, String)] = [
        ("mix", "Mix"),
        ("reject-busy", "Reject Busy"),
        ("last-sender-wins", "Last Sender Wins"),
    ]

    public init(pool: PoolConfigModel, onSaved: @escaping (PoolConfigModel) -> Void) {
        self.pool = pool
        self.onSaved = onSaved

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 370),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = "AudioBridge Advanced Settings"
        window.isReleasedWhenClosed = false
        super.init(window: window)
        buildUI()
        populateFields(from: pool)
        window.center()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) not supported")
    }

    public func reload(pool: PoolConfigModel) {
        self.pool = pool
        populateFields(from: pool)
        errorLabel.stringValue = ""
    }

    private func buildUI() {
        guard let contentView = window?.contentView else { return }

        let grid = NSGridView(numberOfColumns: 2, rows: 0)
        grid.translatesAutoresizingMaskIntoConstraints = false
        grid.rowSpacing = 10
        grid.columnSpacing = 12
        grid.column(at: 0).xPlacement = .trailing
        grid.column(at: 1).xPlacement = .fill

        for fc in Self.frameCounts {
            frameCountPopup.addItem(withTitle: "\(fc) frames")
        }
        for rc in Self.ringCapacities {
            ringCapacityPopup.addItem(withTitle: "\(rc) frames")
        }
        for (_, title) in Self.driftModes {
            driftModePopup.addItem(withTitle: title)
        }
        for (_, title) in Self.contentionPolicies {
            contentionPopup.addItem(withTitle: title)
        }

        targetLatencyField.placeholderString = "10–100"
        maxDriftPpmField.placeholderString = "50–1000"
        clockSkewField.placeholderString = "5–120"
        exposeSinksField.placeholderString = "* or comma-separated sink names"

        let rows: [(String, NSView)] = [
            ("Frame Count:", frameCountPopup),
            ("Target Latency (ms):", targetLatencyField),
            ("Ring Capacity:", ringCapacityPopup),
            ("Drift Compensation:", driftModePopup),
            ("Max Drift (ppm):", maxDriftPpmField),
            ("Contention Policy:", contentionPopup),
            ("Max Clock Skew (sec):", clockSkewField),
            ("Expose Local Sinks:", exposeSinksField),
        ]

        for (label, control) in rows {
            let lbl = NSTextField(labelWithString: label)
            lbl.alignment = .right
            grid.addRow(with: [lbl, control])
        }

        errorLabel.translatesAutoresizingMaskIntoConstraints = false
        errorLabel.textColor = .systemRed
        errorLabel.font = NSFont.systemFont(ofSize: 11)
        errorLabel.lineBreakMode = .byWordWrapping
        errorLabel.maximumNumberOfLines = 2

        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(cancelClicked))
        cancelBtn.translatesAutoresizingMaskIntoConstraints = false
        cancelBtn.keyEquivalent = "\u{1b}"

        let saveBtn = NSButton(title: "Save (0600 TOML)", target: self, action: #selector(saveClicked))
        saveBtn.translatesAutoresizingMaskIntoConstraints = false
        saveBtn.bezelStyle = .rounded
        saveBtn.keyEquivalent = "\r"

        contentView.addSubview(grid)
        contentView.addSubview(errorLabel)
        contentView.addSubview(cancelBtn)
        contentView.addSubview(saveBtn)

        NSLayoutConstraint.activate([
            grid.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 18),
            grid.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 20),
            grid.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -20),

            errorLabel.topAnchor.constraint(equalTo: grid.bottomAnchor, constant: 10),
            errorLabel.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 20),
            errorLabel.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -20),

            saveBtn.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -20),
            saveBtn.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -16),

            cancelBtn.trailingAnchor.constraint(equalTo: saveBtn.leadingAnchor, constant: -10),
            cancelBtn.centerYAnchor.constraint(equalTo: saveBtn.centerYAnchor),
        ])
    }

    private func populateFields(from cfg: PoolConfigModel) {
        if let idx = Self.frameCounts.firstIndex(of: cfg.advanced.frame_count) {
            frameCountPopup.selectItem(at: idx)
        }
        targetLatencyField.stringValue = "\(cfg.advanced.target_latency_ms)"
        if let idx = Self.ringCapacities.firstIndex(of: cfg.advanced.ring_capacity_frames) {
            ringCapacityPopup.selectItem(at: idx)
        }
        if let idx = Self.driftModes.firstIndex(where: { $0.0 == cfg.advanced.drift_compensation }) {
            driftModePopup.selectItem(at: idx)
        }
        maxDriftPpmField.stringValue = "\(cfg.advanced.max_drift_ppm)"
        if let idx = Self.contentionPolicies.firstIndex(where: { $0.0 == cfg.advanced.contention_policy }) {
            contentionPopup.selectItem(at: idx)
        }
        clockSkewField.stringValue = "\(cfg.advanced.max_clock_skew_sec)"
        exposeSinksField.stringValue = cfg.node.expose_sinks.joined(separator: ", ")
    }

    @objc private func cancelClicked() {
        window?.close()
    }

    @objc private func saveClicked() {
        var updated = pool
        let fcIdx = max(0, min(frameCountPopup.indexOfSelectedItem, Self.frameCounts.count - 1))
        updated.advanced.frame_count = Self.frameCounts[fcIdx]

        guard let latency = UInt32(targetLatencyField.stringValue.trimmingCharacters(in: .whitespaces)) else {
            errorLabel.stringValue = "Target latency must be an integer (10–100)."
            return
        }
        updated.advanced.target_latency_ms = latency

        let rcIdx = max(0, min(ringCapacityPopup.indexOfSelectedItem, Self.ringCapacities.count - 1))
        updated.advanced.ring_capacity_frames = Self.ringCapacities[rcIdx]

        let dmIdx = max(0, min(driftModePopup.indexOfSelectedItem, Self.driftModes.count - 1))
        updated.advanced.drift_compensation = Self.driftModes[dmIdx].0

        guard let ppm = UInt32(maxDriftPpmField.stringValue.trimmingCharacters(in: .whitespaces)) else {
            errorLabel.stringValue = "Max drift ppm must be an integer (50–1000)."
            return
        }
        updated.advanced.max_drift_ppm = ppm

        let cpIdx = max(0, min(contentionPopup.indexOfSelectedItem, Self.contentionPolicies.count - 1))
        updated.advanced.contention_policy = Self.contentionPolicies[cpIdx].0

        guard let skew = UInt64(clockSkewField.stringValue.trimmingCharacters(in: .whitespaces)) else {
            errorLabel.stringValue = "Max clock skew must be an integer (5–120)."
            return
        }
        updated.advanced.max_clock_skew_sec = skew

        let rawSinks = exposeSinksField.stringValue
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        updated.node.expose_sinks = rawSinks

        do {
            try BridgeFFI.poolSave(pool: updated)
            self.pool = updated
            errorLabel.stringValue = ""
            onSaved(updated)
            window?.close()
        } catch {
            errorLabel.stringValue = error.localizedDescription
        }
    }
}
