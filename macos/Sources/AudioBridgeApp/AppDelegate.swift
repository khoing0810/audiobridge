import AppKit
import AudioBridgeKit

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private var sendMenuItem: NSMenuItem!
    private var receiveMenuItem: NSMenuItem!
    private var profileMenuItems: [TransportProfile: NSMenuItem] = [:]

    private var statusEndpointItem: NSMenuItem!
    private var statusStreamItem: NSMenuItem!
    private var statusCountersItem: NSMenuItem!

    private var config: TransportConfig = TransportConfig.loadOrDefault()
    private let volumeMonitor = VolumeMonitor()
    private var tapSender: Any? // AudioTapSender (@available(macOS 14.2, *))
    private lazy var playerReceiver = AudioPlayerReceiver(config: config)
    private var uiTimer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        AudioBridgeLogger.shared.log(
            "AudioBridgeApp launching (PID \(ProcessInfo.processInfo.processIdentifier), profile=\(config.profile.rawValue))"
        )

        // Ensure config file exists so Edit Config File works smoothly
        if !FileManager.default.fileExists(atPath: TransportConfig.defaultConfigURL.path) {
            try? config.save()
        }

        if #available(macOS 14.2, *) {
            tapSender = AudioTapSender(config: config, volumeMonitor: volumeMonitor)
        }

        volumeMonitor.onChange = { [weak self] _ in
            Task { @MainActor in
                self?.refreshUI()
            }
        }
        volumeMonitor.start()

        setupMenuBar()

        uiTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshUI()
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        uiTimer?.invalidate()
        stopSender()
        playerReceiver.stop()
        volumeMonitor.stop()
        AudioBridgeLogger.shared.log("AudioBridgeApp terminated cleanly")
    }

    // MARK: - Menu Setup

    private func setupMenuBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        updateStatusIcon()

        let menu = NSMenu()
        menu.delegate = self

        sendMenuItem = NSMenuItem(
            title: "Send Mac Audio → Remote",
            action: #selector(toggleSend),
            keyEquivalent: "s"
        )
        sendMenuItem.target = self
        menu.addItem(sendMenuItem)

        receiveMenuItem = NSMenuItem(
            title: "Receive Remote Audio → Mac",
            action: #selector(toggleReceive),
            keyEquivalent: "r"
        )
        receiveMenuItem.target = self
        menu.addItem(receiveMenuItem)

        // Profile submenu
        let profileMenu = NSMenu()
        for profile in TransportProfile.allCases {
            let item = NSMenuItem(
                title: profile.displayName,
                action: #selector(selectProfile(_:)),
                keyEquivalent: ""
            )
            item.target = self
            item.representedObject = profile.rawValue
            profileMenu.addItem(item)
            profileMenuItems[profile] = item
        }
        let profileRoot = NSMenuItem(title: "Profile", action: nil, keyEquivalent: "")
        profileRoot.submenu = profileMenu
        menu.addItem(profileRoot)

        menu.addItem(.separator())

        statusEndpointItem = NSMenuItem(title: "Endpoint: —", action: nil, keyEquivalent: "")
        statusEndpointItem.isEnabled = false
        menu.addItem(statusEndpointItem)

        statusStreamItem = NSMenuItem(title: "State: Idle", action: nil, keyEquivalent: "")
        statusStreamItem.isEnabled = false
        menu.addItem(statusStreamItem)

        statusCountersItem = NSMenuItem(title: "Volume: —", action: nil, keyEquivalent: "")
        statusCountersItem.isEnabled = false
        menu.addItem(statusCountersItem)

        menu.addItem(.separator())

        let testToneItem = NSMenuItem(
            title: "Play Test Tone to Remote",
            action: #selector(playTestTone),
            keyEquivalent: "t"
        )
        testToneItem.target = self
        menu.addItem(testToneItem)

        let keyItem = NSMenuItem(
            title: "Generate / Copy Pre-Shared Key…",
            action: #selector(generateOrCopyKey),
            keyEquivalent: "k"
        )
        keyItem.target = self
        menu.addItem(keyItem)

        let editConfigItem = NSMenuItem(
            title: "Edit Config File…",
            action: #selector(editConfigFile),
            keyEquivalent: ","
        )
        editConfigItem.target = self
        menu.addItem(editConfigItem)

        let privacyItem = NSMenuItem(
            title: "Open System Audio Privacy Settings…",
            action: #selector(openPrivacySettings),
            keyEquivalent: ""
        )
        privacyItem.target = self
        menu.addItem(privacyItem)

        let logItem = NSMenuItem(
            title: "Open Log File…",
            action: #selector(openLogFile),
            keyEquivalent: ""
        )
        logItem.target = self
        menu.addItem(logItem)

        menu.addItem(.separator())

        let quitItem = NSMenuItem(
            title: "Quit AudioBridge",
            action: #selector(quitApp),
            keyEquivalent: "q"
        )
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
        refreshUI()
    }

    // MARK: - Helpers

    private var isSending: Bool {
        if #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender {
            return sender.isRunning
        }
        return false
    }

    private var isReceiving: Bool {
        playerReceiver.isRunning
    }

    private var isAnyActive: Bool {
        isSending || isReceiving
    }

    private func stopSender() {
        if #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender {
            sender.stop()
        }
    }

    private func reloadConfigFromDisk() {
        config = TransportConfig.loadOrDefault()
        if #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender {
            sender.updateConfig(config)
        }
        playerReceiver.updateConfig(config)
    }

    private func updateStatusIcon() {
        guard let button = statusItem.button else { return }
        let symbolName = isAnyActive ? "hifispeaker.fill" : "hifispeaker"
        if let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "AudioBridge") {
            img.isTemplate = true
            button.image = img
        } else {
            button.title = isAnyActive ? "AB●" : "AB○"
        }
    }

    private func refreshUI() {
        updateStatusIcon()
        sendMenuItem.state = isSending ? .on : .off
        receiveMenuItem.state = isReceiving ? .on : .off

        for (profile, item) in profileMenuItems {
            item.state = (profile == config.profile) ? .on : .off
        }

        statusEndpointItem.title = "\(config.profile.displayName) • \(config.localBindIP) ↔ \(config.remoteHost):\(config.sendPort)"

        let volState = volumeMonitor.currentState
        let volStr = volState.isMuted ? "Muted" : "\(Int((volState.volume * 100.0).rounded()))%"

        var txPackets: UInt64 = 0
        var sr: UInt32 = 48000
        var senderErr: String? = nil
        if #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender {
            let st = sender.stats
            txPackets = st.packetsSent
            sr = st.sampleRate
            senderErr = st.lastError
        }
        let rxStats = playerReceiver.stats

        if isSending || isReceiving {
            var modes: [String] = []
            if isSending { modes.append("TX") }
            if isReceiving { modes.append("RX") }
            let khz = String(format: "%.1f kHz", Double(isSending ? sr : rxStats.sampleRate) / 1000.0)
            statusStreamItem.title = "Active (\(modes.joined(separator: "+"))) • \(khz) • \(config.wireFormat.rawValue.uppercased())"
        } else if let err = senderErr ?? rxStats.lastError {
            statusStreamItem.title = "Error: \(err.prefix(56))"
        } else {
            statusStreamItem.title = "Idle"
        }

        statusCountersItem.title = "Vol: \(volStr) • TX: \(txPackets) • RX: \(rxStats.acceptedPackets) • Drops: \(rxStats.rejectedPackets)"
    }

    // MARK: - Actions

    @objc private func toggleSend() {
        guard #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender else { return }
        if sender.isRunning {
            sender.stop()
        } else {
            reloadConfigFromDisk()
            do {
                try sender.start()
            } catch {
                AudioBridgeLogger.shared.log("AppDelegate: send start failed: \(error.localizedDescription)")
            }
        }
        refreshUI()
    }

    @objc private func toggleReceive() {
        if playerReceiver.isRunning {
            playerReceiver.stop()
        } else {
            reloadConfigFromDisk()
            do {
                try playerReceiver.start()
            } catch {
                AudioBridgeLogger.shared.log("AppDelegate: receive start failed: \(error.localizedDescription)")
            }
        }
        refreshUI()
    }

    @objc private func selectProfile(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String,
              let newProfile = TransportProfile(rawValue: raw) else { return }
        config.profile = newProfile
        config.wireFormat = newProfile.defaultWireFormat
        try? config.save()

        if #available(macOS 14.2, *), let tap = tapSender as? AudioTapSender {
            tap.updateConfig(config)
        }
        playerReceiver.updateConfig(config)
        AudioBridgeLogger.shared.log("AppDelegate: switched profile to \(newProfile.rawValue)")
        refreshUI()
    }

    @objc private func playTestTone() {
        guard #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender else { return }
        reloadConfigFromDisk()
        sender.sendTestTone { result in
            switch result {
            case .success(let count):
                AudioBridgeLogger.shared.log("AppDelegate: test tone completed (\(count) packets)")
            case .failure(let err):
                AudioBridgeLogger.shared.log("AppDelegate: test tone error: \(err.localizedDescription)")
            }
        }
    }

    @objc private func generateOrCopyKey() {
        let keyURL = config.keyFileURL
        do {
            let psk: Data
            if FileManager.default.fileExists(atPath: keyURL.path) {
                psk = try KeyStore.readKeyFileStrict(from: keyURL)
            } else {
                psk = try KeyStore.generatePSK()
                try KeyStore.writeKeyFileAtomic(psk: psk, to: keyURL)
                AudioBridgeLogger.shared.log("AppDelegate: generated new 0600 PSK at \(keyURL.path)")
            }
            let encoded = try KeyStore.encodeBase64URL(psk)
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(encoded, forType: .string)
            AudioBridgeLogger.shared.log("AppDelegate: copied PSK to clipboard (key value not logged)")
        } catch {
            AudioBridgeLogger.shared.log("AppDelegate: key operation failed: \(error.localizedDescription)")
        }
    }

    @objc private func editConfigFile() {
        let url = TransportConfig.defaultConfigURL
        if !FileManager.default.fileExists(atPath: url.path) {
            try? config.save(to: url)
        }
        NSWorkspace.shared.open(url)
    }

    @objc private func openPrivacySettings() {
        let urls = [
            "x-apple.systempreferences:com.apple.preference.security?Privacy_AudioCapture",
            "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
        ]
        for raw in urls {
            if let url = URL(string: raw), NSWorkspace.shared.open(url) {
                return
            }
        }
    }

    @objc private func openLogFile() {
        NSWorkspace.shared.open(URL(fileURLWithPath: AudioBridgeLogger.shared.logPath))
    }

    @objc private func quitApp() {
        NSApplication.shared.terminate(nil)
    }

    func menuWillOpen(_ menu: NSMenu) {
        refreshUI()
    }
}
