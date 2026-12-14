import AppKit

/// Native macOS menu bar app (`LSUIElement = true`) linked directly to `libaudiobridge_ffi.a`.
/// Zero duplicated crypto, protocol, anti-replay, config, or DSP logic in Swift.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private var routeSubmenu: NSMenu!
    private var sendMenuItem: NSMenuItem!
    private var receiveMenuItem: NSMenuItem!
    private var statusRouteItem: NSMenuItem!
    private var statusStatsItem: NSMenuItem!

    private var pool: PoolConfigModel = PoolConfigModel(
        node: NodeConfigModel(),
        advanced: AdvancedConfigModel(),
        peers: []
    )
    private var cachedSinks: [String: [SinkDescriptorModel]] = [:]
    private var selectedPeerId: String?
    private var selectedSinkSlot: UInt8 = 0

    private let volumeMonitor = VolumeMonitor()
    private var tapSender: Any? // AudioTapSender (@available(macOS 14.2, *))
    private let playerReceiver = AudioPlayerReceiver()
    private var settingsController: AdvancedSettingsWindowController?
    private var uiTimer: Timer?

    func applicationDidFinishLaunching(_ notification: Notification) {
        AudioBridgeLogger.shared.log(
            "AudioBridge launching (PID \(ProcessInfo.processInfo.processIdentifier), ffi=\(BridgeFFI.version()))"
        )

        loadPoolFromDisk()
        if !FileManager.default.fileExists(atPath: PoolConfigModel.defaultPoolURL.path) {
            try? BridgeFFI.poolSave(pool: pool)
        }

        if #available(macOS 14.2, *) {
            tapSender = AudioTapSender()
        }

        volumeMonitor.onChange = { [weak self] state in
            Task { @MainActor in
                if #available(macOS 14.2, *), let sender = self?.tapSender as? AudioTapSender {
                    sender.applyVolume(gain: state.perceptualGain, muted: state.isMuted)
                }
                self?.refreshUI()
            }
        }
        volumeMonitor.start()

        setupMenuBar()
        refreshAllPeerSinks()

        let args = CommandLine.arguments
        if args.contains("--auto-receive") && !pool.node.expose_sinks.isEmpty {
            toggleReceive()
        }
        if args.contains("--auto-send"), selectedPeer != nil {
            toggleSend()
        }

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
        AudioBridgeLogger.shared.log("AudioBridge terminated cleanly")
    }

    // MARK: - Menu Setup

    private func setupMenuBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        updateStatusIcon()

        let menu = NSMenu()
        menu.delegate = self

        // Output Route (Peer -> Sink) submenu
        routeSubmenu = NSMenu()
        let routeRoot = NSMenuItem(title: "Output Route (Peer → Sink)", action: nil, keyEquivalent: "")
        routeRoot.submenu = routeSubmenu
        menu.addItem(routeRoot)

        sendMenuItem = NSMenuItem(
            title: "Send Mac Audio → Selected Peer",
            action: #selector(toggleSend),
            keyEquivalent: "r"
        )
        sendMenuItem.target = self
        menu.addItem(sendMenuItem)

        receiveMenuItem = NSMenuItem(
            title: "Receive Remote Audio → Mac",
            action: #selector(toggleReceive),
            keyEquivalent: ""
        )
        receiveMenuItem.target = self
        menu.addItem(receiveMenuItem)

        menu.addItem(.separator())

        statusRouteItem = NSMenuItem(title: "Route: None", action: nil, keyEquivalent: "")
        statusRouteItem.isEnabled = false
        menu.addItem(statusRouteItem)

        statusStatsItem = NSMenuItem(title: "Idle", action: nil, keyEquivalent: "")
        statusStatsItem.isEnabled = false
        menu.addItem(statusStatsItem)

        menu.addItem(.separator())

        let testToneItem = NSMenuItem(
            title: "Play Test Tone to Selected Peer",
            action: #selector(playTestTone),
            keyEquivalent: "t"
        )
        testToneItem.target = self
        menu.addItem(testToneItem)

        let advItem = NSMenuItem(
            title: "Advanced Settings…",
            action: #selector(openAdvancedSettings),
            keyEquivalent: ","
        )
        advItem.target = self
        menu.addItem(advItem)

        let keygenItem = NSMenuItem(
            title: "Generate New 0600 Key…",
            action: #selector(generateKey),
            keyEquivalent: ""
        )
        keygenItem.target = self
        menu.addItem(keygenItem)

        let openPoolItem = NSMenuItem(
            title: "Open Pool Config…",
            action: #selector(openPoolConfig),
            keyEquivalent: ""
        )
        openPoolItem.target = self
        menu.addItem(openPoolItem)

        let privacyItem = NSMenuItem(
            title: "Open System Audio Privacy Settings…",
            action: #selector(openPrivacySettings),
            keyEquivalent: ""
        )
        privacyItem.target = self
        menu.addItem(privacyItem)

        let logItem = NSMenuItem(
            title: "Open Log…",
            action: #selector(openLogFile),
            keyEquivalent: ""
        )
        logItem.target = self
        menu.addItem(logItem)

        menu.addItem(.separator())

        let quitItem = NSMenuItem(
            title: "Quit",
            action: #selector(quitApp),
            keyEquivalent: "q"
        )
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
        rebuildRouteMenu()
        refreshUI()
    }

    private func rebuildRouteMenu() {
        routeSubmenu.removeAllItems()

        if pool.peers.isEmpty {
            let empty = NSMenuItem(title: "No peers in pool.toml", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            routeSubmenu.addItem(empty)
        } else {
            for peer in pool.peers {
                let sinks = cachedSinks[peer.id] ?? []
                if sinks.isEmpty {
                    let item = NSMenuItem(
                        title: "\(peer.name) (\(peer.host)) — Default Sink",
                        action: #selector(selectRouteItem(_:)),
                        keyEquivalent: ""
                    )
                    item.target = self
                    item.representedObject = "\(peer.id):0"
                    item.state = (selectedPeerId == peer.id && selectedSinkSlot == 0) ? .on : .off
                    routeSubmenu.addItem(item)
                } else {
                    let header = NSMenuItem(title: "\(peer.name) (\(peer.host))", action: nil, keyEquivalent: "")
                    header.isEnabled = false
                    routeSubmenu.addItem(header)
                    for sink in sinks {
                        let defTag = sink.default ? " ★" : ""
                        let item = NSMenuItem(
                            title: "   [\(sink.slot)] \(sink.name) (\(sink.rate / 1000) kHz)\(defTag)",
                            action: #selector(selectRouteItem(_:)),
                            keyEquivalent: ""
                        )
                        item.target = self
                        item.representedObject = "\(peer.id):\(sink.slot)"
                        item.state = (selectedPeerId == peer.id && selectedSinkSlot == sink.slot) ? .on : .off
                        routeSubmenu.addItem(item)
                    }
                }
            }
        }

        routeSubmenu.addItem(.separator())

        let refreshItem = NSMenuItem(
            title: "Refresh Pool Sinks",
            action: #selector(refreshPoolSinksClicked),
            keyEquivalent: ""
        )
        refreshItem.target = self
        routeSubmenu.addItem(refreshItem)

        let discoverItem = NSMenuItem(
            title: "Discover Tailscale Peers…",
            action: #selector(discoverTailscaleClicked),
            keyEquivalent: ""
        )
        discoverItem.target = self
        routeSubmenu.addItem(discoverItem)
    }

    // MARK: - Helpers

    private func loadPoolFromDisk() {
        do {
            pool = try BridgeFFI.poolLoadOrDefault()
            if selectedPeerId == nil, let first = pool.peers.first {
                selectedPeerId = first.id
                selectedSinkSlot = first.static_sink_slot ?? 0
            }
        } catch {
            AudioBridgeLogger.shared.log("AppDelegate: failed to load pool.toml: \(error.localizedDescription)")
        }
    }

    private var selectedPeer: PeerEntryModel? {
        guard let id = selectedPeerId else { return pool.peers.first }
        return pool.peers.first(where: { $0.id == id }) ?? pool.peers.first
    }

    private var isSending: Bool {
        if #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender {
            return sender.isRunning
        }
        return false
    }

    private var isReceiving: Bool {
        playerReceiver.isRunning
    }

    private func stopSender() {
        if #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender {
            sender.stop()
        }
    }

    private func updateStatusIcon() {
        guard let button = statusItem.button else { return }
        let active = isSending || isReceiving
        let symbolName = active ? "hifispeaker.fill" : "hifispeaker"
        if let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "AudioBridge") {
            img.isTemplate = true
            button.image = img
        } else {
            button.title = active ? "AB●" : "AB○"
        }
    }

    private func refreshUI() {
        updateStatusIcon()
        sendMenuItem.state = isSending ? .on : .off
        receiveMenuItem.state = isReceiving ? .on : .off

        if let peer = selectedPeer {
            let sinkName = cachedSinks[peer.id]?.first(where: { $0.slot == selectedSinkSlot })?.name
                ?? (selectedSinkSlot == 0 ? "Default" : "Slot \(selectedSinkSlot)")
            statusRouteItem.title = "Route: \(peer.name) → \(sinkName) [\(peer.profile)]"
        } else {
            statusRouteItem.title = "Route: No peer configured (Open Pool Config…)"
        }

        var txStats = AbSenderStats()
        var sr: UInt32 = 48000
        var senderErr: String?
        if #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender {
            txStats = sender.stats()
            sr = sender.sampleRate
            senderErr = sender.lastError
        }
        let rxStats = playerReceiver.stats()

        if isSending || isReceiving {
            let driftPpm = Double(rxStats.drift_ppm_x100) / 100.0
            let khz = String(format: "%.1f kHz", Double(sr) / 1000.0)
            statusStatsItem.title = String(
                format: "%@ • TX:%llu (drop:%llu) • RX:%llu • Drift:%+.1fppm • Cont:%llu",
                khz,
                txStats.packets_sent,
                txStats.dropped_frames,
                rxStats.accepted_packets,
                driftPpm,
                rxStats.contention_dropped
            )
        } else if let err = senderErr ?? playerReceiver.lastError {
            statusStatsItem.title = "Error: \(err.prefix(64))"
        } else {
            let vol = volumeMonitor.currentState
            let volText = vol.isMuted ? "Muted" : "\(Int((vol.volume * 100.0).rounded()))%"
            statusStatsItem.title = "Idle • Vol \(volText) • FFI v\(BridgeFFI.version())"
        }
    }

    private func refreshAllPeerSinks() {
        let currentPool = pool
        let poolPath = PoolConfigModel.defaultPoolURL.path
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var discovered: [String: [SinkDescriptorModel]] = [:]
            for peer in currentPool.peers {
                if let sinks = try? BridgeFFI.poolQuerySinks(
                    poolPath: poolPath,
                    peerId: peer.id,
                    bindIP: currentPool.node.listen_ip,
                    timeoutMs: 1200
                ) {
                    discovered[peer.id] = sinks
                }
            }
            Task { @MainActor in
                guard let self else { return }
                for (k, v) in discovered {
                    self.cachedSinks[k] = v
                }
                self.rebuildRouteMenu()
                self.refreshUI()
            }
        }
    }

    // MARK: - Actions

    @objc private func selectRouteItem(_ sender: NSMenuItem) {
        guard let token = sender.representedObject as? String else { return }
        let parts = token.split(separator: ":")
        guard parts.count == 2, let slot = UInt8(parts[1]) else { return }
        let peerId = String(parts[0])
        selectedPeerId = peerId
        selectedSinkSlot = slot

        if #available(macOS 14.2, *),
           let tap = tapSender as? AudioTapSender,
           tap.isRunning,
           let peer = selectedPeer {
            let target = TargetConfigModel.fromPeer(peer, bindIP: pool.node.listen_ip, sinkSlot: slot)
            do {
                try tap.switchTarget(target)
                AudioBridgeLogger.shared.log("AppDelegate: hot-switched sender to \(peer.id) slot=\(slot)")
            } catch {
                AudioBridgeLogger.shared.log("AppDelegate: hot-switch failed: \(error.localizedDescription)")
            }
        }

        rebuildRouteMenu()
        refreshUI()
    }

    @objc private func refreshPoolSinksClicked() {
        loadPoolFromDisk()
        refreshAllPeerSinks()
    }

    @objc private func discoverTailscaleClicked() {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try BridgeFFI.discoverTailscale() }
            Task { @MainActor in
                guard let self else { return }
                switch result {
                case .success(let peers):
                    let configuredHosts = Set(self.pool.peers.map { $0.host.lowercased() })
                    let alert = NSAlert()
                    alert.messageText = "Discovered Tailscale Peers (\(peers.count))"
                    if peers.isEmpty {
                        alert.informativeText = "No Tailscale device peers found."
                    } else {
                        alert.informativeText = peers.prefix(20).map { p in
                            let dot = p.online ? "●" : "○"
                            let state = p.online ? "online" : "offline"
                            let osLabel = p.os.isEmpty ? "unknown OS" : p.os
                            let inPool = configuredHosts.contains(p.ip.lowercased())
                                || configuredHosts.contains(p.dns_name.lowercased())
                                || configuredHosts.contains(p.hostname.lowercased())
                            let badge = inPool ? " [in pool]" : ""
                            return "\(dot) \(p.hostname) — \(p.ip) (\(osLabel), \(state))\(badge)"
                        }.joined(separator: "\n")
                    }
                    alert.runModal()
                case .failure(let err):
                    let alert = NSAlert()
                    alert.messageText = "Tailscale Discovery Failed"
                    alert.informativeText = err.localizedDescription
                    alert.runModal()
                }
                self.refreshUI()
            }
        }
    }

    @objc private func toggleSend() {
        guard #available(macOS 14.2, *), let sender = tapSender as? AudioTapSender else { return }
        if sender.isRunning {
            sender.stop()
        } else {
            loadPoolFromDisk()
            guard let peer = selectedPeer else {
                AudioBridgeLogger.shared.log("AppDelegate: cannot start sender — no peer in pool.toml")
                return
            }
            let target = TargetConfigModel.fromPeer(peer, bindIP: pool.node.listen_ip, sinkSlot: selectedSinkSlot)
            let vol = volumeMonitor.currentState
            do {
                try sender.start(
                    target: target,
                    advanced: pool.advanced,
                    initialGain: vol.perceptualGain,
                    initialMuted: vol.isMuted
                )
            } catch {
                AudioBridgeLogger.shared.log("AppDelegate: sender start failed: \(error.localizedDescription)")
            }
        }
        refreshUI()
    }

    @objc private func toggleReceive() {
        if playerReceiver.isRunning {
            playerReceiver.stop()
        } else {
            loadPoolFromDisk()
            let bindIP = pool.node.listen_ip ?? "127.0.0.1"
            let keyFile = selectedPeer?.key_file ?? PoolConfigModel.defaultKeyURL.path
            let recvCfg = ReceiverConfigModel(
                profile: pool.node.default_profile,
                wire_format: nil,
                bind_ip: bindIP,
                port: pool.node.listen_port,
                allowed_peer_ip: nil,
                allow_wildcard_bind: false,
                key_file: keyFile,
                pool_domain: selectedPeer?.pool_domain,
                stream_name: "AudioBridge",
                sample_rate: 48000,
                channels: 2,
                advanced: pool.advanced
            )
            do {
                try playerReceiver.start(config: recvCfg, exposeRules: pool.node.expose_sinks)
            } catch {
                AudioBridgeLogger.shared.log("AppDelegate: receiver start failed: \(error.localizedDescription)")
            }
        }
        refreshUI()
    }

    @objc private func playTestTone() {
        loadPoolFromDisk()
        guard let peer = selectedPeer else {
            AudioBridgeLogger.shared.log("AppDelegate: cannot play test tone — no peer selected")
            return
        }
        let target = TargetConfigModel.fromPeer(peer, bindIP: pool.node.listen_ip, sinkSlot: selectedSinkSlot)
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let packets = try BridgeFFI.sendTestTone(target: target, durationMs: 650, amplitude: 0.25)
                AudioBridgeLogger.shared.log("AppDelegate: test tone sent (\(packets) packets) to \(peer.id)")
            } catch {
                AudioBridgeLogger.shared.log("AppDelegate: test tone failed: \(error.localizedDescription)")
            }
        }
    }

    @objc private func openAdvancedSettings() {
        loadPoolFromDisk()
        if let ctrl = settingsController {
            ctrl.reload(pool: pool)
            ctrl.showWindow(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        let ctrl = AdvancedSettingsWindowController(pool: pool) { [weak self] saved in
            self?.pool = saved
            self?.rebuildRouteMenu()
            self?.refreshUI()
        }
        settingsController = ctrl
        ctrl.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func generateKey() {
        let keyURL = PoolConfigModel.defaultKeyURL
        let exists = FileManager.default.fileExists(atPath: keyURL.path)
        do {
            try BridgeFFI.keygen(path: keyURL.path, force: false)
            AudioBridgeLogger.shared.log("AppDelegate: generated new 0600 PSK at \(keyURL.path)")
        } catch {
            if exists {
                let alert = NSAlert()
                alert.messageText = "Key File Already Exists"
                alert.informativeText = "Overwrite \(keyURL.path) with a brand-new 256-bit 0600 key?"
                alert.addButton(withTitle: "Overwrite")
                alert.addButton(withTitle: "Cancel")
                if alert.runModal() == .alertFirstButtonReturn {
                    try? BridgeFFI.keygen(path: keyURL.path, force: true)
                    AudioBridgeLogger.shared.log("AppDelegate: regenerated 0600 PSK at \(keyURL.path)")
                }
            } else {
                AudioBridgeLogger.shared.log("AppDelegate: keygen failed: \(error.localizedDescription)")
            }
        }
    }

    @objc private func openPoolConfig() {
        let url = PoolConfigModel.defaultPoolURL
        if !FileManager.default.fileExists(atPath: url.path) {
            try? BridgeFFI.poolSave(pool: pool)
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
        rebuildRouteMenu()
        refreshUI()
    }
}
