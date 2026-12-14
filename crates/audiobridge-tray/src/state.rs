#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! Platform-independent state model and engine lifecycle controller for `audiobridge-tray`.
//!
//! Compiled and unit-tested on both macOS and Linux.

use audiobridge_core::config::{ContentionPolicy, DriftMode, PeerEntry, PoolConfig};
use audiobridge_core::crypto::Psk;
use audiobridge_core::protocol::{
    PacketType, SinkDescriptor, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE,
};
use audiobridge_core::transport::WireFormat;
use audiobridge_engine::pool::{query_peer_sinks, PoolController};
use audiobridge_engine::receiver::{
    LiveReceiver, ReceiverPullHandle, ReceiverStartConfig, ReceiverStats,
};
use audiobridge_engine::sender::{
    send_test_tone, LiveSender, PcmSendOptions, SenderConfig, SenderPushHandle, SenderStats,
};
use audiobridge_engine::traits::{filter_exposed_sinks, ExposedSink};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::thread;
use std::thread::JoinHandle;

const DEFAULT_CONTROL_TIMEOUT_MS: u64 = 1_500;
const DEFAULT_CAPTURE_TARGET: &str = "audiobridge-remote-sink.monitor";

struct ActiveTraySender {
    sender: LiveSender,
    stop_pump: Arc<AtomicBool>,
    pump_thread: Option<JoinHandle<()>>,
    _push_handle: Option<SenderPushHandle>,
}

impl ActiveTraySender {
    fn stop(mut self) {
        self.stop_pump.store(true, Ordering::Release);
        if let Some(handle) = self.pump_thread.take() {
            let _ = handle.join();
        }
        self.sender.stop();
    }
}

struct ActiveTrayReceiver {
    receiver: LiveReceiver,
    stop_pump: Arc<AtomicBool>,
    pump_thread: Option<JoinHandle<()>>,
    _pull_handle: Option<ReceiverPullHandle>,
}

impl ActiveTrayReceiver {
    fn stop(mut self) {
        self.stop_pump.store(true, Ordering::Release);
        if let Some(handle) = self.pump_thread.take() {
            let _ = handle.join();
        }
        self.receiver.stop();
    }
}

/// Returns the default `pool.toml` path (`~/.config/audiobridge/pool.toml`).
pub fn default_pool_config_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("audiobridge").join("pool.toml");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".config")
            .join("audiobridge")
            .join("pool.toml");
    }
    PathBuf::from("pool.toml")
}

/// Pure-Rust tray controller owning the loaded `PoolConfig`, discovered sinks per peer,
/// active route `(peer_id, sink_slot)`, and live sender/receiver handles.
pub struct TrayState {
    config_path: PathBuf,
    controller: Option<PoolController>,
    discovered_sinks: HashMap<String, Vec<SinkDescriptor>>,
    active_route: Option<(String, u8)>,
    active_sender: Option<ActiveTraySender>,
    active_receiver: Option<ActiveTrayReceiver>,
    last_error: Option<String>,
}

impl TrayState {
    /// Creates a new [`TrayState`] for `config_path` and attempts an initial pool reload.
    pub fn new(config_path: PathBuf) -> Self {
        let mut state = Self {
            config_path,
            controller: None,
            discovered_sinks: HashMap::new(),
            active_route: None,
            active_sender: None,
            active_receiver: None,
            last_error: None,
        };
        if let Err(err) = state.reload_pool() {
            state.last_error = Some(err);
        }
        state
    }

    /// Returns the path to `pool.toml`.
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Returns the loaded [`PoolConfig`], if valid and present.
    pub fn pool_config(&self) -> Option<&PoolConfig> {
        self.controller.as_ref().map(PoolController::config)
    }

    /// Returns all configured peers in the loaded pool.
    pub fn peers(&self) -> &[PeerEntry] {
        self.controller
            .as_ref()
            .map(PoolController::list_peers)
            .unwrap_or(&[])
    }

    /// Returns the cached discovered sinks for `peer_id`.
    pub fn sinks_for_peer(&self, peer_id: &str) -> &[SinkDescriptor] {
        self.discovered_sinks
            .get(peer_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns the active `(peer_id, sink_slot)` route, if selected.
    pub fn active_route(&self) -> Option<(&str, u8)> {
        self.active_route
            .as_ref()
            .map(|(id, slot)| (id.as_str(), *slot))
    }

    /// Returns `true` if live audio sending is active.
    pub fn is_sending(&self) -> bool {
        self.active_sender.is_some()
    }

    /// Returns `true` if live audio receiving is active.
    pub fn is_receiving(&self) -> bool {
        self.active_receiver.is_some()
    }

    /// Returns the most recent error message, if any.
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Returns live sender telemetry when sending is active.
    pub fn sender_stats(&self) -> Option<SenderStats> {
        self.active_sender.as_ref().map(|s| s.sender.stats())
    }

    /// Returns live receiver telemetry when receiving is active.
    pub fn receiver_stats(&self) -> Option<ReceiverStats> {
        self.active_receiver.as_ref().map(|r| r.receiver.stats())
    }

    /// Returns a compact summary of the `[advanced]` tuning settings.
    pub fn advanced_summary(&self) -> String {
        let Some(cfg) = self.pool_config() else {
            return "no pool.toml loaded".to_string();
        };
        let adv = &cfg.advanced;
        let drift = match adv.drift_compensation {
            DriftMode::Auto => "drift:auto",
            DriftMode::Off => "drift:off",
        };
        let contention = match adv.contention_policy {
            ContentionPolicy::Mix => "mix",
            ContentionPolicy::RejectBusy => "reject-busy",
            ContentionPolicy::LastSenderWins => "last-wins",
        };
        format!(
            "{}f · {}ms · {drift} · {contention}",
            adv.frame_count, adv.target_latency_ms
        )
    }

    /// Returns a concise status header suitable for the tray menu and tooltip.
    pub fn status_summary(&self) -> String {
        let route_str = match &self.active_route {
            Some((peer_id, 0)) => {
                let name = self.peer_display_name(peer_id);
                format!("{name} (Default)")
            }
            Some((peer_id, slot)) => {
                let name = self.peer_display_name(peer_id);
                let sink_name = self
                    .sinks_for_peer(peer_id)
                    .iter()
                    .find(|s| s.slot == *slot)
                    .map(|s| s.name.as_str())
                    .unwrap_or("Slot");
                format!("{name} -> {sink_name} (#{slot})")
            }
            None => "Idle".to_string(),
        };

        let mut flags = Vec::new();
        if self.is_sending() {
            flags.push("TX");
        }
        if self.is_receiving() {
            flags.push("RX");
        }
        let state_badge = if flags.is_empty() {
            "Idle".to_string()
        } else {
            flags.join("+")
        };

        format!("{state_badge}: {route_str} [{}]", self.advanced_summary())
    }

    /// Returns a richer multi-line tooltip description with live packet stats.
    pub fn tooltip_description(&self) -> String {
        let mut lines = vec![self.status_summary()];
        if let Some(tx) = self.sender_stats() {
            lines.push(format!(
                "TX: {} pkts sent, {} errors, slot {}",
                tx.packets_sent, tx.send_errors, tx.active_sink_slot
            ));
        }
        if let Some(rx) = self.receiver_stats() {
            lines.push(format!(
                "RX: {} pkts ok, {} rejected, drift {:.1} ppm",
                rx.accepted_packets,
                rx.rejected_packets,
                f64::from(rx.drift_ppm_x100) / 100.0
            ));
        }
        if let Some(ref err) = self.last_error {
            lines.push(format!("Last error: {err}"));
        }
        lines.join("\n")
    }

    fn peer_display_name<'a>(&'a self, peer_id: &'a str) -> &'a str {
        self.peers()
            .iter()
            .find(|p| p.id == peer_id)
            .map(|p| p.name.as_str())
            .unwrap_or(peer_id)
    }

    /// Reloads and validates `pool.toml` from disk.
    pub fn reload_pool(&mut self) -> Result<(), String> {
        let cfg = PoolConfig::load(&self.config_path).map_err(|e| {
            let msg = format!("failed to load {}: {e}", self.config_path.display());
            self.last_error = Some(msg.clone());
            msg
        })?;
        let controller = PoolController::new(cfg).map_err(|e| {
            let msg = format!("invalid pool config: {e}");
            self.last_error = Some(msg.clone());
            msg
        })?;

        // Retain active route only if the peer still exists; otherwise default to first peer.
        let keep_route = self
            .active_route
            .as_ref()
            .is_some_and(|(id, _)| controller.list_peers().iter().any(|p| p.id == *id));
        if !keep_route {
            self.active_route = controller
                .list_peers()
                .first()
                .map(|p| (p.id.clone(), p.static_sink_slot.unwrap_or(0)));
        }

        self.controller = Some(controller);
        self.last_error = None;
        Ok(())
    }

    /// Queries every configured peer in `pool.toml` via authenticated `LIST_SINKS`.
    /// Returns the number of peers that responded successfully.
    pub fn refresh_all_sinks(&mut self) -> Result<usize, String> {
        let Some(ref controller) = self.controller else {
            return Err("no pool configuration loaded".to_string());
        };
        let peers = controller.list_peers().to_vec();
        let bind_ip = controller.config().node.listen_ip;

        let mut ok_count = 0usize;
        let mut last_err = None;
        for peer in &peers {
            let eff_bind = bind_ip.filter(|&ip| {
                !peer.profile.requires_tailscale_ip()
                    || audiobridge_core::transport::is_tailscale_cgnat(ip)
            });
            match query_peer_sinks(peer, eff_bind, DEFAULT_CONTROL_TIMEOUT_MS) {
                Ok(sinks) => {
                    self.discovered_sinks.insert(peer.id.clone(), sinks);
                    ok_count += 1;
                }
                Err(err) => {
                    last_err = Some(format!("{}: {err}", peer.id));
                }
            }
        }
        self.last_error = if ok_count == 0 { last_err } else { None };
        Ok(ok_count)
    }

    /// Selects `(peer_id, sink_slot)` as the active output route.
    /// If live sending is already running, hot-switches the `LiveSender` immediately (< 10 ms).
    pub fn select_route(&mut self, peer_id: &str, sink_slot: u8) -> Result<(), String> {
        let Some(ref mut controller) = self.controller else {
            return Err("no pool configuration loaded".to_string());
        };
        let target = controller
            .build_route_target(peer_id, sink_slot)
            .map_err(|e| {
                let msg = format!("failed to select route ({peer_id}, slot {sink_slot}): {e}");
                self.last_error = Some(msg.clone());
                msg
            })?;

        if let Some(ref active) = self.active_sender {
            active.sender.switch_target(target).map_err(|e| {
                let msg = format!("live route hot-switch failed: {e}");
                self.last_error = Some(msg.clone());
                msg
            })?;
        }

        self.active_route = Some((peer_id.to_string(), sink_slot));
        self.last_error = None;
        Ok(())
    }

    /// Toggles live audio sending (PipeWire capture -> `LiveSender`).
    /// Returns the new sending state (`true` if started, `false` if stopped).
    pub fn toggle_send(&mut self) -> Result<bool, String> {
        if let Some(active) = self.active_sender.take() {
            active.stop();
            self.last_error = None;
            return Ok(false);
        }

        let (peer_id, sink_slot) = match &self.active_route {
            Some(pair) => pair.clone(),
            None => {
                let first = self
                    .peers()
                    .first()
                    .ok_or_else(|| "no peers configured in pool.toml".to_string())?;
                (first.id.clone(), first.static_sink_slot.unwrap_or(0))
            }
        };

        let Some(ref mut controller) = self.controller else {
            return Err("no pool configuration loaded".to_string());
        };
        let target = controller
            .build_route_target(&peer_id, sink_slot)
            .map_err(|e| format!("failed to build route target: {e}"))?;
        let adv = controller.config().advanced.clone();

        let cfg = SenderConfig {
            target,
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            frame_count: adv.frame_count,
            ring_capacity_frames: adv.ring_capacity_frames,
        };
        let (sender, push_handle) =
            LiveSender::start(cfg).map_err(|e| format!("failed to start LiveSender: {e}"))?;

        let stop_pump = Arc::new(AtomicBool::new(false));
        let (pump_thread, kept_push) = Self::spawn_capture_pump(
            push_handle,
            Arc::clone(&stop_pump),
            DEFAULT_SAMPLE_RATE,
            DEFAULT_CHANNELS,
        );

        self.active_route = Some((peer_id, sink_slot));
        self.active_sender = Some(ActiveTraySender {
            sender,
            stop_pump,
            pump_thread,
            _push_handle: kept_push,
        });
        self.last_error = None;
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    fn spawn_capture_pump(
        mut push_handle: SenderPushHandle,
        stop_pump: Arc<AtomicBool>,
        sample_rate: u32,
        channels: u8,
    ) -> (Option<JoinHandle<()>>, Option<SenderPushHandle>) {
        use audiobridge_core::dsp::s16le_to_f32_interleaved;
        use audiobridge_engine::linux_audio::PipeWireCaptureSource;

        let capture =
            PipeWireCaptureSource::spawn(sample_rate, channels, Some(DEFAULT_CAPTURE_TARGET))
                .or_else(|_| PipeWireCaptureSource::spawn(sample_rate, channels, None));

        let Ok(mut src) = capture else {
            return (None, Some(push_handle));
        };

        let handle = thread::Builder::new()
            .name("audiobridge-tray-capture".to_string())
            .spawn(move || {
                let chunk_bytes = 256 * usize::from(channels) * 2;
                let mut pcm = vec![0u8; chunk_bytes];
                let mut f32_buf = Vec::with_capacity(256 * usize::from(channels));
                while !stop_pump.load(Ordering::Acquire) {
                    match src.read_exact_chunk(&mut pcm) {
                        Ok(true) => {
                            if s16le_to_f32_interleaved(&pcm, &mut f32_buf).is_ok() {
                                push_handle.push_interleaved(&f32_buf);
                            }
                        }
                        Ok(false) | Err(_) => break,
                    }
                }
            })
            .ok();

        (handle, None)
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn_capture_pump(
        push_handle: SenderPushHandle,
        _stop_pump: Arc<AtomicBool>,
        _sample_rate: u32,
        _channels: u8,
    ) -> (Option<JoinHandle<()>>, Option<SenderPushHandle>) {
        let _ = DEFAULT_CAPTURE_TARGET;
        (None, Some(push_handle))
    }

    /// Toggles live audio receiving (`LiveReceiver` with `expose_sinks` + `ContentionPolicy`).
    /// Returns the new receiving state (`true` if started, `false` if stopped).
    pub fn toggle_receive(&mut self) -> Result<bool, String> {
        if let Some(active) = self.active_receiver.take() {
            active.stop();
            self.last_error = None;
            return Ok(false);
        }

        let Some(ref controller) = self.controller else {
            return Err("no pool configuration loaded".to_string());
        };
        let cfg = controller.config();
        let listen_ip = cfg.node.listen_ip.ok_or_else(|| {
            "node.listen_ip is not set in pool.toml (cannot start receiver)".to_string()
        })?;
        let wire_format = cfg.node.default_profile.default_wire_format();

        let (psk, pool_domain, allowed_peer_ip) = if wire_format == WireFormat::Ab01 {
            let peer = cfg
                .peers
                .iter()
                .find(|p| p.key_file.is_some())
                .ok_or_else(|| {
                    "no peer with key_file configured in pool.toml for AB01 receiver".to_string()
                })?;
            let key_path = peer.key_file.as_ref().expect("checked is_some");
            let psk = Psk::read_file_strict(key_path)
                .map_err(|e| format!("failed to load PSK {}: {e}", key_path.display()))?;
            (Some(psk), peer.pool_domain.clone(), None)
        } else {
            let allowed = cfg
                .peers
                .first()
                .and_then(|p| audiobridge_engine::pool::resolve_peer_ipv4(&p.host).ok())
                .ok_or_else(|| {
                    "tailscale-vban receiver requires a peer IP allowlist".to_string()
                })?;
            (None, None, Some(allowed))
        };

        let exposed_sinks = Self::resolve_local_exposed_sinks(&cfg.node.expose_sinks);
        let rx_cfg = ReceiverStartConfig {
            profile: cfg.node.default_profile,
            wire_format,
            bind_ip: listen_ip,
            port: cfg.node.listen_port,
            allowed_peer_ip,
            allow_wildcard_bind: false,
            psk,
            pool_domain,
            stream_name: "AudioBridge".to_string(),
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            advanced: cfg.advanced.clone(),
            exposed_sinks,
        };

        let (receiver, pull_handle) = LiveReceiver::start(rx_cfg)
            .map_err(|e| format!("failed to start LiveReceiver: {e}"))?;

        let stop_pump = Arc::new(AtomicBool::new(false));
        let (pump_thread, kept_pull) = Self::spawn_playback_pump(
            pull_handle,
            Arc::clone(&stop_pump),
            DEFAULT_SAMPLE_RATE,
            DEFAULT_CHANNELS,
        );

        self.active_receiver = Some(ActiveTrayReceiver {
            receiver,
            stop_pump,
            pump_thread,
            _pull_handle: kept_pull,
        });
        self.last_error = None;
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    fn spawn_playback_pump(
        mut pull_handle: ReceiverPullHandle,
        stop_pump: Arc<AtomicBool>,
        sample_rate: u32,
        channels: u8,
    ) -> (Option<JoinHandle<()>>, Option<ReceiverPullHandle>) {
        use audiobridge_core::dsp::f32_to_s16le_interleaved;
        use audiobridge_core::protocol::SampleFormat;
        use audiobridge_engine::linux_audio::PipeWirePlaybackSink;
        use audiobridge_engine::traits::AudioSink;
        use std::time::Duration;

        let Ok(mut sink) = PipeWirePlaybackSink::spawn(sample_rate, channels, None) else {
            return (None, Some(pull_handle));
        };

        let handle = thread::Builder::new()
            .name("audiobridge-tray-playback".to_string())
            .spawn(move || {
                let quantum_samples = 256 * usize::from(channels);
                let mut f32_buf = vec![0.0_f32; quantum_samples];
                let mut s16_buf = Vec::with_capacity(quantum_samples * 2);
                let sleep_dur =
                    Duration::from_micros((256_u64 * 1_000_000) / u64::from(sample_rate));
                while !stop_pump.load(Ordering::Acquire) {
                    if pull_handle.available_frames() >= 256 {
                        pull_handle.pull_interleaved(&mut f32_buf);
                        f32_to_s16le_interleaved(&f32_buf, &mut s16_buf);
                        if sink
                            .write_pcm(sample_rate, channels, SampleFormat::S16Le, &s16_buf)
                            .is_err()
                        {
                            break;
                        }
                    } else {
                        thread::sleep(sleep_dur);
                    }
                }
            })
            .ok();

        (handle, None)
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn_playback_pump(
        pull_handle: ReceiverPullHandle,
        _stop_pump: Arc<AtomicBool>,
        _sample_rate: u32,
        _channels: u8,
    ) -> (Option<JoinHandle<()>>, Option<ReceiverPullHandle>) {
        (None, Some(pull_handle))
    }

    fn resolve_local_exposed_sinks(rules: &[String]) -> Vec<ExposedSink> {
        if rules.is_empty() {
            return Vec::new();
        }
        #[cfg(target_os = "linux")]
        {
            use audiobridge_engine::linux_audio::LinuxSinkEnumerator;
            use audiobridge_engine::traits::SinkEnumerator;
            if let Ok(local) = LinuxSinkEnumerator.enumerate_sinks() {
                let matched = filter_exposed_sinks(&local, rules);
                if !matched.is_empty() {
                    return matched;
                }
            }
        }
        let mut synthetic = Vec::new();
        for rule in rules {
            let trimmed = rule.trim();
            if trimmed.is_empty() {
                continue;
            }
            let slot = (synthetic.len() + 1) as u8;
            let name = if trimmed == "*" {
                "Default Output".to_string()
            } else {
                trimmed.to_string()
            };
            synthetic.push(ExposedSink {
                slot,
                os_id: trimmed.to_string(),
                name,
                sample_rate: DEFAULT_SAMPLE_RATE,
                is_default: slot == 1,
            });
        }
        let _ = filter_exposed_sinks;
        synthetic
    }

    /// Sends a short authenticated A-major verification chime to the currently selected route.
    pub fn send_test_tone(&mut self) -> Result<u64, String> {
        let (peer_id, sink_slot) = match &self.active_route {
            Some(pair) => pair.clone(),
            None => {
                let first = self
                    .peers()
                    .first()
                    .ok_or_else(|| "no peer selected or configured".to_string())?;
                (first.id.clone(), first.static_sink_slot.unwrap_or(0))
            }
        };

        let Some(ref mut controller) = self.controller else {
            return Err("no pool configuration loaded".to_string());
        };
        let target = controller
            .build_route_target(&peer_id, sink_slot)
            .map_err(|e| format!("failed to build test-tone route: {e}"))?;
        let frame_count = controller.config().advanced.frame_count;

        let opts = PcmSendOptions {
            target,
            packet_type: PacketType::TestTone,
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            frame_count,
            max_packets: None,
            pace_ms: None,
        };
        let sent = send_test_tone(&opts, 500, 0.25).map_err(|e| {
            let msg = format!("test-tone failed: {e}");
            self.last_error = Some(msg.clone());
            msg
        })?;
        self.last_error = None;
        Ok(sent)
    }

    /// Cleanly stops any active sender and receiver threads.
    pub fn shutdown(&mut self) {
        if let Some(sender) = self.active_sender.take() {
            sender.stop();
        }
        if let Some(receiver) = self.active_receiver.take() {
            receiver.stop();
        }
    }
}

impl Drop for TrayState {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use audiobridge_core::config::{AdvancedConfig, KeyMode, NodeConfig};
    use audiobridge_core::transport::TransportProfile;
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "audiobridge-tray-test-{tag}-{}-{nanos:x}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn free_udp_port() -> u16 {
        UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn tray_state_reload_route_receive_refresh_and_test_tone() {
        let dir = TestDir::new("full");
        let key_path = dir.0.join("tray.key");
        let pool_path = dir.0.join("pool.toml");
        Psk::generate().write_file_atomic(&key_path).unwrap();

        let port = free_udp_port();
        let pool = PoolConfig {
            node: NodeConfig {
                name: "Fedora Desktop".to_string(),
                listen_ip: Some(Ipv4Addr::LOCALHOST),
                listen_port: port,
                expose_sinks: vec!["Desk Speakers".to_string(), "HDMI Monitor".to_string()],
                default_profile: TransportProfile::DirectLan,
            },
            advanced: AdvancedConfig::default(),
            peers: vec![PeerEntry {
                id: "loopback-rx".to_string(),
                name: "Loopback Receiver".to_string(),
                profile: TransportProfile::DirectLan,
                host: "127.0.0.1".to_string(),
                port,
                key_file: Some(key_path),
                key_mode: KeyMode::Pairwise,
                pool_domain: None,
                stream_name: "AudioBridge".to_string(),
                static_sink_slot: None,
            }],
        };
        pool.save_atomic(&pool_path).unwrap();

        let mut state = TrayState::new(pool_path);
        assert!(state.last_error().is_none());
        assert_eq!(state.peers().len(), 1);
        assert_eq!(state.active_route(), Some(("loopback-rx", 0)));
        assert_eq!(state.advanced_summary(), "256f · 25ms · drift:auto · mix");

        // Start local receiver on loopback
        assert!(state.toggle_receive().expect("start receiver"));
        assert!(state.is_receiving());

        // Refresh sinks via authenticated LIST_SINKS over loopback
        let ok_count = state.refresh_all_sinks().expect("refresh sinks");
        assert_eq!(ok_count, 1);
        let sinks = state.sinks_for_peer("loopback-rx");
        assert_eq!(sinks.len(), 2);
        assert_eq!(sinks[0].name, "Desk Speakers");
        assert_eq!(sinks[1].name, "HDMI Monitor");

        // Select slot 2 and verify summary
        state.select_route("loopback-rx", 2).expect("select route");
        assert_eq!(state.active_route(), Some(("loopback-rx", 2)));
        assert!(state.status_summary().contains("HDMI Monitor (#2)"));

        // Toggle send on and hot-switch back to slot 1
        assert!(state.toggle_send().expect("start sender"));
        assert!(state.is_sending());
        state.select_route("loopback-rx", 1).expect("hot-switch");
        assert_eq!(state.sender_stats().unwrap().active_sink_slot, 1);

        // Send test tone to loopback receiver
        let sent = state.send_test_tone().expect("send test tone");
        assert!(sent > 0);
        assert!(state.receiver_stats().is_some());
        assert!(state.tooltip_description().contains("TX+RX"));

        // Stop both
        assert!(!state.toggle_send().expect("stop sender"));
        assert!(!state.toggle_receive().expect("stop receiver"));
        assert!(!state.is_sending());
        assert!(!state.is_receiving());
    }
}
