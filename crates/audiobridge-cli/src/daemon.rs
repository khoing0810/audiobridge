//! Multi-device AudioBridge pool daemon & `0600` Unix domain socket JSON-line IPC client.

use crate::net::resolve_exposed_sinks_for_rules;
use audiobridge_core::config::PoolConfig;
use audiobridge_core::crypto::Psk;
use audiobridge_core::protocol::{
    PacketType, SinkDescriptor, DEFAULT_CHANNELS, DEFAULT_SAMPLE_RATE,
};
use audiobridge_core::transport::WireFormat;
use audiobridge_engine::pool::PoolController;
use audiobridge_engine::receiver::{
    LiveReceiver, ReceiverPullHandle, ReceiverStartConfig, ReceiverStats,
};
use audiobridge_engine::sender::{
    send_test_tone, LiveSender, PcmSendOptions, SenderConfig, SenderPushHandle, SenderStats,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_CONTROL_TIMEOUT_MS: u64 = 2_000;

/// Returns the default per-user `0600` Unix control socket path.
pub fn default_control_socket_path() -> PathBuf {
    if let Ok(xdg_runtime) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg_runtime.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("audiobridge")
                .join("daemon.sock");
        }
    }
    std::env::temp_dir().join("audiobridge").join("daemon.sock")
}

/// JSON-line request sent over the `0600` Unix control socket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonCommand {
    Status,
    Switch {
        peer_id: String,
        #[serde(default)]
        sink_slot: u8,
    },
    Sinks {
        peer_id: String,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    StopSend,
    TestTone {
        peer_id: String,
        #[serde(default)]
        sink_slot: u8,
    },
    Shutdown,
}

/// Active output route reported by daemon status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRouteInfo {
    pub peer_id: String,
    pub sink_slot: u8,
}

/// JSON-line response returned by the daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_route: Option<ActiveRouteInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sending: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiving: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_stats: Option<SenderStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_stats: Option<ReceiverStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sinks: Option<Vec<SinkDescriptor>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_sent: Option<u64>,
}

impl DaemonResponse {
    fn error(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            node_name: None,
            active_route: None,
            sending: None,
            receiving: None,
            listen_addr: None,
            peers_count: None,
            sender_stats: None,
            receiver_stats: None,
            sinks: None,
            packets_sent: None,
        }
    }
}

struct DaemonState {
    pool: PoolController,
    sender: Option<(LiveSender, SenderPushHandle)>,
    receiver: Option<(LiveReceiver, ReceiverPullHandle)>,
}

impl DaemonState {
    fn new(config: PoolConfig) -> Result<Self, String> {
        let pool = PoolController::new(config.clone())
            .map_err(|e| format!("failed to initialize pool controller: {e}"))?;

        let receiver = Self::try_start_receiver(&config)?;
        Ok(Self {
            pool,
            sender: None,
            receiver,
        })
    }

    fn try_start_receiver(
        config: &PoolConfig,
    ) -> Result<Option<(LiveReceiver, ReceiverPullHandle)>, String> {
        let Some(listen_ip) = config.node.listen_ip else {
            return Ok(None);
        };

        let wire_format = config.node.default_profile.default_wire_format();
        let (psk, pool_domain, allowed_peer_ip) = if wire_format == WireFormat::Ab01 {
            let peer_with_key = config.peers.iter().find(|p| p.key_file.is_some());
            let Some(peer) = peer_with_key else {
                return Ok(None);
            };
            let key_path = peer.key_file.as_ref().expect("checked is_some");
            let psk = Psk::read_file_strict(key_path)
                .map_err(|e| format!("failed to load receiver PSK {}: {e}", key_path.display()))?;
            (Some(psk), peer.pool_domain.clone(), None)
        } else {
            let allowed = config
                .peers
                .first()
                .and_then(|p| audiobridge_engine::pool::resolve_peer_ipv4(&p.host).ok());
            if allowed.is_none() {
                return Ok(None);
            }
            (None, None, allowed)
        };

        let exposed_sinks =
            resolve_exposed_sinks_for_rules(&config.node.expose_sinks, DEFAULT_SAMPLE_RATE, true);

        let rx_cfg = ReceiverStartConfig {
            profile: config.node.default_profile,
            wire_format,
            bind_ip: listen_ip,
            port: config.node.listen_port,
            allowed_peer_ip,
            allow_wildcard_bind: false,
            psk,
            pool_domain,
            stream_name: "AudioBridge".to_string(),
            sample_rate: DEFAULT_SAMPLE_RATE,
            channels: DEFAULT_CHANNELS,
            advanced: config.advanced.clone(),
            exposed_sinks,
        };

        let pair = LiveReceiver::start(rx_cfg)
            .map_err(|e| format!("failed to start daemon receiver: {e}"))?;
        Ok(Some(pair))
    }

    fn status_response(&self) -> DaemonResponse {
        let active_route = self
            .pool
            .active_route()
            .map(|(peer_id, sink_slot)| ActiveRouteInfo {
                peer_id: peer_id.to_string(),
                sink_slot,
            });
        let sender_stats = self.sender.as_ref().map(|(s, _)| s.stats());
        let receiver_stats = self.receiver.as_ref().map(|(r, _)| r.stats());
        let listen_addr = self
            .receiver
            .as_ref()
            .map(|(r, _)| r.local_addr().to_string());

        DaemonResponse {
            ok: true,
            error: None,
            node_name: Some(self.pool.config().node.name.clone()),
            active_route,
            sending: Some(self.sender.is_some()),
            receiving: Some(self.receiver.is_some()),
            listen_addr,
            peers_count: Some(self.pool.list_peers().len()),
            sender_stats,
            receiver_stats,
            sinks: None,
            packets_sent: None,
        }
    }

    fn handle_command(&mut self, cmd: DaemonCommand) -> (DaemonResponse, bool) {
        match cmd {
            DaemonCommand::Status => (self.status_response(), false),
            DaemonCommand::Switch { peer_id, sink_slot } => {
                let target = match self.pool.build_route_target(&peer_id, sink_slot) {
                    Ok(t) => t,
                    Err(e) => return (DaemonResponse::error(e.to_string()), false),
                };

                if let Some((ref sender, _)) = self.sender {
                    if let Err(e) = sender.switch_target(target) {
                        return (DaemonResponse::error(e.to_string()), false);
                    }
                } else {
                    let adv = &self.pool.config().advanced;
                    let cfg = SenderConfig {
                        target,
                        sample_rate: DEFAULT_SAMPLE_RATE,
                        channels: DEFAULT_CHANNELS,
                        frame_count: adv.frame_count,
                        ring_capacity_frames: adv.ring_capacity_frames,
                    };
                    match LiveSender::start(cfg) {
                        Ok(pair) => self.sender = Some(pair),
                        Err(e) => return (DaemonResponse::error(e.to_string()), false),
                    }
                }
                (self.status_response(), false)
            }
            DaemonCommand::Sinks {
                peer_id,
                timeout_ms,
            } => {
                let timeout = timeout_ms.unwrap_or(DEFAULT_CONTROL_TIMEOUT_MS);
                match self.pool.refresh_peer_sinks(&peer_id, timeout) {
                    Ok(sinks) => {
                        let mut resp = self.status_response();
                        resp.sinks = Some(sinks);
                        (resp, false)
                    }
                    Err(e) => (DaemonResponse::error(e.to_string()), false),
                }
            }
            DaemonCommand::StopSend => {
                if let Some((sender, _)) = self.sender.take() {
                    sender.stop();
                }
                (self.status_response(), false)
            }
            DaemonCommand::TestTone { peer_id, sink_slot } => {
                let target = match self.pool.build_route_target(&peer_id, sink_slot) {
                    Ok(t) => t,
                    Err(e) => return (DaemonResponse::error(e.to_string()), false),
                };
                let opts = PcmSendOptions {
                    target,
                    packet_type: PacketType::TestTone,
                    sample_rate: DEFAULT_SAMPLE_RATE,
                    channels: DEFAULT_CHANNELS,
                    frame_count: self.pool.config().advanced.frame_count,
                    max_packets: None,
                    pace_ms: None,
                };
                match send_test_tone(&opts, 500, 0.25) {
                    Ok(sent) => {
                        let mut resp = self.status_response();
                        resp.packets_sent = Some(sent);
                        (resp, false)
                    }
                    Err(e) => (DaemonResponse::error(e.to_string()), false),
                }
            }
            DaemonCommand::Shutdown => {
                if let Some((sender, _)) = self.sender.take() {
                    sender.stop();
                }
                if let Some((receiver, _)) = self.receiver.take() {
                    receiver.stop();
                }
                (self.status_response(), true)
            }
        }
    }
}

/// Runs the persistent pool daemon serving JSON-line IPC over a `0600` Unix domain socket.
pub fn run_daemon(config_path: &Path, control_socket: &Path) -> Result<(), String> {
    let pool_cfg = PoolConfig::load(config_path)
        .map_err(|e| format!("failed to load pool config {}: {e}", config_path.display()))?;
    let mut state = DaemonState::new(pool_cfg)?;

    if let Some(parent) = control_socket.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create control socket directory {}: {e}",
                    parent.display()
                )
            })?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    if control_socket.exists() {
        let _ = fs::remove_file(control_socket);
    }

    let listener = UnixListener::bind(control_socket).map_err(|e| {
        format!(
            "failed to bind Unix control socket {}: {e}",
            control_socket.display()
        )
    })?;
    fs::set_permissions(control_socket, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to chmod 0600 on {}: {e}", control_socket.display()))?;

    eprintln!(
        "AudioBridge daemon listening on unix:{}",
        control_socket.display()
    );

    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("daemon accept error: {e}");
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let mut line = String::new();
        {
            let mut reader = BufReader::new(&stream);
            if reader.read_line(&mut line).is_err() {
                continue;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let (resp, should_shutdown) = match serde_json::from_str::<DaemonCommand>(trimmed) {
            Ok(cmd) => state.handle_command(cmd),
            Err(e) => (
                DaemonResponse::error(format!("invalid IPC command JSON: {e}")),
                false,
            ),
        };

        if let Ok(mut json) = serde_json::to_string(&resp) {
            json.push('\n');
            let _ = stream.write_all(json.as_bytes());
            let _ = stream.flush();
        }

        if should_shutdown {
            break;
        }
    }

    let _ = fs::remove_file(control_socket);
    Ok(())
}

/// Sends a single JSON-line command to a running `audiobridge daemon` over its Unix socket.
pub fn send_daemon_command(
    control_socket: &Path,
    cmd: &DaemonCommand,
) -> Result<DaemonResponse, String> {
    let mut stream = UnixStream::connect(control_socket).map_err(|e| {
        format!(
            "failed to connect to daemon socket {}: {e}",
            control_socket.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut payload = serde_json::to_string(cmd)
        .map_err(|e| format!("failed to serialize daemon command: {e}"))?;
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| format!("failed to write to daemon socket: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("failed to flush daemon socket: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("failed to read response from daemon socket: {e}"))?;

    let resp: DaemonResponse = serde_json::from_str(resp_line.trim())
        .map_err(|e| format!("invalid JSON response from daemon: {e}"))?;
    Ok(resp)
}
