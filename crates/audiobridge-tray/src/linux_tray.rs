//! Pure-Rust, zero-C-dependency Linux desktop system tray (`ksni` StatusNotifierItem)
//! compatible with KDE Plasma and GNOME (AppIndicator/KStatusNotifierItem).

use crate::state::TrayState;
use audiobridge_core::config::{AdvancedConfig, NodeConfig, PoolConfig};
use audiobridge_core::transport::TransportProfile;
use ksni::blocking::TrayMethods;
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{MenuItem, ToolTip, Tray};
use std::path::Path;
use std::process::Command;

/// KDE Plasma & GNOME StatusNotifierItem tray wrapping [`TrayState`].
pub struct AudioBridgeTray {
    state: TrayState,
}

impl AudioBridgeTray {
    pub fn new(state: TrayState) -> Self {
        Self { state }
    }

    fn open_config_in_editor(&mut self) {
        let path = self.state.config_path().to_path_buf();
        if !path.exists() {
            let starter = PoolConfig {
                node: NodeConfig {
                    name: "Linux Desktop".to_string(),
                    listen_ip: None,
                    listen_port: 6980,
                    expose_sinks: vec!["*".to_string()],
                    default_profile: TransportProfile::TailscaleE2e,
                },
                advanced: AdvancedConfig::default(),
                peers: Vec::new(),
            };
            let _ = starter.save_atomic(&path);
        }
        launch_editor(&path);
    }
}

fn launch_editor(path: &Path) {
    if Command::new("xdg-open").arg(path).spawn().is_ok() {
        return;
    }
    if let Ok(editor) = std::env::var("EDITOR") {
        let trimmed = editor.trim();
        if !trimmed.is_empty() {
            let _ = Command::new(trimmed).arg(path).spawn();
        }
    }
}

impl Tray for AudioBridgeTray {
    fn id(&self) -> String {
        "audiobridge-tray".to_string()
    }

    fn icon_name(&self) -> String {
        "audio-speakers".to_string()
    }

    fn title(&self) -> String {
        "AudioBridge".to_string()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            icon_name: "audio-speakers".to_string(),
            icon_pixmap: Vec::new(),
            title: "AudioBridge".to_string(),
            description: self.state.tooltip_description(),
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let active_route = self
            .state
            .active_route()
            .map(|(id, slot)| (id.to_string(), slot));

        // Build per-peer submenus under "Output Route (Pool)"
        let mut pool_items: Vec<MenuItem<Self>> = Vec::new();
        for peer in self.state.peers() {
            let peer_id = peer.id.clone();
            let mut sink_items: Vec<MenuItem<Self>> = Vec::new();

            let default_checked = active_route
                .as_ref()
                .is_some_and(|(id, slot)| id == &peer_id && *slot == 0);
            let pid_default = peer_id.clone();
            sink_items.push(
                CheckmarkItem {
                    label: "Default Output".to_string(),
                    checked: default_checked,
                    activate: Box::new(move |tray: &mut Self| {
                        let _ = tray.state.select_route(&pid_default, 0);
                    }),
                    ..Default::default()
                }
                .into(),
            );

            for sink in self.state.sinks_for_peer(&peer_id) {
                let slot = sink.slot;
                let checked = active_route
                    .as_ref()
                    .is_some_and(|(id, active_slot)| id == &peer_id && *active_slot == slot);
                let pid_slot = peer_id.clone();
                let label = if sink.default {
                    format!("Slot {slot}: {} (Default)", sink.name)
                } else {
                    format!("Slot {slot}: {}", sink.name)
                };
                sink_items.push(
                    CheckmarkItem {
                        label,
                        checked,
                        activate: Box::new(move |tray: &mut Self| {
                            let _ = tray.state.select_route(&pid_slot, slot);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }

            pool_items.push(
                SubMenu {
                    label: format!("{} ({})", peer.name, peer.profile),
                    submenu: sink_items,
                    ..Default::default()
                }
                .into(),
            );
        }

        if pool_items.is_empty() {
            pool_items.push(
                StandardItem {
                    label: "(No peers configured — edit pool.toml)".to_string(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        pool_items.push(MenuItem::Separator);
        pool_items.push(
            StandardItem {
                label: "Refresh Sinks".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.state.refresh_all_sinks();
                }),
                ..Default::default()
            }
            .into(),
        );

        let mut items: Vec<MenuItem<Self>> = vec![StandardItem {
            label: self.state.status_summary(),
            enabled: false,
            ..Default::default()
        }
        .into()];

        if let Some(err) = self.state.last_error() {
            items.push(
                StandardItem {
                    label: format!("Warning: {err}"),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        items.extend([
            MenuItem::Separator,
            SubMenu {
                label: "Output Route (Pool)".to_string(),
                submenu: pool_items,
                ..Default::default()
            }
            .into(),
            CheckmarkItem {
                label: "Send Audio (PipeWire -> Remote)".to_string(),
                checked: self.state.is_sending(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.state.toggle_send();
                }),
                ..Default::default()
            }
            .into(),
            CheckmarkItem {
                label: "Receive Audio (Remote -> Local Speakers)".to_string(),
                checked: self.state.is_receiving(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.state.toggle_receive();
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Play Test Tone to Selected Peer".to_string(),
                enabled: !self.state.peers().is_empty(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.state.send_test_tone();
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Edit Pool & Advanced Config…".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    tray.open_config_in_editor();
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "Reload Pool Config".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.state.reload_pool();
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit".to_string(),
                activate: Box::new(|tray: &mut Self| {
                    tray.state.shutdown();
                    std::process::exit(0);
                }),
                ..Default::default()
            }
            .into(),
        ]);

        items
    }
}

/// Runs the blocking `ksni` StatusNotifierItem tray event loop on Linux (pure-Rust `zbus`).
pub fn run_tray(state: TrayState) {
    match AudioBridgeTray::new(state).spawn() {
        Ok(_handle) => loop {
            std::thread::park();
        },
        Err(err) => {
            eprintln!("audiobridge-tray D-Bus service error: {err}");
        }
    }
}
