//! `audiobridge-tray` — Pure-Rust, zero-C-dependency Linux desktop system tray
//! (`ksni` StatusNotifierItem for KDE Plasma & GNOME).

#[cfg(target_os = "linux")]
mod linux_tray;
mod state;

use clap::Parser;
use state::{default_pool_config_path, TrayState};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "audiobridge-tray",
    version,
    about = "Pure-Rust KDE Plasma & GNOME system tray for AudioBridge multi-device audio pools"
)]
struct TrayCli {
    /// Path to `pool.toml` (defaults to `~/.config/audiobridge/pool.toml`)
    #[arg(long)]
    config: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = TrayCli::parse();
    let config_path = cli.config.unwrap_or_else(default_pool_config_path);

    #[cfg(target_os = "linux")]
    {
        let mut state = TrayState::new(config_path);
        let _ = state.refresh_all_sinks();
        linux_tray::run_tray(state);
        ExitCode::SUCCESS
    }

    #[cfg(not(target_os = "linux"))]
    {
        let state = TrayState::new(config_path);
        println!(
            "audiobridge-tray is the Linux (KDE Plasma / GNOME) StatusNotifierItem tray.\n\
             On macOS, please use the native SwiftUI menu-bar app `AudioBridge.app`.\n\
             Config path: {} ({})",
            state.config_path().display(),
            state.status_summary()
        );
        ExitCode::SUCCESS
    }
}
