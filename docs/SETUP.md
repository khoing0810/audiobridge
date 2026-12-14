# AudioBridge Setup Guide

This guide explains how to install AudioBridge on macOS and Linux, pair two peers, verify audio playback, and switch sinks.

## Approved Terms

This guide uses these terms consistently:

- **peer**: A remote computer configured in `pool.toml`.
- **sink**: An audio output device such as speakers or headphones.
- **pool**: The group of peers configured in `~/.config/audiobridge/pool.toml`.
- **key file**: A `0600` pre-shared key file used for `AB01` authentication and encryption.
- **profile**: A transport security mode: `lan`, `tailscale-e2e`, or `tailscale-vban`.
- **sender**: A peer that captures and transmits audio.
- **receiver**: A peer that authenticates and plays incoming audio.

---

## 1. Prerequisites

| Component | Requirement | Notes |
|---|---|---|
| macOS | macOS 14.2 or later | Uses CoreAudio Process Tap (`AudioHardwareCreateProcessTap`). No `sudo` or virtual audio driver required. |
| Linux | PipeWire 1.0 or later | Requires `pipewire`, `pactl`, and `systemd --user`. No `sudo` or C `-devel` packages required. |
| Binaries | GitHub Release tarball or Rust 1.80+ | Prebuilt archives are published on `v*` tags: `audiobridge-VERSION-macos-arm64.tar.gz`, `audiobridge-VERSION-linux-x86_64.tar.gz`, and `SHA256SUMS.txt`. |
| Tailscale | Optional (required for `tailscale-e2e` and `tailscale-vban`) | Peers must have IPv4 addresses inside `100.64.0.0/10`. |

> **NOTE:** Windows is not supported yet. Supported pairs are macOS to Linux, Linux to macOS, Linux to Linux, and macOS to macOS.

---

## 2. Install on macOS

You can install from source or from a prebuilt GitHub Release tarball. Both methods run without `sudo`.

### Option A: Install from Source

1. Clone the repository and open the project directory.
   ```bash
   git clone <REPO_URL> audiobridge
   cd audiobridge
   ```
2. Preview the installation plan with `--dry-run`.
   ```bash
   ./macos/install-app.sh --dry-run
   ```
3. Build and install `AudioBridge.app` and the `audiobridge` CLI.
   ```bash
   ./macos/install-app.sh
   ```

By default, `./macos/install-app.sh` installs `AudioBridge.app` to `~/Applications` (or `--install-dir`), installs the CLI to `~/.local/bin` (or `--bin-dir`), and registers a `0600` user LaunchAgent.

### Option B: Install from a Prebuilt Release Tarball

1. Download `audiobridge-VERSION-macos-arm64.tar.gz` and `SHA256SUMS.txt` from GitHub Releases.
2. Verify the archive checksum.
   ```bash
   shasum -a 256 -c SHA256SUMS.txt --ignore-missing
   ```
3. Extract the archive and open the extracted directory.
   ```bash
   tar -xzf audiobridge-VERSION-macos-arm64.tar.gz
   cd audiobridge-VERSION-macos-arm64
   ```
4. Install the prebuilt bundle without compiling.
   ```bash
   ./macos/install-app.sh --skip-build
   ```

### Useful `macos/install-app.sh` Flags

| Flag | Purpose |
|---|---|
| `--install-dir <DIR>` | Set the destination folder for `AudioBridge.app`. |
| `--bin-dir <DIR>` | Set the destination folder for the `audiobridge` binary. |
| `--auto-send` / `--no-auto-send` | Enable or disable automatic sending on app launch. |
| `--auto-receive` / `--no-auto-receive` | Enable or disable automatic receiving on app launch. |
| `--no-launchagent` | Skip installing the login LaunchAgent plist. |
| `--skip-build` | Install prebuilt artifacts from a Release tarball without running `cargo` or `swiftc`. |
| `--dry-run` | Print planned actions without modifying files. |
| `--uninstall` | Remove the app, LaunchAgent, and installed binary. |

### Grant macOS System Audio Recording Permission

macOS requires one-time consent before CoreAudio Process Tap can capture system audio.

1. Open `AudioBridge.app`.
2. Start streaming or click **Test** to trigger the permission prompt.
3. Click **Allow** when macOS asks for System Audio Recording permission.
4. If you dismissed the prompt, open **System Settings -> Privacy & Security -> Screen & System Audio Recording**.
5. Enable **AudioBridge** under **System Audio Recording Only**.
6. Quit and reopen `AudioBridge.app`.

> **NOTE:** macOS shows a standard menu-bar indicator while audio capture is active.

---

## 3. Install on Linux

Linux installation requires zero `sudo` and zero C `-devel` libraries.

### Step 3.1: Install the Binaries

#### Option A: Build from Source

1. Build the workspace in release mode.
   ```bash
   cargo build --release --workspace
   ```
2. Install `audiobridge` and `audiobridge-tray` into `~/.local/bin`.
   ```bash
   install -Dm755 target/release/audiobridge ~/.local/bin/audiobridge
   install -Dm755 target/release/audiobridge-tray ~/.local/bin/audiobridge-tray
   ```

#### Option B: Install from a Prebuilt Release Tarball

1. Download `audiobridge-VERSION-linux-x86_64.tar.gz` and `SHA256SUMS.txt` from GitHub Releases.
2. Verify the archive checksum.
   ```bash
   sha256sum -c SHA256SUMS.txt --ignore-missing
   ```
3. Extract the archive and install both binaries.
   ```bash
   tar -xzf audiobridge-VERSION-linux-x86_64.tar.gz
   install -Dm755 audiobridge-VERSION-linux-x86_64/audiobridge ~/.local/bin/audiobridge
   install -Dm755 audiobridge-VERSION-linux-x86_64/audiobridge-tray ~/.local/bin/audiobridge-tray
   ```

### Step 3.2: Configure PipeWire Loopback and Virtual Sink

PipeWire `vban-loopback` feeds decrypted PCM from `audiobridge` into PipeWire over `127.0.0.1` with zero xruns. The virtual sink (**AudioBridge Remote Speakers**) lets you route Linux audio to a peer without playing on local speakers.

1. Generate the PipeWire loopback receiver drop-in (`127.0.0.1:6980`, or omit `--port` for default `16980`).
   ```bash
   mkdir -p ~/.config/pipewire/pipewire.conf.d
   audiobridge pipewire-config \
     --mode loopback \
     --bind-ip 127.0.0.1 \
     --port 6980 \
     --output ~/.config/pipewire/pipewire.conf.d/90-audiobridge-vban-loopback.conf
   ```
2. Generate the PipeWire virtual sink drop-in (**AudioBridge Remote Speakers**).
   ```bash
   audiobridge pipewire-config \
     --mode virtual-sink \
     --output ~/.config/pipewire/pipewire.conf.d/90-audiobridge-virtual-sink.conf
   ```
3. Restart user-space PipeWire to load both drop-in files.
   ```bash
   systemctl --user restart pipewire pipewire-pulse wireplumber
   ```

> **CAUTION:** Do not bind both `tailscale-vban` and `vban-loopback` to port `6980` on the same IP. Use the default loopback port `16980` if `tailscale-vban` uses `6980`.

> **NOTE:** For single-link setups, `./linux/install-receiver.sh` and `./linux/install-sender.sh` write these PipeWire files and systemd units automatically. Both scripts support `--dry-run`.

### Step 3.3: Enable Systemd User Units

Use `audiobridge-daemon.service` and `audiobridge-tray.service` for a multi-peer pool. Use `audiobridge-recv.service` (and optionally `audiobridge-send.service`) for a single-link receiver.

1. Create the user systemd directory.
   ```bash
   mkdir -p ~/.config/systemd/user
   ```
2. Generate the pool daemon unit and tray unit.
   ```bash
   audiobridge systemd-unit \
     --role daemon \
     --config ~/.config/audiobridge/pool.toml \
     --bin ~/.local/bin/audiobridge \
     --output ~/.config/systemd/user/audiobridge-daemon.service

   audiobridge systemd-unit \
     --role tray \
     --config ~/.config/audiobridge/pool.toml \
     --bin ~/.local/bin/audiobridge-tray \
     --output ~/.config/systemd/user/audiobridge-tray.service
   ```
   For a single-link receiver instead of a pool daemon, generate `audiobridge-recv.service`:
   ```bash
   audiobridge systemd-unit \
     --role recv \
     --config ~/.config/audiobridge/receiver.toml \
     --bin ~/.local/bin/audiobridge \
     --output ~/.config/systemd/user/audiobridge-recv.service
   ```
3. Reload systemd and enable the units.
   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now audiobridge-daemon.service audiobridge-tray.service
   ```

---

## 4. Pair Two Peers

Use `./scripts/pair-peers.sh` to generate a `0600` key file, write `~/.config/audiobridge/pool.toml`, and optionally configure the remote peer over SSH.

> **WARNING:** Never pass raw key bytes on a command line or copy a key file over an unencrypted channel. Keep key file permissions set to `0600`.

### Option A: Tailscale E2E with Encrypted SSH Key Copy (Fast Path)

This example pairs `mac-host` (`100.64.0.20`) with `linux-host` (`100.64.0.10`) over `tailscale-e2e`.

1. Preview the pairing plan with `--dry-run`.
   ```bash
   ./scripts/pair-peers.sh \
     --profile tailscale-e2e \
     --local-id mac-host \
     --local-name "Mac Host" \
     --local-ip 100.64.0.20 \
     --peer-id linux-host \
     --peer-name "Linux Host" \
     --peer-ip 100.64.0.10 \
     --port 6981 \
     --expose-sinks "*" \
     --ssh-target alice@linux-host \
     --configure-remote \
     --dry-run
   ```
2. Run the command without `--dry-run`.
   ```bash
   ./scripts/pair-peers.sh \
     --profile tailscale-e2e \
     --local-id mac-host \
     --local-name "Mac Host" \
     --local-ip 100.64.0.20 \
     --peer-id linux-host \
     --peer-name "Linux Host" \
     --peer-ip 100.64.0.10 \
     --port 6981 \
     --expose-sinks "*" \
     --ssh-target alice@linux-host \
     --configure-remote
   ```
3. Restart `audiobridge-daemon.service` on `linux-host` and reopen `AudioBridge.app` on `mac-host`.

`--ssh-target` streams the `0600` key file to the peer over SSH stdin without writing plaintext keys to command arguments. `--configure-remote` updates the peer's `pool.toml`.

### Option B: Direct LAN with Manual Out-of-Band Key Transfer

This example pairs `mac-host` (`192.168.1.42`) with `linux-host` (`192.168.1.50`) over `lan`.

1. Run `./scripts/pair-peers.sh` on `mac-host` without `--ssh-target`.
   ```bash
   ./scripts/pair-peers.sh \
     --profile lan \
     --local-id mac-host \
     --local-name "Mac Host" \
     --local-ip 192.168.1.42 \
     --peer-id linux-host \
     --peer-name "Linux Host" \
     --peer-ip 192.168.1.50 \
     --port 6981 \
     --expose-sinks "*"
   ```
2. Copy `~/.config/audiobridge/keys/linux-host.key` to `linux-host` through an encrypted out-of-band channel (for example, `ssh` stdin or an encrypted USB drive).
   ```bash
   ssh alice@linux-host 'umask 077 && mkdir -p ~/.config/audiobridge/keys && cat > ~/.config/audiobridge/keys/mac-host.key' \
     < ~/.config/audiobridge/keys/linux-host.key
   ```
3. Verify the key file mode on `linux-host` is `0600`.
   ```bash
   chmod 600 ~/.config/audiobridge/keys/mac-host.key
   ```
4. Initialize `pool.toml` and register `mac-host` on `linux-host`.
   ```bash
   audiobridge pool init \
     --output ~/.config/audiobridge/pool.toml \
     --name "Linux Host" \
     --listen-ip 192.168.1.50 \
     --profile lan \
     --expose-sinks "*"

   audiobridge pool add \
     --config ~/.config/audiobridge/pool.toml \
     --id mac-host \
     --name "Mac Host" \
     --profile lan \
     --host 192.168.1.42 \
     --port 6981 \
     --key-file ~/.config/audiobridge/keys/mac-host.key
   ```

---

## 5. Verify the Connection

Run these checks after both peers are running.

1. Run `audiobridge doctor` on each peer to check configuration, key file permissions, and audio tools.
   ```bash
   audiobridge doctor --config ~/.config/audiobridge/pool.toml
   ```
2. Send an authenticated `PING` to the peer and confirm round-trip latency.
   ```bash
   audiobridge ping --config ~/.config/audiobridge/pool.toml --peer linux-host
   ```
3. Query the peer's exposed sinks via authenticated `LIST_SINKS`.
   ```bash
   audiobridge sinks --config ~/.config/audiobridge/pool.toml --peer linux-host
   ```
4. Send a test chime from the macOS menu bar (**Send Test Tone**) or from the CLI.
   ```bash
   audiobridge test-tone --config ~/.config/audiobridge/pool.toml --peer linux-host
   ```
5. On Linux, run `pw-top` during playback and verify that `ERR` stays at `0` for `audiobridge-loopback-recv`.
   ```bash
   pw-top
   ```

> **NOTE:** Unauthenticated `PING` and `LIST_SINKS` packets are dropped silently. A timeout usually indicates a key mismatch, wrong IP, or blocked UDP port.

---

## 6. Switch Sinks and Tune `[advanced]` Settings

### Switch Sinks Live

Active sink switching takes less than 10 ms and does not restart audio capture.

- **CLI:** Run `audiobridge switch` against the running daemon.
  ```bash
  audiobridge switch --peer linux-host --sink-slot 1
  ```
- **macOS menu bar:** Click the `AudioBridge.app` menu-bar icon and select a peer and sink.
- **Linux system tray:** Click the `audiobridge-tray` icon in KDE Plasma or GNOME and select a peer and sink.
- **Linux audio routing:** Select **AudioBridge Remote Speakers** in KDE or GNOME Sound Settings to send Linux desktop audio to the active peer.

### Tune `[advanced]` Settings

Edit the `[advanced]` section in `~/.config/audiobridge/pool.toml` to tune latency, jitter tolerance, and contention behavior. All values are bounds-checked at startup.

| Key | Default | Allowed Range | When to Change |
|---|---|---|---|
| `frame_count` | `256` | `128`, `256`, `288` | Lower to `128` for lower latency on clean wired LAN. Keep `256` (`1088 B` AB01) for Tailscale MTU safety. |
| `target_latency_ms` | `25` | `10..=100` | Raise to `35`–`50` on high-jitter Wi-Fi links. |
| `ring_capacity_frames` | `4096` | Power of 2 in `1024..=32768` | Increase if `target_latency_ms` exceeds `50`. |
| `drift_compensation` | `"auto"` | `"auto"`, `"off"` | Keep `"auto"` so the PI resampler corrects clock drift between independent DACs. |
| `max_drift_ppm` | `500` | `50..=1000` | Keep default unless hardware clocks drift heavily. |
| `max_clock_skew_sec` | `30` | `5..=120` | Keep NTP active on both peers before raising this value. |
| `hkdf_rate_limit_per_sec` | `8` | `1..=64` | Keep default to prevent uncached session HKDF DoS. |
| `sink_switch_rate_limit_per_sec` | `2` | `1..=10` | Raise only if automated scripts switch sinks faster than twice per second. |
| `contention_policy` | `"mix"` | `"mix"`, `"reject-busy"`, `"last-sender-wins"` | Set `"reject-busy"` or `"last-sender-wins"` if only one sender should play at a time. |
| `max_concurrent_senders` | `4` | `1..=8` | Lower if CPU budget is tight during multi-sender mixing. |

Restart `audiobridge-daemon.service` (Linux) or reopen `AudioBridge.app` (macOS) after editing `pool.toml`.

---

## 7. Uninstall Cleanly

### Uninstall on macOS

1. Run the uninstaller script.
   ```bash
   ./macos/install-app.sh --uninstall
   ```
2. Optionally remove local configuration and key files.
   ```bash
   rm -rf ~/.config/audiobridge
   ```

### Uninstall on Linux

1. Stop and disable all AudioBridge user services.
   ```bash
   systemctl --user disable --now \
     audiobridge-daemon.service \
     audiobridge-tray.service \
     audiobridge-recv.service \
     audiobridge-send.service 2>/dev/null || true
   ```
2. Remove the unit files and PipeWire drop-in files.
   ```bash
   rm -f ~/.config/systemd/user/audiobridge-*.service
   rm -f ~/.config/pipewire/pipewire.conf.d/90-audiobridge-*.conf
   ```
3. Reload systemd and restart PipeWire.
   ```bash
   systemctl --user daemon-reload
   systemctl --user restart pipewire pipewire-pulse wireplumber
   ```
4. Remove the installed binaries and optional config directory.
   ```bash
   rm -f ~/.local/bin/audiobridge ~/.local/bin/audiobridge-tray
   rm -rf ~/.config/audiobridge
   ```

---

## 8. Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| macOS captures silence or fails to start Process Tap | System Audio Recording (TCC) permission was denied or revoked. | Open **System Settings -> Privacy & Security -> Screen & System Audio Recording**, enable **AudioBridge** under **System Audio Recording Only**, then quit and reopen `AudioBridge.app`. |
| `audiobridge pool discover` returns no peers | Tailscale daemon is stopped, not logged in, or `tailscale` CLI is not in `PATH`. | Run `tailscale status` to confirm connectivity and verify each peer has a `100.64.0.0/10` IPv4 address. |
| Crackling audio or growing `ERR` count in `pw-top` on Linux | Receiver uses `pw-cat` subprocess piping instead of PipeWire `vban-loopback`, or jitter buffer is too small. | Configure PipeWire `vban-loopback` (`90-audiobridge-vban-loopback.conf`) with `--output vban-loopback`, restart PipeWire, and confirm `ERR = 0` in `pw-top`. Raise `target_latency_ms` to `35` on noisy Wi-Fi. |
| Startup fails with key file permission error | Key file has group or world permissions (`mode & 0o077 != 0`). | Run `chmod 600 ~/.config/audiobridge/keys/*.key` and `chmod 600 ~/.config/audiobridge/pool.toml`, then verify with `audiobridge doctor`. |
| `audiobridge ping` or `sinks` times out on `lan` | Host firewall blocks incoming UDP port `6981`, or peer IPs do not match. | Allow UDP `6981` from the peer LAN IP (for example, `192.168.1.42` or `192.168.1.50`) on the receiver firewall. Confirm both peers share the exact same key file and synced UTC clocks. |
