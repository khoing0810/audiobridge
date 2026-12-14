# AudioBridge

**Zero-`sudo`, ~25 ms latency, end-to-end encrypted bidirectional system-audio streaming and multi-device sink switching for macOS and Linux.**

Route audio between any combination of **macOS 14.2+** and **Linux (PipeWire 1.0+)** devices over Direct LAN or Tailscale — with a single Rust real-time engine, a 100% pure-Rust Linux CLI & KDE/GNOME tray (zero C `-devel` dependencies), and a thin native Swift macOS menu-bar app.

> **Platform Support:** **macOS 14.2+ ↔ Linux**, **Linux ↔ Linux**, **macOS ↔ macOS**. **Windows is not supported yet.**

---

## Highlights (v0.2)

- **Single unified Rust engine:** `audiobridge-core` (`#![forbid(unsafe_code)]`) + `audiobridge-engine` power both Linux and macOS (via `audiobridge-ffi` C-ABI staticlib — zero duplicated crypto).
- **Zero C build dependencies on Linux:** `audiobridge-cli` and `audiobridge-tray` (`ksni` StatusNotifierItem for KDE Plasma / GNOME) build purely with `cargo` — no `libasound2-dev`, GTK, or Qt headers required.
- **Thin native macOS menu-bar app:** `AudioBridge.app` uses macOS 14.2+ CoreAudio Process Tap (`AudioHardwareCreateProcessTap`) — zero `sudo`, zero virtual HAL audio driver.
- **Real-time low-latency (~25 ms) pipeline:** Lock-free `rtrb` SPSC ring buffers, zero-alloc `AeadInPlace` framing, and an adaptive PI clock-drift resampler that eliminates long-run underrun/overrun glitches.
- **Multi-device / multi-sink pool switching (`<10 ms` hot-switch):** Query authenticated peers' exposed outputs (`LIST_SINKS`) and switch active `(peer, sink_slot)` instantly from the CLI, Linux tray, or macOS menu bar without restarting capture.
- **Pragmatic security:** Mandatory `AB01` AEAD (`ChaCha20-Poly1305` + `HKDF-SHA256` + 64-pkt anti-replay + ±30 s clock skew) on Direct LAN (`lan`) and Tailscale E2E (`tailscale-e2e`), plus a zero-daemon `tailscale-vban` fast-path delegating transport encryption cleanly to WireGuard.

---

## Multi-Device / Multi-Sink Pool Quickstart

Use a pool when you want to switch between multiple machines or multiple speakers (e.g., Desk Speakers, HDMI Monitor, Living Room Linux, MacBook AirPods) on the fly.

### 1. Build & Install (Zero `sudo`, Zero C Deps on Linux)

```bash
# Linux & macOS — installs CLI + pure-Rust tray (Linux)
cargo build --release --workspace
install -Dm755 target/release/audiobridge ~/.local/bin/audiobridge
install -Dm755 target/release/audiobridge-tray ~/.local/bin/audiobridge-tray   # Linux

# macOS — builds libaudiobridge_ffi.a + signed AudioBridge.app via swiftc
cd macos && ./build-app.sh
```

### 2. Initialize Your Node & Add Peers

```bash
# Create ~/.config/audiobridge/pool.toml (mode 0600) exposing selected local sinks
audiobridge pool init \
  --name "Fedora Studio" \
  --listen-ip 100.64.0.10 \
  --profile tailscale-e2e \
  --expose-sinks "alsa_output.usb-Focusrite_Scarlett_2i2-00.analog-stereo"

# Discover Tailscale peers on your tailnet (or inspect linux/templates/pool.toml.example)
audiobridge pool discover

# Add a remote peer (generates/references a 0600 pairwise PSK)
audiobridge pool add \
  --id macbook-ts \
  --name "MacBook Pro" \
  --profile tailscale-e2e \
  --host 100.64.0.20 \
  --key-file ~/.config/audiobridge/keys/macbook-ts.key
```

Transfer the `0600` key file out-of-band (e.g., via SSH stdin or AirDrop) to the peer and keep permissions `chmod 600`. See [`linux/templates/pool.toml.example`](linux/templates/pool.toml.example) for a complete annotated `pool.toml` covering `lan`, `tailscale-e2e`, and `tailscale-vban` peers.

### 3. Start the Daemon & Switch Sinks Live

```bash
# Start bidirectional pool daemon (or enable systemd user units below)
audiobridge daemon --config ~/.config/audiobridge/pool.toml

# Query authenticated remote sinks exposed by peers
audiobridge sinks --config ~/.config/audiobridge/pool.toml

# Hot-switch active output (<10 ms, zero capture restart)
audiobridge switch macbook-ts --slot 1
```

- **Linux GUI Picker:** Run `audiobridge-tray --config ~/.config/audiobridge/pool.toml` (or install `linux/templates/audiobridge-daemon.service.tmpl` and `linux/templates/audiobridge-tray.service.tmpl` under `~/.config/systemd/user/`).
- **macOS GUI Picker:** Open `AudioBridge.app` and select any peer/sink directly from the menu bar.

---

## Transport Modes & Single-Link Setup

| Profile | Network | Wire Format | Security Layer | Supported Directions |
|---|---|---|---|---|
| `lan` | Direct LAN Unicast | **`AB01` (mandatory)** | App-layer `ChaCha20-Poly1305` + `HKDF-SHA256` + anti-replay | `macOS ↔ Linux`, `Linux ↔ Linux`, `macOS ↔ macOS` |
| `tailscale-e2e` | Tailscale (`100.64.0.0/10`) | **`AB01` (mandatory)** | WireGuard + `AB01` AEAD (pairwise PSK default or shared pool key) | `macOS ↔ Linux`, `Linux ↔ Linux`, `macOS ↔ macOS` |
| `tailscale-vban` | Tailscale (`100.64.0.0/10`) | `VBAN` (28 B header) | Deferred to WireGuard + strict `100.64.0.0/10` IP pinning | `macOS/Linux → Linux` (zero receiver daemon!) |

> **Fail-closed defaults:** Plaintext `VBAN` is refused on `lan`. Tailscale profiles refuse `0.0.0.0` and non-`100.64.0.0/10` IPs.

### Linux Single-Link Installer Scripts (Zero `sudo`, `--dry-run` Supported)

- **Receive on Linux** (from macOS or another Linux host):
  ```bash
  # Direct LAN (mandatory AB01 AEAD):
  ./linux/install-receiver.sh \
    --profile lan \
    --bind-ip 192.168.1.50 \
    --peer-ip 192.168.1.42 \
    --expose-sinks "alsa_output.usb" \
    --contention-policy mix

  # Tailscale E2E (WireGuard + AB01 AEAD):
  ./linux/install-receiver.sh \
    --profile tailscale-e2e \
    --bind-ip 100.64.0.10 \
    --peer-ip 100.64.0.20

  # Tailscale Native VBAN Fast-Path (zero daemon, direct into PipeWire):
  ./linux/install-receiver.sh \
    --profile tailscale-vban \
    --bind-ip 100.64.0.10 \
    --peer-ip 100.64.0.20
  ```

- **Send from Linux** (to macOS or another Linux host — installs the **"AudioBridge Remote Speakers"** PipeWire virtual sink):
  ```bash
  # Direct LAN (mandatory AB01 AEAD):
  ./linux/install-sender.sh \
    --profile lan \
    --peer-ip 192.168.1.42 \
    --key-file ~/.config/audiobridge/peer.key

  # Tailscale E2E (WireGuard + AB01 AEAD):
  ./linux/install-sender.sh \
    --profile tailscale-e2e \
    --bind-ip 100.64.0.10 \
    --peer-ip 100.64.0.20 \
    --key-file ~/.config/audiobridge/peer.key
  ```
  Then pick **AudioBridge Remote Speakers** in KDE/GNOME Sound Settings to stream without playing on local PC speakers.

---

## `[advanced]` Settings Reference

All `[advanced]` knobs live in `pool.toml` (and are generated with safe defaults by `linux/install-*.sh`) and are strictly bounds-checked by `audiobridge-core`:

| Key | Default | Allowed Values / Range | Purpose |
|---|---|---|---|
| `frame_count` | `256` | `128`, `256`, `288` | Frames per UDP packet (`256` @ 48 kHz stereo = `5.33 ms`, `1088 B` AB01 <= `1232 B` MTU). |
| `target_latency_ms` | `25` | `10..=100` | Target jitter-buffer fill level in milliseconds. |
| `ring_capacity_frames` | `4096` | Power of 2 in `1024..=32768` | Bounded lock-free `rtrb` SPSC ring capacity in frames. |
| `drift_compensation` | `"auto"` | `"auto"`, `"off"` | Adaptive PI clock-drift resampler for independent hardware clocks. |
| `max_drift_ppm` | `500` | `50..=1000` | Maximum resampling correction rate in parts per million. |
| `max_clock_skew_sec` | `30` | `5..=120` | Maximum allowed UTC timestamp skew in `AB01` headers. |
| `hkdf_rate_limit_per_sec` | `8` | `1..=64` | Pre-auth token-bucket cap on uncached `session_id` HKDF derivations/sec. |
| `sink_switch_rate_limit_per_sec` | `2` | `1..=10` | Maximum authenticated sink-slot retargets per second. |
| `contention_policy` | `"mix"` | `"mix"`, `"reject-busy"`, `"last-sender-wins"` | Behavior when multiple authenticated peers stream to the same sink. |
| `max_concurrent_senders` | `4` | `1..=8` | Maximum simultaneous senders mixed into one output sink. |

---

## Security & Architecture Docs

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — 5-crate unified architecture, pool switching flow, and design rationale.
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — `AB01` & `VBAN` wire format, `LIST_SINKS`/`PING` control packets, key schedule, and verification order.
- [`docs/SECURITY.md`](docs/SECURITY.md) — 14-row threat model, key hygiene, acoustic safety, and systemd sandboxing.

---

## Building & Testing

```bash
# Run the full verification suite (Rust workspace, macOS app/FFI on macOS, shell checks, UDP interop)
./tests/run_all.sh

# Pure-Rust workspace checks (Linux requires ZERO -devel C packages)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# macOS native app + FFI interop binary (macOS 14.2+)
cd macos && ./build-app.sh

# Cross-language UDP protocol & security interop suite
python3 tests/interop_test.py
```

---

## License

MIT — see [`LICENSE`](LICENSE).
