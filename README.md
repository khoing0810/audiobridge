# AudioBridge

AudioBridge streams low-latency (~25 ms), end-to-end encrypted system audio between **macOS 14.2+** and **Linux (PipeWire 1.0+)** peers without `sudo`.

A single Rust real-time engine powers the pure-Rust Linux CLI and tray (`audiobridge`, `audiobridge-tray`) and the native Swift macOS menu-bar app (`AudioBridge.app`).

> **Start Here:** Read the step-by-step [**Setup Guide (`docs/SETUP.md`)**](docs/SETUP.md) for macOS installation, Linux PipeWire loopback setup, peer pairing, verification, and troubleshooting.

> **NOTE:** Supported pairs are **macOS 14.2+ <-> Linux**, **Linux <-> Linux**, and **macOS <-> macOS**. Windows is not supported yet.

---

## Key Capabilities (v0.2)

- **Unified Rust engine:** `audiobridge-core` (`#![forbid(unsafe_code)]`) and `audiobridge-engine` power both Linux and macOS (via `audiobridge-ffi`). Crypto code is never duplicated.
- **Zero C dependencies on Linux:** `audiobridge` and `audiobridge-tray` (`ksni` StatusNotifierItem for KDE Plasma and GNOME) compile with `cargo` alone. No `libasound2-dev`, GTK, or Qt headers are required.
- **Native macOS menu-bar app:** `AudioBridge.app` uses macOS 14.2+ CoreAudio Process Tap (`AudioHardwareCreateProcessTap`) with zero `sudo` and no virtual HAL driver.
- **Low-latency real-time pipeline (~25 ms):** Lock-free `rtrb` SPSC ring buffers, zero-allocation `AeadInPlace` framing, and an adaptive PI clock-drift resampler prevent long-run drift glitches.
- **Live multi-sink pool switching (<10 ms):** Query authenticated peers with `LIST_SINKS` and switch `(peer, sink_slot)` from the CLI, Linux tray, or macOS menu bar without restarting capture.
- **Fail-closed security:** `lan` and `tailscale-e2e` enforce `AB01` AEAD (`ChaCha20-Poly1305` + `HKDF-SHA256` + 64-packet anti-replay + ±30 s clock skew). `tailscale-vban` provides a zero-daemon Linux receiver path backed by WireGuard.

---

## Quickstart

### 1. Install Binaries (Prebuilt Release or Source)

Prebuilt archives are published on GitHub Releases for every `v*` tag:
- `audiobridge-VERSION-macos-arm64.tar.gz`
- `audiobridge-VERSION-linux-x86_64.tar.gz`
- `SHA256SUMS.txt`

**macOS (one command):**

```bash
# Build and install AudioBridge.app, CLI, and LaunchAgent
./macos/install-app.sh

# Or install from an extracted GitHub Release tarball without building
./macos/install-app.sh --skip-build
```

**Linux (zero `sudo`, zero C `-devel` packages):**

```bash
cargo build --release --workspace
install -Dm755 target/release/audiobridge ~/.local/bin/audiobridge
install -Dm755 target/release/audiobridge-tray ~/.local/bin/audiobridge-tray
```

See [`docs/SETUP.md`](docs/SETUP.md) for PipeWire `vban-loopback`, virtual sink, and `systemd --user` setup.

### 2. Pair Two Peers

Use `./scripts/pair-peers.sh` to create a `0600` key file, write `pool.toml`, and optionally configure the peer over SSH:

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

Add `--dry-run` to inspect planned changes before writing files. Omit `--ssh-target` to transfer the `0600` key file manually.

Or configure a pool manually with the CLI:

```bash
# Create ~/.config/audiobridge/pool.toml (mode 0600)
audiobridge pool init \
  --output ~/.config/audiobridge/pool.toml \
  --name "Linux Host" \
  --listen-ip 100.64.0.10 \
  --profile tailscale-e2e \
  --expose-sinks "alsa_output.usb-Focusrite_Scarlett_2i2-00.analog-stereo"

# Discover Tailscale peers on your tailnet
audiobridge pool discover

# Register a peer with a 0600 pairwise key file
audiobridge pool add \
  --config ~/.config/audiobridge/pool.toml \
  --id mac-host \
  --name "Mac Host" \
  --profile tailscale-e2e \
  --host 100.64.0.20 \
  --key-file ~/.config/audiobridge/keys/mac-host.key
```

See [`linux/templates/pool.toml.example`](linux/templates/pool.toml.example) for an annotated `pool.toml` covering `lan`, `tailscale-e2e`, and `tailscale-vban`.

### 3. Run the Daemon and Switch Sinks

```bash
# Start the bidirectional pool daemon
audiobridge daemon --config ~/.config/audiobridge/pool.toml

# Verify connectivity and list exposed sinks on a peer
audiobridge ping --config ~/.config/audiobridge/pool.toml --peer mac-host
audiobridge sinks --config ~/.config/audiobridge/pool.toml --peer mac-host

# Switch active sink live (<10 ms, zero capture restart)
audiobridge switch --peer mac-host --sink-slot 1
```

- **Linux tray:** Run `audiobridge-tray --config ~/.config/audiobridge/pool.toml` or enable `audiobridge-daemon.service` and `audiobridge-tray.service` under `~/.config/systemd/user/`.
- **macOS menu bar:** Open `AudioBridge.app` and select a peer and sink from the menu bar.

---

## Transport Profiles

| Profile | Network | Wire Format | Security Layer | Supported Directions |
|---|---|---|---|---|
| `lan` | Direct LAN Unicast | **`AB01` (mandatory)** | App-layer `ChaCha20-Poly1305` + `HKDF-SHA256` + anti-replay | `macOS <-> Linux`, `Linux <-> Linux`, `macOS <-> macOS` |
| `tailscale-e2e` | Tailscale (`100.64.0.0/10`) | **`AB01` (mandatory)** | WireGuard + `AB01` AEAD (pairwise PSK default or shared pool key) | `macOS <-> Linux`, `Linux <-> Linux`, `macOS <-> macOS` |
| `tailscale-vban` | Tailscale (`100.64.0.0/10`) | `VBAN` (28 B header) | WireGuard + strict `100.64.0.0/10` IP pinning | `macOS/Linux -> Linux` (zero receiver daemon) |

> **WARNING:** Plaintext `VBAN` is refused on `lan`. Tailscale profiles refuse `0.0.0.0` and any IP outside `100.64.0.0/10`.

### Linux Single-Link Installer Scripts

Both scripts run without `sudo` and support `--dry-run`.

**Install a Linux receiver:**

```bash
# Direct LAN (mandatory AB01 AEAD)
./linux/install-receiver.sh \
  --profile lan \
  --bind-ip 192.168.1.50 \
  --peer-ip 192.168.1.42 \
  --expose-sinks "alsa_output.usb" \
  --contention-policy mix

# Tailscale E2E (WireGuard + AB01 AEAD)
./linux/install-receiver.sh \
  --profile tailscale-e2e \
  --bind-ip 100.64.0.10 \
  --peer-ip 100.64.0.20

# Tailscale VBAN fast path (zero daemon, direct into PipeWire)
./linux/install-receiver.sh \
  --profile tailscale-vban \
  --bind-ip 100.64.0.10 \
  --peer-ip 100.64.0.20
```

**Install a Linux sender** (creates the **AudioBridge Remote Speakers** PipeWire virtual sink):

```bash
# Direct LAN (mandatory AB01 AEAD)
./linux/install-sender.sh \
  --profile lan \
  --peer-ip 192.168.1.42 \
  --key-file ~/.config/audiobridge/peer.key

# Tailscale E2E (WireGuard + AB01 AEAD)
./linux/install-sender.sh \
  --profile tailscale-e2e \
  --bind-ip 100.64.0.10 \
  --peer-ip 100.64.0.20 \
  --key-file ~/.config/audiobridge/peer.key
```

Select **AudioBridge Remote Speakers** in KDE or GNOME Sound Settings to stream audio without playing on local speakers.

---

## `[advanced]` Settings Reference

`audiobridge-core` validates every `[advanced]` key in `pool.toml` at startup:

| Key | Default | Allowed Values / Range | Purpose |
|---|---|---|---|
| `frame_count` | `256` | `128`, `256`, `288` | Frames per UDP packet (`256` @ 48 kHz stereo = `5.33 ms`, `1088 B` AB01 <= `1232 B` MTU). |
| `target_latency_ms` | `25` | `10..=100` | Target jitter-buffer fill level in milliseconds. |
| `ring_capacity_frames` | `4096` | Power of 2 in `1024..=32768` | Bounded lock-free `rtrb` SPSC ring capacity in frames. |
| `drift_compensation` | `"auto"` | `"auto"`, `"off"` | Adaptive PI clock-drift resampler for independent hardware clocks. |
| `max_drift_ppm` | `500` | `50..=1000` | Maximum resampling correction rate in parts per million. |
| `max_clock_skew_sec` | `30` | `5..=120` | Maximum allowed UTC timestamp skew in `AB01` headers. |
| `hkdf_rate_limit_per_sec` | `8` | `1..=64` | Pre-auth token-bucket cap on uncached `session_id` HKDF derivations per second. |
| `sink_switch_rate_limit_per_sec` | `2` | `1..=10` | Maximum authenticated sink-slot retargets per second. |
| `contention_policy` | `"mix"` | `"mix"`, `"reject-busy"`, `"last-sender-wins"` | Behavior when multiple authenticated peers stream to one sink. |
| `max_concurrent_senders` | `4` | `1..=8` | Maximum simultaneous senders mixed into one sink. |

---

## Documentation

- [`docs/SETUP.md`](docs/SETUP.md) — Step-by-step installation, pairing, verification, sink switching, uninstall, and troubleshooting.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — 5-crate unified architecture, pool switching flow, and design decisions.
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — `AB01` and `VBAN` wire formats, `LIST_SINKS`/`PING` control packets, key schedule, and verification order.
- [`docs/SECURITY.md`](docs/SECURITY.md) — 14-row threat model, key hygiene, acoustic safety, and systemd sandboxing.

---

## Building and Testing

```bash
# Run the full verification suite (Rust workspace, macOS app/FFI on macOS, shell checks, UDP interop)
./tests/run_all.sh

# Run pure-Rust workspace checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Build macOS native app and FFI interop binary (macOS 14.2+)
cd macos && ./build-app.sh

# Run cross-language UDP protocol and security interop tests
python3 tests/interop_test.py
```

---

## License

MIT — see [`LICENSE`](LICENSE).
