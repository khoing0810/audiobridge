# AudioBridge

**Zero-`sudo`, ~25 ms latency, end-to-end encrypted bidirectional system-audio streaming between macOS and Linux.**

Stream your MacBook's system audio to speakers attached to your Linux desktop — or route Linux desktop audio to your Mac's speakers/AirPods — over Direct LAN or Tailscale.

> **Platform Support:** **macOS 14.2+** (Apple Silicon & Intel) ↔ **Linux** (PipeWire 1.0+ & systemd user services). **Windows is not supported yet.**

---

## Key Features

- **Zero `sudo` anywhere** — Uses macOS 14.2+ CoreAudio Process Tap (no virtual HAL audio driver) and Linux user-space PipeWire + `systemd --user` services.
- **Low latency (~25 ms)** — Unfragmented `5.33 ms` (256-frame @ 48 kHz stereo) UDP datagrams sized below Tailscale's 1232-byte payload budget (`1088 B` AB01 / `1052 B` VBAN).
- **Bidirectional (`macOS ↔ Linux`)** — Native macOS menu bar app + cross-platform Rust CLI (`audiobridge`) + Linux PipeWire virtual sink (`AudioBridge Remote Speakers`).
- **Authenticated encryption by default (`AB01`)** — Mandatory `ChaCha20-Poly1305` + `HKDF-SHA256` per-session subkeys + 64-packet anti-replay window + ±30 s clock-skew check on Direct LAN (`lan`) and Tailscale E2E (`tailscale-e2e`).
- **Tailscale Native VBAN Fast-Path (`tailscale-vban`)** — Optional zero-daemon `macOS → Linux` mode streaming directly into PipeWire's built-in `libpipewire-module-vban-recv` over WireGuard with strict `100.64.0.0/10` IP binding and allowlisting.
- **Memory-safe & hardened** — `#![forbid(unsafe_code)]` in `audiobridge-core`, Apple `CryptoKit` in Swift, `0600` key enforcement, DSP NaN/Inf/clamp protection, and sandboxed systemd user units.

---

## Quickstart

### Build Prerequisites

- **Rust** 1.80+ (`cargo build --release --workspace`)
- **Linux**: PipeWire 1.0+, `pipewire-utils` / `pulseaudio-utils` (`pactl`), `libasound2-dev` (Debian/Ubuntu) or `alsa-lib-devel` (Fedora) for building `audiobridge-cli`.
- **macOS**: macOS 14.2+ with Xcode / Swift toolchain (`cd macos && ./build-app.sh`).

Install the Rust CLI into `~/.local/bin` (zero `sudo`):

```bash
cargo build --release --bin audiobridge
install -Dm755 target/release/audiobridge ~/.local/bin/audiobridge
```

---

### Mode 1: Direct LAN (`lan` — Mandatory `AB01` AEAD)

#### macOS → Linux
1. **On Linux (Receiver):** generate a `0600` key, configure `127.0.0.1` PipeWire loopback, and start the hardened `audiobridge-recv.service`:
   ```bash
   ./linux/install-receiver.sh \
     --profile lan \
     --bind-ip 192.168.1.50 \
     --peer-ip 192.168.1.42
   ```
2. **Transfer `~/.config/audiobridge/peer.key` out-of-band** (e.g., via SSH stdin or AirDrop) to your Mac and keep permissions `0600`:
   ```bash
   ssh linux-host 'cat ~/.config/audiobridge/peer.key' > ~/.config/audiobridge/peer.key
   chmod 600 ~/.config/audiobridge/peer.key
   ```
3. **On macOS (Sender):** launch `AudioBridge.app` (from `cd macos && ./build-app.sh`), select profile **Direct LAN (`AB01`)**, set peer `192.168.1.50:6981`, point to `~/.config/audiobridge/peer.key`, and click **Start Streaming** (or run `audiobridge send`).

#### Linux → macOS
1. **On macOS (Receiver):** start `AudioBridge.app` in Receive mode (or run `audiobridge recv --profile lan --bind-ip 192.168.1.42 --peer-ip 192.168.1.50 --port 6981 --key-file ~/.config/audiobridge/peer.key`).
2. **On Linux (Sender):** install the PipeWire virtual sink (`AudioBridge Remote Speakers`) and hardened `audiobridge-send.service`:
   ```bash
   ./linux/install-sender.sh \
     --profile lan \
     --peer-ip 192.168.1.42 \
     --key-file ~/.config/audiobridge/peer.key
   ```
3. In KDE/GNOME **Sound Settings**, select **AudioBridge Remote Speakers** as your output device. Audio streams encrypted to your Mac without playing on local PC speakers.

---

### Mode 2: Tailscale End-to-End (`tailscale-e2e` — WireGuard + `AB01` AEAD)

Double-encrypted defense-in-depth over your Tailscale tailnet (`100.64.0.0/10`). Both `--bind-ip` and `--peer-ip` are strictly validated as Tailscale CGNAT addresses.

#### macOS → Linux
```bash
# On Linux (100.64.0.10) receiving from macOS (100.64.0.20):
./linux/install-receiver.sh \
  --profile tailscale-e2e \
  --bind-ip 100.64.0.10 \
  --peer-ip 100.64.0.20
```
Copy `~/.config/audiobridge/peer.key` (`0600`) to macOS and point `AudioBridge.app` to `100.64.0.10:6981` with profile **Tailscale E2E (`AB01`)**.

#### Linux → macOS
```bash
# On Linux (100.64.0.10) sending to macOS (100.64.0.20):
./linux/install-sender.sh \
  --profile tailscale-e2e \
  --bind-ip 100.64.0.10 \
  --peer-ip 100.64.0.20 \
  --key-file ~/.config/audiobridge/peer.key
```
Start the receiver on macOS bound to `100.64.0.20:6981` with the same `0600` key file, then select **AudioBridge Remote Speakers** on Linux.

---

### Mode 3: Tailscale Native VBAN Fast-Path (`tailscale-vban` — Zero Receiver Daemon)

For **macOS → Linux** on a private Tailscale tailnet. Uses PipeWire's built-in `libpipewire-module-vban-recv` directly over WireGuard — no extra receiver daemon required on Linux.

```bash
# On Linux (100.64.0.10) receiving from macOS (100.64.0.20):
./linux/install-receiver.sh \
  --profile tailscale-vban \
  --bind-ip 100.64.0.10 \
  --peer-ip 100.64.0.20
```

Then configure `AudioBridge.app` on macOS for profile **Tailscale VBAN**, target `100.64.0.10:6980`, stream name `AudioBridge`.

> **Tip:** Both Linux installer scripts support `--dry-run` to preview rendered PipeWire configs and systemd units without writing anything.

---

## Security Highlights

- **Fail-closed protocol:** Plaintext VBAN is refused on `lan`; Tailscale profiles refuse `0.0.0.0` and non-`100.64.0.0/10` IPs.
- **Authenticated encryption:** `AB01` authenticates the full 48-byte header (AAD) + PCM payload with `ChaCha20-Poly1305` and per-session `HKDF-SHA256` subkeys.
- **Anti-replay & DoS resistance:** 64-packet sliding window + ±30 s timestamp freshness; pre-auth state is never mutated; unknown `session_id` floods are token-bucket rate-limited; invalid packets are dropped silently (zero UDP reflection).
- **Strict key hygiene:** Keys are never accepted on the CLI, written atomically with `0600` (`umask 077`), rejected if group/other-readable, and zeroized on drop.
- **Acoustic safety:** DSP sanitizer zeroes `NaN`/`±Inf`/subnormals and clamps samples to `[-1.0, 1.0]` before playback.

Read the full specifications:
- [`docs/SECURITY.md`](docs/SECURITY.md) — Complete 14-row threat matrix and operational security checklist.
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — Exact `AB01` & `VBAN` wire format and verification order.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Data-flow diagrams, platform matrix, and design rationale.

---

## Running Tests

```bash
# Run the full test suite (Rust, Swift on macOS, shell checks, live Rust <-> Swift UDP interop)
./tests/run_all.sh

# Individual suites:
cargo test --workspace
cd macos && swift test
python3 tests/interop_test.py
```

---

## License

MIT — see [`LICENSE`](LICENSE).
