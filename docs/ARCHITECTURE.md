# AudioBridge Architecture

AudioBridge is a zero-`sudo`, low-latency (~25 ms), bidirectional system-audio streaming bridge between **macOS (14.2+)** and **Linux (PipeWire 1.0+)**. It uses native OS audio APIs on both sides and enforces authenticated encryption (`AB01`: ChaCha20-Poly1305 + HKDF-SHA256 + anti-replay) whenever audio crosses a LAN or untrusted network.

See also:
- [`docs/PROTOCOL.md`](PROTOCOL.md) — Wire formats (`AB01` & `VBAN`), key schedule, and fail-closed receiver verification order.
- [`docs/SECURITY.md`](SECURITY.md) — Threat model, mitigations, and operational security checklist.

---

## 1. Platform Matrix

| Platform | Send (Capture System Audio) | Receive (Play Remote Audio) | Notes |
|---|---|---|---|
| **macOS 14.2+** (Apple Silicon & Intel) | Yes — CoreAudio Process Tap (`AudioHardwareCreateProcessTap`) | Yes — CoreAudio / `AVAudioEngine` / `cpal` | Native Swift menu bar app (`AudioBridge.app`) + Rust CLI (`audiobridge`). Zero `sudo`, zero virtual audio driver. |
| **Linux** (PipeWire 1.0+, systemd user) | Yes — PipeWire virtual sink (`audiobridge-remote-sink.monitor`) | Yes — `audiobridge recv` → PipeWire loopback (`127.0.0.1`), or native `libpipewire-module-vban-recv` on Tailscale | Zero `sudo`. Hardened user-space `systemd` units + `~/.config/pipewire/pipewire.conf.d/` drop-ins. |
| **Windows** | **Not supported yet** | **Not supported yet** | Planned future WASAPI loopback + playback backend. |

---

## 2. Transport Modes & Data-Flow Diagrams

### Mode 1: Direct LAN Unicast (`lan` — Mandatory `AB01` AEAD)

Plaintext audio is **refused** on `lan`. Every packet is encrypted and authenticated with `AB01` (`ChaCha20-Poly1305`, per-session `HKDF-SHA256` subkey, 64-packet anti-replay window, ±30 s timestamp freshness).

```text
Direction A: macOS -> Linux (Direct LAN, AB01 AEAD)
===================================================

  macOS (192.168.1.42)                                 Linux (192.168.1.50)
  +--------------------------------------+             +-----------------------------------------------+
  | System Audio                         |             | systemd --user: audiobridge-recv.service      |
  |   -> CoreAudio Process Tap (48kHz)   |             |   -> UDP :6981 (bound to 192.168.1.50)        |
  |   -> AudioBridgeKit (Swift CryptoKit)|   UDP:6981  |   -> audiobridge-core (Rust, forbid(unsafe))  |
  |      AB01: ChaCha20-Poly1305 (1088B) +------------>|      Verify AAD, timestamp, replay, MAC       |
  +--------------------------------------+   AB01 AEAD |      Sanitize PCM (NaN/Inf/clamp)             |
                                                       +-----------------------+-----------------------+
                                                                               | 127.0.0.1:16980 (local VBAN)
                                                                               v
                                                       +-----------------------------------------------+
                                                       | PipeWire (libpipewire-module-vban-recv)       |
                                                       |   source.ip = 127.0.0.1, latency = 25 ms      |
                                                       |   -> Target Speaker Sink (USB/HDMI/Analog)    |
                                                       +-----------------------------------------------+


Direction B: Linux -> macOS (Direct LAN, AB01 AEAD)
===================================================

  Linux (192.168.1.50)                                 macOS (192.168.1.42)
  +--------------------------------------+             +-----------------------------------------------+
  | KDE/GNOME Sound Settings             |             | AudioBridge.app / audiobridge recv            |
  |   -> "AudioBridge Remote Speakers"   |             |   -> UDP :6981 (bound to 192.168.1.42)        |
  |      (PipeWire null-sink)            |             |   -> Verify AB01 AAD, timestamp, replay, MAC  |
  |   -> audiobridge-send.service        |   UDP:6981  |   -> Sanitize PCM + bounded jitter buffer     |
  |      Capture .monitor -> AB01 (1088B)+------------>|   -> CoreAudio Output (Mac Speakers / AirPods)|
  +--------------------------------------+   AB01 AEAD +-----------------------------------------------+
```

### Mode 2: Tailscale End-to-End (`tailscale-e2e` — Double-Encrypted WireGuard + `AB01`)

Provides defense-in-depth across Tailscale (`100.64.0.0/10`): application-layer `AB01` AEAD inside Tailscale's kernel WireGuard tunnel. Both local bind IP and peer allowlist IP are strictly validated as RFC 6598 CGNAT (`100.64.0.0/10`).

```text
  macOS / Linux (100.64.0.20)                          Linux / macOS (100.64.0.10)
  +----------------------------------+                 +------------------------------------------+
  | AudioBridge Sender               |                 | AudioBridge Receiver                     |
  |   Capture -> AB01 AEAD (1088 B)  |                 |   UDP :6981 (bound strictly 100.64.0.10) |
  +----------------+-----------------+                 |   Allowlist: 100.64.0.20 only            |
                   |                                   |   AB01 Decrypt + Replay Check + DSP      |
                   v                                   |   -> PipeWire 127.0.0.1 / CoreAudio Out  |
  +----------------------------------+   WireGuard     +--------------------+---------------------+
  | Tailscale TUN (1280 B MTU)       +================>| Tailscale TUN      |
  |   1088 B <= 1232 B (zero frag!)  |   Encrypted UDP |   (100.64.0.10)    |
  +----------------------------------+                 +--------------------+
```

### Mode 3: Tailscale Native VBAN Fast-Path (`tailscale-vban` — Zero Receiver Daemon)

For `macOS -> Linux` on a private Tailscale tailnet where WireGuard already provides transport encryption and peer authentication. PipeWire's built-in `libpipewire-module-vban-recv` receives audio directly with zero background receiver daemon.

```text
  macOS (100.64.0.20)                                  Linux (100.64.0.10)
  +----------------------------------+                 +------------------------------------------+
  | AudioBridge.app (Swift)          |                 | PipeWire (libpipewire-module-vban-recv)  |
  |   CoreAudio Process Tap          |   WireGuard     |   source.ip = "100.64.0.10" (strict!)    |
  |   -> VBAN 28B hdr + 1024B PCM    +================>|   vban.ip   = "100.64.0.20" (allowlist!) |
  |      (1052 B <= 1232 B MTU)      |   UDP :6980     |   sess.name = "AudioBridge"              |
  +----------------------------------+                 |   sess.latency.msec = 25                 |
                                                       |   -> Target Speaker Sink                 |
                                                       +------------------------------------------+
                                                       (Zero extra receiver process on Linux!)
```

---

## 3. Repository Component Map

| Path | Language | Role |
|---|---|---|
| `crates/audiobridge-core` | Rust (`#![forbid(unsafe_code)]`) | Canonical `AB01` & `VBAN` codec, HKDF-SHA256 + ChaCha20-Poly1305 AEAD, anti-replay window, token-bucket rate limiter, DSP sanitizer, config & PipeWire/systemd validators. |
| `crates/audiobridge-cli` | Rust | `audiobridge` CLI (`keygen`, `send`, `recv`, `doctor`) for Linux & macOS. |
| `macos/` | Swift (`AudioBridgeKit` + App) | Native macOS 14.2+ menu bar app using CoreAudio Process Tap (`AudioHardwareCreateProcessTap`) and Apple `CryptoKit`. |
| `linux/` | Bash + PipeWire/systemd templates | Zero-`sudo` `install-receiver.sh` & `install-sender.sh` with strict input validation and hardened systemd user units. |
| `spec/test-vectors.json` | JSON | Byte-exact canonical `AB01` & `VBAN` test vectors verified identically by both Rust and Swift test suites. |
| `tests/` | Python + Shell | Live cross-language Rust ↔ Swift UDP protocol and security regression tests. |

---

## 4. Key Design Decisions & Rationale

### Why CoreAudio Process Tap instead of a third-party HAL virtual audio driver?
- Traditional macOS audio capture tools require installing a privileged `/Library/Audio/Plug-Ins/HAL/*.driver` bundle (requiring `sudo`, `coreaudiod` restarts, and complex uninstalls).
- Starting with **macOS 14.2**, Apple provides `AudioHardwareCreateProcessTap` in user space. It requires **zero `sudo`**, integrates natively with macOS TCC permissions (`NSAudioCaptureUsageDescription`), displays a system-visible recording indicator, and leaves no kernel or HAL artifacts behind when closed.

### Why Rust (`#![forbid(unsafe_code)]`) + Swift `CryptoKit` instead of C/C++ or FFI?
- Network audio receivers parse untrusted UDP packets on a real-time hot path. Writing `audiobridge-core` in safe Rust with `#![forbid(unsafe_code)]` eliminates buffer overflows, use-after-free, and integer-overflow memory corruption by construction.
- On macOS, implementing `AB01` directly in Swift with Apple's hardware-accelerated `CryptoKit` (`ChaChaPoly`, `HKDF<SHA256>`) avoids cross-language C-FFI glue, simplifies Xcode/SwiftPM builds, and keeps the menu bar app self-contained.
- Both implementations are locked to byte-for-byte parity via `spec/test-vectors.json` and live UDP interop tests (`tests/interop_test.py`).

### Why `1088 B` (`AB01`) / `1052 B` (`VBAN`) < `1232 B` MTU?
- Tailscale's WireGuard TUN interface uses a **1280-byte MTU** (`1280 - 40 IPv6 - 8 UDP = 1232 bytes` max safe UDP payload without fragmentation).
- At `48,000 Hz`, stereo, `S16LE`, a quantum of **256 frames** (`5.33 ms` of audio) is exactly `1024 bytes` of PCM:
  - `AB01`: `48 B header + 1024 B PCM + 16 B Poly1305 tag = 1088 B <= 1232 B`
  - `VBAN`: `28 B header + 1024 B PCM = 1052 B <= 1232 B`
- Every packet fits cleanly in a single unfragmented datagram on both LAN Ethernet (1500 B MTU) and Tailscale (1280 B MTU), preventing fragmentation-induced jitter and packet loss.

### Why mandatory AEAD on LAN?
- Shared Wi-Fi networks, guest VLANs, and ARP spoofing allow passive eavesdropping on system audio (voice calls, notifications, screen readers) and active injection of loud or ultrasonic audio into physical speakers.
- Enforcing `AB01` (`ChaCha20-Poly1305` + `HKDF-SHA256` per-session keys + 64-packet sliding anti-replay window + ±30 s timestamp check) on `lan` makes eavesdropping, spoofing, and replay cryptographically infeasible while adding negligible latency (<0.1 ms per packet).

### Why a PipeWire virtual sink (`audiobridge-remote-sink`) for Linux → macOS?
- Capturing a physical speaker sink's `.monitor` port would play audio simultaneously on the Linux PC's local speakers and the remote Mac.
- Installing a user-space `libpipewire-module-null-sink` named **"AudioBridge Remote Speakers"** lets Linux users switch output cleanly in KDE Plasma / GNOME Sound Settings (or per-application in `pavucontrol` / Volume Mixer) without any `sudo` and without leaking audio to local speakers.
