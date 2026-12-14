# AudioBridge v0.2 Architecture

AudioBridge is a zero-`sudo`, low-latency (~25 ms), bidirectional system-audio bridge for **macOS 14.2+** and **Linux (PipeWire 1.0+)**.

Version 0.2 places all wire framing, cryptography, real-time DSP, and pool control in one Rust engine. Linux uses a pure-Rust CLI and system tray with zero C `-devel` dependencies. macOS uses a thin Swift menu-bar app linked to `audiobridge-ffi` with zero duplicated crypto.

Related documents:
- [`docs/SETUP.md`](SETUP.md) — Installation, peer pairing, verification, sink switching, and troubleshooting.
- [`docs/PROTOCOL.md`](PROTOCOL.md) — `AB01` and `VBAN` wire formats, `LIST_SINKS`/`PING` control packets, key schedule, and verification order.
- [`docs/SECURITY.md`](SECURITY.md) — Threat matrix, pool isolation, contention controls, and local hardening.

---

## 1. Platform Matrix

| Direction / Platform | Sender (Capture System Audio) | Receiver (Play Remote Audio) | Notes |
|---|---|---|---|
| **macOS 14.2+ <-> Linux** | CoreAudio Process Tap <-> PipeWire virtual sink (`audiobridge-remote-sink.monitor`) | CoreAudio / `cpal` <-> PipeWire (`vban-loopback` / `pw-cat` / native VBAN) | Bidirectional streaming and live multi-sink pool switching. Zero `sudo` and no HAL driver. |
| **Linux <-> Linux** | PipeWire virtual sink (`audiobridge-remote-sink.monitor`) | PipeWire (`audiobridge daemon` / `audiobridge recv` / `tailscale-vban`) | Pure-Rust CLI (`audiobridge`) and KDE/GNOME tray (`audiobridge-tray`) with zero C `-devel` dependencies. |
| **macOS <-> macOS** | CoreAudio Process Tap (`AudioHardwareCreateProcessTap`) | CoreAudio output (`AudioBridge.app` / `audiobridge`) | Thin Swift menu-bar shell linked to `audiobridge-ffi` C-ABI static library. |
| **Windows** | Not supported yet | Not supported yet | Planned future WASAPI loopback and playback backend. |

---

## 2. Unified 5-Crate Architecture

```text
                       +-------------------------------------------------------+
                       |             crates/audiobridge-core                   |
                       |              #![forbid(unsafe_code)]                  |
                       |  - AB01 & VBAN codecs (64..=1232 B MTU-safe)          |
                       |  - HKDF-SHA256 + zero-alloc AeadInPlace ChaCha20-Poly |
                       |  - 64-pkt anti-replay, token-bucket HKDF limiter      |
                       |  - DSP sanitizer (NaN/Inf/clamp) & PoolConfig schema  |
                       +---------------------------+---------------------------+
                                                   |
                                                   v
                       +-------------------------------------------------------+
                       |            crates/audiobridge-engine                  |
                       |  - Lock-free bounded rtrb SPSC rings (0 RT allocs)    |
                       |  - Adaptive PI clock-drift resampler (auto / off)     |
                       |  - PoolController & authenticated LIST_SINKS / PING   |
                       |  - Contention policies (mix/reject-busy/last-wins)    |
                       |  - Sink-switch rate limiter & PipeWire/cpal audio I/O |
                       +------------+-----------------------------+------------+
                                    |                             |
             100% Pure Rust (Linux) |                             | C-ABI Staticlib (macOS)
             Zero C -devel deps     |                             | Zero duplicated crypto
        +---------------------------+---+                     +---+---------------------------+
        |                               |                     |                               |
        v                               v                     v                               |
+-----------------------+   +-----------------------+   +-----------------------+             |
| crates/audiobridge-cli|   |crates/audiobridge-tray|   | crates/audiobridge-ffi|             |
| `audiobridge` binary  |   | `audiobridge-tray`    |   | `libaudiobridge_ffi.a`|             |
| - pool init/discover/ |   | - Pure-Rust `ksni`    |   | - All `unsafe`        |             |
|   add/sinks/daemon/   |   |   StatusNotifierItem  |   |   quarantined here    |             |
|   switch              |   | - KDE Plasma / GNOME  |   | - Null/bounds checks  |             |
| - send/recv/keygen/   |   |   sink picker tray    |   +-----------+-----------+             |
|   doctor/systemd-unit |   | - Zero GTK/Qt/C deps  |               |                         |
+-----------------------+   +-----------------------+               v                         |
                                                        +-----------------------+             |
                                                        | macos/AudioBridge.app |             |
                                                        | Thin Swift/AppKit UI  |             |
                                                        | - CoreAudio ProcessTap|             |
                                                        | - Built via `swiftc`  |             |
                                                        | - Zero Swift crypto   |             |
                                                        +-----------------------+             |
```

### Repository Component Map

| Path | Language / Build | Role |
|---|---|---|
| `crates/audiobridge-core` | Pure Rust (`#![forbid(unsafe_code)]`) | Canonical `AB01` and `VBAN` codec, HKDF-SHA256, `AeadInPlace` ChaCha20-Poly1305, anti-replay bitmap, rate limiter, DSP sanitizer, `PoolConfig`, and `[advanced]` validators. |
| `crates/audiobridge-engine` | Rust (`rtrb`, `cpal`, PipeWire CLI) | Lock-free SPSC audio pipeline, adaptive PI clock-drift resampler, `PoolController`, authenticated `LIST_SINKS`/`PING`, multi-sender mixer, and contention policies. |
| `crates/audiobridge-cli` | Pure Rust | `audiobridge` CLI (`pool`, `sinks`, `ping`, `daemon`, `switch`, `status`, `send`, `recv`, `keygen`, `test-tone`, `doctor`, PipeWire/systemd/launchd generators). |
| `crates/audiobridge-tray` | Pure Rust (`ksni`) | Zero-C-dependency Linux system tray (StatusNotifierItem over D-Bus) for KDE Plasma and GNOME sink and peer switching. |
| `crates/audiobridge-ffi` | Rust `staticlib` + C header | Thin C-ABI boundary (`libaudiobridge_ffi.a`) exposing `audiobridge-engine` and `audiobridge-core` to Swift with quarantined `unsafe`. |
| `macos/` | Thin Swift (`swiftc` + `build-app.sh` + `install-app.sh`) | Native macOS 14.2+ menu-bar app (`AudioBridge.app`), CoreAudio Process Tap, and `AudioBridgeInterop` test binary linked to `libaudiobridge_ffi.a`. |
| `linux/` | Bash + PipeWire/systemd templates | Zero-`sudo` `install-receiver.sh`, `install-sender.sh`, hardened `audiobridge-daemon.service`, `audiobridge-tray.service`, and `pool.toml.example`. |
| `scripts/` | Bash | `pair-peers.sh` helper for generating `0600` key files, writing `pool.toml`, and optional SSH key transfer. |
| `spec/test-vectors.json` | JSON | Byte-exact `AB01` and `VBAN` test vectors verified by Rust and FFI/Swift interop tests. |
| `tests/` | Python + Shell | Cross-language UDP protocol, FFI, security, and installer verification suites (`tests/run_all.sh`, `tests/interop_test.py`). |

---

## 3. Multi-Device and Multi-Sink Pool Switching Flow

Each peer in a pool can act as a sender, a receiver that exposes selected local sinks (`expose_sinks`), or both at once (`audiobridge daemon --config ~/.config/audiobridge/pool.toml`).

```text
  Peer A (Sender: macOS / Linux)                         Peer B (Receiver: Linux / macOS)
  ==============================                         ================================
  1. Control query (authenticated AB01):
     ListSinksReq (type=4, 0B payload)   --- UDP:6981 --> Verify AEAD + timestamp + replay
                                                          (Unauthenticated -> dropped silently)
                                                          Enumerate ONLY `expose_sinks` allowlist
     SinkListResp (type=5, JSON <=1168B) <-- UDP:6981 --- [{"slot":1,"name":"Desk Speakers",...},
                                                           {"slot":2,"name":"HDMI Monitor",...}]

  2. User selects (peer=Peer B, sink_slot=2) via:
     - `audiobridge switch --peer <peer> --sink-slot 2`
     - Linux `audiobridge-tray` (KDE/GNOME)
     - macOS `AudioBridge.app` menu bar

  3. Atomic hot-switch (<10 ms, zero capture restart):
     Lock-free SPSC capture keeps running ->
     PoolController updates active (peer_addr, sink_slot) ->
     Next AB01 audio datagram carries `sink_slot = 2` in authenticated 48B AAD:
     Audio PCM (type=1, sink_slot=2)     --- UDP:6981 --> Verify AEAD -> rate-limit switch (<=2/s)
                                                          -> apply contention_policy (mix default)
                                                          -> route to slot 2 (HDMI Monitor)
```

- **Zero enumeration oracle:** The receiver drops unauthenticated `ListSinksReq` and `PingReq` packets silently with no response.
- **Explicit sink allowlist:** A receiver advertises and routes only to sinks listed in `[node].expose_sinks`. Setting `expose_sinks = []` disables the receive socket.
- **Contention safety:** When multiple authenticated senders target one sink, `[advanced].contention_policy` applies `mix` (soft-mix up to `max_concurrent_senders`), `reject-busy`, or `last-sender-wins`.

---

## 4. Transport Profiles and Security Balance

AudioBridge enforces application-layer AEAD on untrusted networks and relies on WireGuard where appropriate to avoid PKI and TLS daemon overhead.

| Profile | Network | Wire Format | Security Layer | Best For |
|---|---|---|---|---|
| `lan` | Direct LAN Unicast | **`AB01` (mandatory)** | App-layer `ChaCha20-Poly1305` + `HKDF-SHA256` + 64-packet anti-replay + ±30 s clock skew | Shared Wi-Fi or LAN (`macOS <-> Linux`, `Linux <-> Linux`, `macOS <-> macOS`). Plaintext `VBAN` is refused. |
| `tailscale-e2e` | Tailscale (`100.64.0.0/10`) | **`AB01` (mandatory)** | Tailscale WireGuard + `AB01` AEAD (pairwise 256-bit PSK default, or domain-separated shared pool key) | Multi-peer pools over Tailscale that need bidirectional audio, `LIST_SINKS`, and per-peer isolation. |
| `tailscale-vban` | Tailscale (`100.64.0.0/10`) | `VBAN` (28-byte header) | Tailscale WireGuard + strict `100.64.0.0/10` local and peer IP pinning | Zero-daemon `macOS/Linux -> Linux` fast path directly into PipeWire `libpipewire-module-vban-recv`. |

### Data-Flow Summary

```text
Direct LAN (`lan`) / Tailscale E2E (`tailscale-e2e`) — AB01 AEAD (1088 B <= 1232 B MTU):
  [Capture: CoreAudio ProcessTap / PipeWire .monitor]
      -> lock-free rtrb SPSC -> zero-alloc AeadInPlace AB01 (48B AAD + 1024B PCM + 16B tag)
      == UDP :6981 ==>
      -> fail-closed verify (MTU, AAD, IP, ±30s skew, replay, HKDF rate-limit, Poly1305)
      -> DSP sanitize (NaN/Inf/clamp) -> adaptive PI drift resampler -> lock-free rtrb SPSC
      -> [Playback: PipeWire / 127.0.0.1 VBAN loopback / CoreAudio]

Tailscale Native VBAN Fast Path (`tailscale-vban`) — 1052 B <= 1232 B MTU:
  [Sender: macOS / Linux] -> 28B VBAN + 1024B PCM
      == Tailscale WireGuard TUN (100.64.0.0/10 strict IP pinning) :6980 ==>
      -> [Linux PipeWire `libpipewire-module-vban-recv` -> Target Sink]
      (Zero extra receiver daemon on Linux)
```

---

## 5. Key Design Decisions

### Single Rust Engine and Thin Swift FFI Shell
- Version 0.1 implemented `AB01` crypto and wire framing in both Rust and Swift. Version 0.2 consolidates `AB01`, `VBAN`, anti-replay, DSP, and pool state in `audiobridge-core` (`#![forbid(unsafe_code)]`) and `audiobridge-engine`.
- macOS links `libaudiobridge_ffi.a` (`audiobridge-ffi`) into a thin Swift/AppKit shell built with `swiftc` (`macos/build-app.sh`). All `unsafe` FFI code stays in `audiobridge-ffi` with explicit null and bounds checks.

### Lock-Free SPSC Rings and Adaptive PI Clock-Drift Resampling
- Real-time audio threads never block on locks or allocate heap memory. `audiobridge-engine` uses bounded `rtrb` SPSC ring buffers and in-place AEAD (`AeadInPlace`) for zero allocations per packet.
- Independent audio hardware clocks drift by tens of parts per million. The adaptive PI resampler (`drift_compensation = "auto"`, bounded by `max_drift_ppm = 500`) tracks ring fill level to prevent underrun and overrun clicks during long sessions.

### Pure-Rust Linux Build (Zero C `-devel` Dependencies)
- On Linux, `audiobridge` and `audiobridge-tray` (`ksni` StatusNotifierItem over D-Bus) compile with `cargo build --workspace`. No `libasound2-dev`, GTK, Qt, or C toolchain is required.
- Linux capture and playback use user-space PipeWire (`vban-loopback`, `pw-cat`, `pactl`, and PipeWire drop-in files) without `sudo`.

### MTU-Safe Datagrams (`1088 B` / `1052 B` <= `1232 B`)
- Tailscale's WireGuard TUN uses a 1280-byte MTU (`1280 - 40 IPv6 - 8 UDP = 1232 B` safe UDP payload).
- The default quantum of `256` frames at `48 kHz` stereo `S16LE` (`5.33 ms/pkt`, `1024 B` PCM) produces `1088 B` (`AB01`) or `1052 B` (`VBAN`), avoiding fragmentation on Ethernet and Tailscale.

### CoreAudio Process Tap and PipeWire Virtual Sink (Zero `sudo`)
- macOS 14.2+ `AudioHardwareCreateProcessTap` captures system audio in user space with native TCC consent (`NSAudioCaptureUsageDescription`) and a visible recording indicator. No third-party HAL driver or `sudo` is required.
- Linux `libpipewire-module-null-sink` (**AudioBridge Remote Speakers**) lets users route system or per-app audio to a remote peer in KDE or GNOME Sound Settings without playing on local speakers.
