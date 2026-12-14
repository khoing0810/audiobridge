# AudioBridge v0.2 Architecture

AudioBridge is a zero-`sudo`, low-latency (~25 ms), bidirectional, multi-device system-audio streaming bridge for **macOS (14.2+)** and **Linux (PipeWire 1.0+)**.

v0.2 consolidates all wire protocol, cryptography, lock-free real-time DSP, and multi-sink pool control into a **single Rust engine** shared across a **100% pure-Rust Linux CLI + system tray** (zero C `-devel` dependencies) and a **thin native Swift macOS menu-bar shell** linked via a minimal C-ABI static library (`audiobridge-ffi`) with zero duplicated crypto.

See also:
- [`docs/PROTOCOL.md`](PROTOCOL.md) — `AB01` & `VBAN` wire formats, authenticated control packets (`LIST_SINKS`, `PING`/`PONG`), key schedule, and fail-closed verification order.
- [`docs/SECURITY.md`](SECURITY.md) — Threat matrix, pool isolation, contention controls, and operational hardening.

---

## 1. Platform Matrix

| Direction / Platform | Send (Capture System Audio) | Receive (Play Remote Audio) | Notes |
|---|---|---|---|
| **macOS 14.2+ ↔ Linux** | CoreAudio Process Tap ↔ PipeWire virtual sink (`audiobridge-remote-sink.monitor`) | CoreAudio / `cpal` ↔ PipeWire (`pw-cat` / `127.0.0.1` loopback / native VBAN) | Full bidirectional streaming & dynamic multi-sink pool switching. Zero `sudo`, zero HAL driver. |
| **Linux ↔ Linux** | PipeWire virtual sink (`audiobridge-remote-sink.monitor`) | PipeWire (`audiobridge daemon` / `audiobridge recv` / `tailscale-vban`) | 100% pure-Rust CLI (`audiobridge`) + KDE/GNOME tray (`audiobridge-tray`), zero C `-devel` deps. |
| **macOS ↔ macOS** | CoreAudio Process Tap (`AudioHardwareCreateProcessTap`) | CoreAudio output (`AudioBridge.app` / `audiobridge`) | Thin Swift menu-bar shell + `audiobridge-ffi` C-ABI staticlib. |
| **Windows** | **Not supported yet** | **Not supported yet** | Planned future WASAPI loopback + playback backend. |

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
             Zero C -devel deps!    |                             | Zero duplicated crypto!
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
| `crates/audiobridge-core` | Pure Rust (`#![forbid(unsafe_code)]`) | Canonical `AB01` & `VBAN` codec, HKDF-SHA256 + `AeadInPlace` ChaCha20-Poly1305, anti-replay bitmap, rate limiter, DSP sanitizer, `PoolConfig` & `[advanced]` validators. |
| `crates/audiobridge-engine` | Rust (`rtrb`, `cpal`, PipeWire CLI) | Lock-free SPSC audio pipeline, adaptive PI clock-drift resampler, `PoolController`, authenticated `LIST_SINKS` / `PING`, multi-sender mixer & contention policies. |
| `crates/audiobridge-cli` | Pure Rust | `audiobridge` CLI (`pool`, `sinks`, `daemon`, `switch`, `send`, `recv`, `keygen`, `test-tone`, `doctor`, PipeWire/systemd/launchd generators). |
| `crates/audiobridge-tray` | Pure Rust (`ksni`) | Zero-C-dep Linux system tray (StatusNotifierItem over D-Bus) for KDE Plasma & GNOME sink/peer switching. |
| `crates/audiobridge-ffi` | Rust `staticlib` + C header | Thin C-ABI boundary (`libaudiobridge_ffi.a`) exposing `audiobridge-engine` & `audiobridge-core` to macOS Swift with quarantined `unsafe`. |
| `macos/` | Thin Swift (`swiftc` + `build-app.sh`) | Native macOS 14.2+ menu bar app (`AudioBridge.app`) + CoreAudio Process Tap + `AudioBridgeInterop` test harness linked directly against `libaudiobridge_ffi.a`. |
| `linux/` | Bash + PipeWire/systemd templates | Zero-`sudo` `install-receiver.sh`, `install-sender.sh`, hardened `audiobridge-daemon.service`, `audiobridge-tray.service`, and `pool.toml.example`. |
| `spec/test-vectors.json` | JSON | Byte-exact canonical `AB01` & `VBAN` test vectors verified by Rust and FFI/Swift interop tests. |
| `tests/` | Python + Shell | Cross-language UDP protocol, FFI, security, and installer verification suites (`tests/run_all.sh`, `tests/interop_test.py`). |

---

## 3. Multi-Device / Multi-Sink Pool Switching Flow

Any node in a pool can act as a sender, a receiver exposing selected local outputs (`expose_sinks`), or both simultaneously (`audiobridge daemon --config ~/.config/audiobridge/pool.toml`).

```text
  Device A (Sender: macOS / Linux)                       Device B (Receiver: Linux / macOS)
  ================================                       ==================================
  1. Control query (authenticated AB01):
     ListSinksReq (type=4, 0B payload)   --- UDP:6981 --> Verify AEAD + timestamp + replay
                                                          (Unauthenticated -> dropped silently!)
                                                          Enumerate ONLY `expose_sinks` allowlist
     SinkListResp (type=5, JSON <=1168B) <-- UDP:6981 --- [{"slot":1,"name":"Desk Speakers",...},
                                                           {"slot":2,"name":"HDMI Monitor",...}]

  2. User picks (peer=Device B, sink_slot=2) via:
     - `audiobridge switch <peer> --slot 2`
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

- **Zero enumeration oracle:** Unauthenticated `ListSinksReq` and `PingReq` packets are dropped silently with zero response.
- **Explicit output allowlist:** A receiver only advertises and routes to sinks matching `[node].expose_sinks`; setting `expose_sinks = []` disables the receive socket entirely.
- **Contention safety:** When multiple authenticated peers target the same sink, `[advanced].contention_policy` enforces `mix` (soft-mix up to `max_concurrent_senders`), `reject-busy`, or `last-sender-wins`.

---

## 4. Transport Profiles & Security vs. Overengineering Balance

AudioBridge enforces strong cryptography where the network is untrusted and avoids redundant PKI/TLS overhead where the tunnel already provides transport security.

| Profile | Network | Wire Format | Security Layer | Best For |
|---|---|---|---|---|
| `lan` | Direct LAN Unicast | **`AB01` (mandatory)** | App-layer `ChaCha20-Poly1305` + `HKDF-SHA256` + 64-pkt anti-replay + ±30 s clock skew | Shared Wi-Fi / LAN (`macOS ↔ Linux`, `Linux ↔ Linux`, `macOS ↔ macOS`); plaintext VBAN is **refused**. |
| `tailscale-e2e` | Tailscale (`100.64.0.0/10`) | **`AB01` (mandatory)** | Tailscale WireGuard + lightweight `AB01` AEAD (pairwise 256-bit PSK default, or domain-separated shared pool key) | Multi-device pools over Tailscale needing bidirectional audio, authenticated `LIST_SINKS`, and per-peer isolation without TLS/PKI daemons. |
| `tailscale-vban` | Tailscale (`100.64.0.0/10`) | `VBAN` (28-byte header) | Deferred cleanly to Tailscale WireGuard + strict `100.64.0.0/10` local/peer IP pinning | Zero-daemon `macOS/Linux → Linux` fast-path streaming directly into PipeWire's built-in `libpipewire-module-vban-recv`. |

### Data-Flow Summary

```text
Direct LAN (`lan`) / Tailscale E2E (`tailscale-e2e`) — AB01 AEAD (1088 B <= 1232 B MTU):
  [Capture: CoreAudio ProcessTap / PipeWire .monitor]
      -> lock-free rtrb SPSC -> zero-alloc AeadInPlace AB01 (48B AAD + 1024B PCM + 16B tag)
      == UDP :6981 ==>
      -> fail-closed verify (MTU, AAD, IP, ±30s skew, replay, HKDF rate-limit, Poly1305)
      -> DSP sanitize (NaN/Inf/clamp) -> adaptive PI drift resampler -> lock-free rtrb SPSC
      -> [Playback: PipeWire / 127.0.0.1 VBAN loopback / CoreAudio]

Tailscale Native VBAN Fast-Path (`tailscale-vban`) — 1052 B <= 1232 B MTU:
  [Sender: macOS / Linux] -> 28B VBAN + 1024B PCM
      == Tailscale WireGuard TUN (100.64.0.0/10 strict IP pinning) :6980 ==>
      -> [Linux PipeWire `libpipewire-module-vban-recv` -> Target Speaker Sink]
      (Zero extra receiver daemon on Linux!)
```

---

## 5. Key Design Decisions & Rationale

### Single Rust Engine + Thin Swift FFI Shell (Zero Duplicated Crypto)
- In v0.1, `AB01` crypto and wire framing were implemented twice (Rust and Swift). In v0.2, `audiobridge-core` (`#![forbid(unsafe_code)]`) and `audiobridge-engine` are the sole implementation of `AB01`, `VBAN`, anti-replay, DSP, and pool state.
- macOS links `libaudiobridge_ffi.a` (`audiobridge-ffi`) into a thin Swift/AppKit shell built directly with `swiftc` (`macos/build-app.sh`). All `unsafe` FFI code is quarantined inside `audiobridge-ffi` with explicit null and bounds checks.

### Lock-Free SPSC Rings & Adaptive PI Clock-Drift Resampling
- Real-time audio threads must never block on locks or heap allocations. `audiobridge-engine` uses bounded `rtrb` SPSC ring buffers and in-place AEAD (`AeadInPlace`) so the hot path performs zero heap allocations per packet.
- Independent audio hardware clocks (e.g., MacBook CoreAudio vs. Linux USB DAC) naturally drift by tens of ppm. The adaptive PI resampler (`drift_compensation = "auto"`, bounded by `max_drift_ppm = 500`) smoothly tracks ring fill level to eliminate periodic underrun/overrun clicks over multi-hour sessions.

### 100% Pure-Rust Linux Build (Zero C `-devel` Dependencies)
- On Linux, `audiobridge-cli` and `audiobridge-tray` (`ksni` StatusNotifierItem over D-Bus) compile with plain `cargo build --workspace` — no `libasound2-dev`, no GTK/Qt headers, no C toolchain required.
- Linux audio capture and playback interface cleanly with user-space PipeWire (`pw-cat`, `pactl`, and PipeWire drop-in modules) without requiring `sudo`.

### MTU-Safe Datagrams (`1088 B` / `1052 B` <= `1232 B`)
- Tailscale's WireGuard TUN uses a 1280-byte MTU (`1280 - 40 IPv6 - 8 UDP = 1232 B` max safe UDP payload).
- Default `256` frames @ `48 kHz` stereo `S16LE` (`5.33 ms/pkt`, `1024 B` PCM) yields `1088 B` (`AB01`) or `1052 B` (`VBAN`), guaranteeing zero fragmentation on both Ethernet and Tailscale.

### CoreAudio Process Tap & PipeWire Virtual Sink (Zero `sudo`)
- macOS 14.2+ `AudioHardwareCreateProcessTap` captures system audio in user space with native TCC consent (`NSAudioCaptureUsageDescription`) and a visible recording indicator — no third-party HAL driver or `sudo`.
- Linux `libpipewire-module-null-sink` (**"AudioBridge Remote Speakers"**) lets users switch system or per-app audio to remote peers in KDE/GNOME Sound Settings without leaking audio to local PC speakers.
