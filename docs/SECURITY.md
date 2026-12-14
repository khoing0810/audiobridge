# AudioBridge Security Model and Hardening

AudioBridge enforces end-to-end AEAD cryptography on untrusted LAN networks (`lan`) and combines WireGuard with optional `AB01` authentication on Tailscale (`tailscale-e2e`, `tailscale-vban`). This design blocks audio-streaming threats without requiring PKI or TLS daemons.

---

## Threat Matrix and Enforced Controls

| # | Attack Vector | Scope | Enforced Control |
|---|---|---|---|
| 1 | **LAN Passive Eavesdropping** | Direct LAN | Mandatory `AB01` AEAD (`ChaCha20-Poly1305`). Plaintext is refused at config validation and runtime. |
| 2 | **Unauthorized Audio Injection / IP Spoofing** | LAN & Pool | 128-bit Poly1305 MAC over 48-byte AAD (including `sink_slot`) and PCM payload. The receiver drops unauthenticated packets before they reach audio buffers. |
| 3 | **Packet Replay & Cross-Restart Replay** | LAN & Pool | 128-bit CSPRNG `session_id`, 64-bit monotonic `sequence`, 64-packet sliding bitmap, and bounded `±5..120 s` (default `±30 s`) UTC freshness bound in AAD. |
| 4 | **Pre-Auth Replay Window Poisoning** | LAN & Pool | The receiver never mutates the replay window or LRU session cache before AEAD verification succeeds. |
| 5 | **Unknown-Session HKDF / Cache Eviction DoS** | LAN & Pool | Token-bucket rate limit runs before HKDF. Unauthenticated sessions never evict active LRU entries. |
| 6 | **UDP Reflection / Sink Enumeration Oracle** | LAN & Pool | The receiver stays strictly silent on all invalid or unauthenticated packets, including `LIST_SINKS` and `PING` probes. |
| 7 | **Unintended Sink Exposure & Pool Lateral Movement** | Multi-peer Pool | The receiver exposes only sinks matching `expose_sinks` (`[]` disables the receive socket). Pairwise 256-bit PSKs isolate compromised peers by default. Optional shared pool keys enforce domain separation. |
| 8 | **Sink-Thrashing & Contention Hijack** | Multi-peer Pool | Sink retargeting is rate-limited (default max 2 switches/sec). `[advanced].contention_policy` enforces `mix` (default), `reject-busy`, or `last-sender-wins` with `max_concurrent_senders`. |
| 9 | **Malformed Packet / Memory Corruption** | All | `audiobridge-core` enforces `#![forbid(unsafe_code)]`. All FFI `unsafe` code is quarantined in `audiobridge-ffi` with null and bounds checks. Packets are capped at `64..=1232` bytes. Real-time audio threads use lock-free bounded `rtrb` SPSC rings with zero heap allocations. |
| 10 | **Acoustic Safety / NaN / Ear-Blast** | All | DSP zeroes `NaN`, `±Inf`, and subnormals, and clamps samples to `[-1.0, 1.0]`. Smooth gain slewing prevents clicks. The adaptive PI resampler prevents long-run drift glitches. |
| 11 | **Key Exposure (`ps aux`, `0644` files, memory)** | Local | CLI flags never accept raw keys. Key files are created atomically with mode `0600`. Startup refuses any key file with `mode & 0o077 != 0`. Keys implement `ZeroizeOnDrop` and redacted `Debug`. |
| 12 | **Tailscale Profile Misbinding** | Tailscale | `tailscale-e2e` and `tailscale-vban` require local and peer IPs inside RFC 6598 `100.64.0.0/10` and reject `0.0.0.0` and LAN IPs. `tailscale-vban` relies on WireGuard for network-layer encryption. |
| 13 | **PipeWire / Systemd / XML Config Injection** | Local | Strict identifier allowlists (`[A-Za-z0-9._:-]`) reject quotes, braces, newlines, semicolons, XML control characters, and `..`. |
| 14 | **Local Privilege Escalation & Stealth Capture** | Local | Linux and macOS require zero `sudo`. Systemd user units enforce `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and `MemoryDenyWriteExecute=yes`. macOS uses standard TCC (`NSAudioCaptureUsageDescription`) with a visible menu-bar indicator. |

---

## Operational Rules

> **WARNING:** Never share a key file over an unencrypted channel or commit a key file to Git. Always keep key files and `pool.toml` at mode `0600`.

> **NOTE:** Run `audiobridge doctor --config ~/.config/audiobridge/pool.toml` after any configuration change to verify key file permissions, IP pinning, and MTU limits.
