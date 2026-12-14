# AudioBridge Security Model & Hardening

AudioBridge balances **strong end-to-end cryptography where the network is untrusted (Direct LAN)** with **pragmatic reliance on Tailscale's WireGuard layer** when running on a private tailnet — avoiding bloated PKI/TLS daemons while closing real audio-streaming attack vectors.

---

## Threat Matrix & Controls

| # | Attack Vector | Scope | Enforced Control |
|---|---|---|---|
| 1 | **LAN Passive Eavesdropping** | Direct LAN | Mandatory `AB01` AEAD (`ChaCha20-Poly1305`). Plaintext refused at config and runtime. |
| 2 | **Unauthorized Audio Injection / IP Spoofing** | LAN & Pool | 128-bit Poly1305 MAC over 48-byte AAD (including `sink_slot`) + PCM payload. Unauthenticated packets dropped before reaching audio buffers. |
| 3 | **Packet Replay & Cross-Restart Replay** | LAN & Pool | 128-bit CSPRNG `session_id` + 64-bit monotonic `sequence` + 64-packet sliding bitmap + bounded `±5..120 s` (default `±30 s`) UTC freshness bound in AAD. |
| 4 | **Pre-Auth Replay Window Poisoning** | LAN & Pool | Replay window and LRU session cache are **never mutated before AEAD verifies**. |
| 5 | **Unknown-Session HKDF / Cache Eviction DoS** | LAN & Pool | Token-bucket rate limit before HKDF; unauthenticated sessions never evict active LRU entries. |
| 6 | **UDP Reflection / Sink Enumeration Oracle** | LAN & Pool | Receiver is strictly silent on all invalid/unauthenticated packets — including `LIST_SINKS` and `PING` probes. |
| 7 | **Unintended Output Exposure & Pool Lateral Movement** | Multi-device Pool | Receiver exposes ONLY sinks matching `expose_sinks` (`[]` disables receive socket). **Pairwise 256-bit PSKs** by default isolate compromised devices; optional shared pool key binds domain separation. |
| 8 | **Sink-Thrashing & Contention Hijack** | Multi-device Pool | Sink retargeting is rate-limited (default max 2 switches/sec); configurable `contention_policy` (`mix` default, `reject-busy`, or `last-sender-wins`) + `max_concurrent_senders`. |
| 9 | **Malformed Packet / Memory Corruption** | All | `#![forbid(unsafe_code)]` in `audiobridge-core`; FFI `unsafe` strictly quarantined to `audiobridge-ffi` with explicit null/bounds checks; `64..=1232` MTU cap; lock-free bounded `rtrb` SPSC rings; zero heap allocations on audio RT threads. |
| 10 | **Acoustic Safety / NaN / Ear-Blast** | All | DSP zeroes `NaN`/`±Inf`/subnormals and clamps `[-1.0, 1.0]`; smooth gain slewing prevents clicks; adaptive PI resampler prevents long-run drift glitches. |
| 11 | **Key Exposure (`ps aux`, `0644` files, memory)** | Local | Keys never accepted via CLI flags; atomic `0600` creation; strict refusal if `mode & 0o077 != 0`; `ZeroizeOnDrop` + redacted `Debug`. |
| 12 | **Tailscale Profile Misbinding** | Tailscale | `tailscale-e2e` and `tailscale-vban` validate local & peer IPs inside RFC 6598 `100.64.0.0/10` and reject `0.0.0.0`/LAN IPs, deferring network-layer encryption on `tailscale-vban` cleanly to WireGuard. |
| 13 | **PipeWire / Systemd / XML Config Injection** | Local | Strict identifier allowlists (`[A-Za-z0-9._:-]`) reject quotes, braces, newlines, semicolons, XML control chars, and `..`. |
| 14 | **Local Privilege Escalation & Stealth Capture** | Local | Zero `sudo` required on Linux or macOS; systemd user units enforce `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, `MemoryDenyWriteExecute=yes`; macOS uses standard TCC (`NSAudioCaptureUsageDescription`) with visible menu-bar indicator. |
