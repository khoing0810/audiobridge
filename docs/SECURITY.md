# AudioBridge Security Model & Hardening

AudioBridge streams live system audio across a network. System audio carries sensitive data (voice calls, notifications, screen-reader / TTS output) and drives physical speakers (an abuse surface for ear-blasting audio injection). This document enumerates every in-scope threat and the concrete control enforced in code and verified by automated regression tests.

---

## Threat Matrix & Controls

| # | Attack Vector | Impact | Enforced Control | Verified By |
|---|---|---|---|---|
| 1 | **LAN Passive Eavesdropping** (shared Wi-Fi / ARP spoofing) | Exposure of calls, meetings, private audio | **Mandatory `AB01` AEAD (`ChaCha20-Poly1305`)** on `lan` profile. Plaintext is refused at config validation and runtime. | `test_lan_refuses_plaintext`, interop suite |
| 2 | **Unauthorized LAN Audio Injection / IP Spoofing** | Loud/malicious audio blasted to speakers; ultrasonic smart-speaker triggers | 128-bit **Poly1305 MAC** over full 48-byte header (AAD) + PCM payload. Unauthenticated packets are dropped before reaching audio buffers. | `test_tampered_ciphertext_rejected`, `test_tampered_aad_rejected` |
| 3 | **Packet Replay & Cross-Restart Replay** | Replaying recorded audio bursts or stale sessions | 128-bit CSPRNG `session_id` + 64-bit monotonic `sequence` + **64-packet sliding anti-replay window** + **±30 s UTC timestamp freshness** bound into AAD. | `test_replay_duplicate_rejected`, `test_replay_outside_window_rejected`, `test_stale_timestamp_rejected` |
| 4 | **Pre-Auth Replay Window Poisoning** | Attacker sends spoofed packet with `sequence = u64::MAX` to lock out legitimate sender | Anti-replay window and LRU session table are **never mutated before AEAD verification succeeds**. | `test_forged_high_sequence_does_not_poison_window` |
| 5 | **Unknown-Session HKDF / Cache Eviction DoS** | Attacker floods random `session_id`s to burn CPU or evict legitimate session | Unknown `session_id`s are **rate-limited via token bucket** before HKDF, and **never inserted into the LRU cache** unless AEAD succeeds. | `test_unknown_session_flood_rate_limited_and_preserves_active_session` |
| 6 | **Nonce Reuse Across Restarts / Counter Exhaustion** | Catastrophic ChaCha20 keystream reuse | Every sender start generates a fresh 128-bit CSPRNG `session_id` and derives a unique per-session subkey via `HKDF-SHA256`; sender refuses to wrap `u64::MAX`. | `test_distinct_sessions_derive_distinct_keys`, `test_sequence_exhaustion_fails_closed` |
| 7 | **UDP Reflection / Amplification** | Receiver abused as DDoS reflector | Receiver is strictly **silent on all invalid/unauthenticated packets** — zero error replies. | `net.rs` receiver contract & socket test |
| 8 | **Malformed Packet / Buffer Overflow / OOM** | Remote crash or memory exhaustion | `#![forbid(unsafe_code)]` in `audiobridge-core`; strict `64..=1232` MTU cap; exact header-vs-payload length match; fixed-size bounded jitter ring buffer; zero dynamic allocation per packet on audio hot path. | `test_truncated_and_oversized_packets_rejected`, `test_mismatched_payload_length_rejected` |
| 9 | **Acoustic Safety / NaN / DC Blast** | Corrupt floats (`NaN`, `±Inf`, `+1e9`) damaging speakers/hearing | DSP sanitizer zeroes `NaN`/`±Inf`/subnormals and clamps samples to `[-1.0, 1.0]` before playback; smooth gain slewing prevents switching clicks. | `test_dsp_sanitizes_nan_inf_and_clamps` |
| 10 | **Key Exposure (`ps aux`, world-readable files, memory dumps)** | Local user or process steals PSK | Keys are **never accepted via CLI arguments** (only `0600` file or stdin/env); `keygen` writes atomically with `0600`; loader **refuses** files with group/other permission bits (`mode & 0o077 != 0`); key material implements `ZeroizeOnDrop`. | `test_insecure_keyfile_permissions_rejected`, `test_keygen_writes_0600` |
| 11 | **Tailscale Profile Misbinding** | Binding plaintext VBAN to `0.0.0.0` or LAN interface by mistake | `tailscale` and `tailscale-vban` profiles validate both local bind IP and peer IP are in **RFC 6598 CGNAT `100.64.0.0/10`** and reject `0.0.0.0` / LAN IPs. | `test_tailscale_rejects_non_cgnat_and_wildcard` |
| 12 | **PipeWire Config Injection** | Malicious stream/node name injects arbitrary PipeWire modules or shell commands | PipeWire config generator enforces strict character allowlists (`[A-Za-z0-9._:-]`), rejecting quotes, braces, newlines, semicolons, and path traversal. | `test_pipewire_config_rejects_injection` |
| 13 | **Local Privilege Escalation / Service Hardening** | Compromised daemon accesses unrelated user/system files | Zero `sudo` required on macOS or Linux. Generated systemd user units enable `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`. | `service.rs` unit tests |
| 14 | **Stealth macOS Audio Capture** | Undisclosed recording of system audio | macOS app declares explicit `NSAudioCaptureUsageDescription`, uses standard macOS TCC (`AudioHardwareCreateProcessTap`), and always displays a visible active indicator (`hifispeaker.fill`) in the menu bar. | `Info.plist` & `AppDelegate.swift` |

---

## Operational Security Checklist for Users

1. **Generate one unique 256-bit key per peer pair** using `audiobridge keygen --output ~/.config/audiobridge/peer.key`.
2. **Transfer the key out-of-band** (e.g., over SSH stdin, AirDrop, or a password manager — never over unencrypted email/chat).
3. **Verify key file permissions** stay `0600` (`chmod 600 ~/.config/audiobridge/peer.key`).
4. **Keep system clocks synced** via NTP (default anti-replay freshness window is ±30 seconds).
5. **Prefer `tailscale-e2e` or `lan` (AEAD)** on untrusted networks; use `tailscale-vban` only between trusted devices on your private Tailscale tailnet.
6. **Never expose UDP ports to the public internet** — bind strictly to your LAN interface IP or Tailscale `100.x.x.x` IP.
