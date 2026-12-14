# AudioBridge Wire Protocol Specification (`AB01` & `VBAN`)

This document is the single source of truth implemented identically by `crates/audiobridge-core` (Rust) and `macos/Sources/AudioBridgeKit` (Swift). Canonical byte-level vectors live in `spec/test-vectors.json` and are validated by both implementations in CI.

---

## 1. Transport Profiles

| Profile | Network | Wire Format | Confidentiality & Auth | Supported Directions |
|---|---|---|---|---|
| `lan` | Direct LAN Unicast | **`AB01` (mandatory)** | ChaCha20-Poly1305 + HKDF-SHA256 + anti-replay | macOS ↔ Linux, Linux ↔ Linux, macOS ↔ macOS |
| `tailscale-e2e` | Tailscale (`100.64.0.0/10`) | **`AB01` (mandatory)** | WireGuard + ChaCha20-Poly1305 (defense-in-depth) | macOS ↔ Linux, Linux ↔ Linux, macOS ↔ macOS |
| `tailscale-vban` | Tailscale (`100.64.0.0/10`) | `VBAN` (28-byte header) | WireGuard kernel tunnel + strict Tailscale IP bind & peer IP allowlist | macOS → Linux (native PipeWire `libpipewire-module-vban-recv`, zero receiver daemon) |

> **Hard Security Rule:** Plaintext (`VBAN`) is **refused** on `lan`. `tailscale-vban` requires both local bind IP and peer allowlist IP to validate as Tailscale CGNAT (`100.64.0.0/10`) IPv4 addresses.

---

## 2. MTU & Packet Size Limits

- **Maximum UDP payload:** `MAX_PACKET_BYTES = 1232`
  - Ensures zero IPv4/IPv6 fragmentation even across Tailscale's 1280-byte TUN MTU (`1280 - 40 IPv6 - 8 UDP = 1232`).
- **Recommended audio frame quantum:** `256` frames @ `48,000 Hz` stereo `S16LE` (`5.33 ms/packet`):
  - `AB01`: `48 (header) + 1024 (PCM) + 16 (Poly1305 tag) = 1088 bytes <= 1232`
  - `VBAN`: `28 (header) + 1024 (PCM) = 1052 bytes <= 1232`

---

## 3. `AB01` Authenticated Encrypted Audio Protocol

### 3.1 Wire Layout

```
+---------------------------+------------------------------+--------------------+
| Header / AAD (48 bytes)   | Ciphertext (N bytes)         | Poly1305 Tag (16B) |
+---------------------------+------------------------------+--------------------+
|<----------------------- Minimum 64 B, Maximum 1232 B ------------------------>|
```

All multi-byte integers are **unsigned little-endian**.

### 3.2 Header / AAD Fields (48 bytes)

| Offset | Length | Name | Type | Allowed Values / Rules |
|---|---|---|---|---|
| `0..4` | 4 | `magic` | `[u8; 4]` | Exact ASCII `"AB01"` (`0x41, 0x42, 0x30, 0x31`) |
| `4` | 1 | `version` | `u8` | `0x01` |
| `5` | 1 | `packet_type` | `u8` | `1` = Audio PCM, `2` = Test Tone PCM, `3` = Keepalive (`frame_count == 0`) |
| `6` | 1 | `sample_format` | `u8` | `1` = `S16LE` (2 B/sample), `2` = `F32LE` (4 B/sample) |
| `7` | 1 | `channels` | `u8` | `1` (mono) or `2` (stereo) |
| `8..12` | 4 | `sample_rate` | `u32` LE | Whitelist only: `44100`, `48000`, `96000` |
| `12..14` | 2 | `frame_count` | `u16` LE | `0` for Keepalive; `1..=288` for Audio/TestTone. Must satisfy `48 + frame_count * channels * bytes_per_sample + 16 <= 1232` |
| `14..16` | 2 | `flags` | `u16` LE | Bit 0 (`0x0001`): `FLAG_MUTED`. Bits 1..15 MUST be `0` (packets with unknown bits are rejected) |
| `16..32` | 16 | `session_id` | `[u8; 16]` | 128-bit CSPRNG random salt generated fresh on every sender start |
| `32..40` | 8 | `sequence` | `u64` LE | Strictly monotonic packet counter starting at `1` (`0` is invalid; sender halts before `u64::MAX`) |
| `40..48` | 8 | `timestamp_sec` | `u64` LE | Sender Unix epoch seconds (UTC). Receiver enforces `|now - timestamp_sec| <= max_clock_skew_sec` (default `30`) |

### 3.3 Key Schedule & AEAD Construction

- **Pre-Shared Key (`psk`):** 32 bytes (256-bit CSPRNG), stored in a `0600` file encoded as unpadded base64url (43 chars).
- **Session Subkey Derivation (HKDF-SHA256, RFC 5869):**
  - `IKM` = `psk` (32 bytes)
  - `salt` = `session_id` (16 bytes)
  - `info` = ASCII `"audiobridge-ab01-session-key-v1"` (31 bytes)
  - `L` = 32 bytes → `session_key`
- **AEAD Cipher:** `ChaCha20-Poly1305` (RFC 8439)
  - `key` = `session_key` (32 bytes)
  - `nonce` (12 bytes) = `[0x00, 0x00, 0x00, 0x00] || sequence.to_le_bytes()`
  - `aad` = exact 48-byte `header[0..48]`
  - `plaintext` = interleaved PCM frames (`frame_count * channels * bytes_per_sample` bytes; empty for Keepalive)
  - Output appended to header: `ciphertext || tag` (16-byte Poly1305 tag).

### 3.4 Receiver Verification Order (Fail-Closed)

1. Verify `64 <= packet.len() <= 1232`.
2. Parse and strictly validate all 48 header bytes, including exact payload byte length match (`packet.len() - 64 == frame_count * channels * bytes_per_sample`).
3. Verify source IP matches allowlist (when configured; mandatory in Tailscale mode).
4. Verify timestamp freshness: `abs_diff(now_unix_sec, header.timestamp_sec) <= max_clock_skew_sec`.
5. If `session_id` is in the authenticated LRU session cache (capacity `4`):
   - **Pre-check** anti-replay window (64-packet sliding window) **without mutating state**. Drop duplicates / stale sequences immediately.
   - Use cached `session_key`.
6. If `session_id` is **not** in cache:
   - Check unknown-session HKDF rate limiter (token bucket: default max `8` derivations/sec, burst `8`). Drop if exhausted.
   - Derive candidate `session_key` via HKDF-SHA256 **without inserting into cache or evicting existing sessions**.
7. Run `ChaCha20-Poly1305` open with `aad = header[0..48]` and `nonce`.
   - **On failure:** drop silently (never send any UDP reply; do NOT mutate replay state or session cache).
8. **Only after AEAD succeeds:**
   - Insert/promote `(session_id, session_key)` in the LRU session cache and commit `sequence` to its 64-packet anti-replay window.
   - Sanitize audio payload: for `F32LE`, zero `NaN`/`±Inf`/subnormals and clamp to `[-1.0, 1.0]`. If `FLAG_MUTED` is set, zero output samples cleanly.

---

## 4. `VBAN` 28-Byte Wire Format (`tailscale-vban` & Local PipeWire Loopback)

Used only on `tailscale-vban` (inside WireGuard with strict `100.64.0.0/10` binding & peer IP allowlist) or strictly over `127.0.0.1` loopback into PipeWire on Linux.

| Offset | Length | Field | Value |
|---|---|---|---|
| `0..4` | 4 | `vban` | ASCII `"VBAN"` |
| `4` | 1 | `format_sr` | Lower 5 bits = SR table index (`3` = 48000 Hz, `16` = 44100 Hz, `4` = 96000 Hz); upper 3 bits = `0x00` (Audio) |
| `5` | 1 | `format_nbs` | `frame_count - 1` (`0..=255`, i.e. 1..=256 frames) |
| `6` | 1 | `format_nbc` | `channels - 1` (`0` = mono, `1` = stereo) |
| `7` | 1 | `format_bit` | `0x01` = `S16LE`, `0x04` = `F32LE` (upper 5 bits codec = `0x00` PCM) |
| `8..24` | 16 | `stream_name` | ASCII `[A-Za-z0-9_-]{1,16}`, NUL-padded to 16 bytes |
| `24..28` | 4 | `nu_frame` | `u32` LE monotonic packet counter |
| `28..` | N | `pcm_data` | Raw interleaved little-endian PCM (`<= 1204` bytes so total `<= 1232`) |
