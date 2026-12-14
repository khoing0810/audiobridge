# AudioBridge Wire Protocol Specification (`AB01` and `VBAN`)

This document defines the wire protocol implemented in `crates/audiobridge-core` (`#![forbid(unsafe_code)]`). Linux (pure-Rust CLI and tray) and macOS (thin Swift shell linked through `crates/audiobridge-ffi`) share this single implementation. Byte-exact test vectors live in `spec/test-vectors.json`.

---

## 1. Transport Profiles

| Profile | Network | Wire Format | Security Layer | Supported Directions and Features |
|---|---|---|---|---|
| `lan` | Direct LAN Unicast | **`AB01` (mandatory)** | App-layer `ChaCha20-Poly1305` + `HKDF-SHA256` + anti-replay | Bidirectional `macOS <-> Linux`, `Linux <-> Linux`, `macOS <-> macOS`; dynamic multi-sink pool switching |
| `tailscale-e2e` | Tailscale (`100.64.0.0/10`) | **`AB01` (mandatory)** | Tailscale WireGuard + `AB01` AEAD (pairwise PSK default or shared pool key) | Bidirectional across all supported platforms; dynamic multi-sink pool switching and `LIST_SINKS` |
| `tailscale-vban` | Tailscale (`100.64.0.0/10`) | `VBAN` (28-byte header) | Tailscale WireGuard + strict `100.64.0.0/10` local and peer IP pinning | Zero-daemon native PipeWire fast path (`macOS/Linux -> Linux`); static per-sink rules |

> **WARNING:**
> - Plaintext `VBAN` is refused on `lan`.
> - `tailscale-e2e` and `tailscale-vban` require local bind IP and peer IP inside Tailscale CGNAT (`100.64.0.0/10`) and reject `0.0.0.0` and LAN IPs.

> **NOTE:** On Tailscale profiles, WireGuard provides network-layer confidentiality and routing. `AB01` adds zero-allocation per-peer authentication and dynamic multi-sink control without TLS or PKI daemons.

---

## 2. MTU and Packet Size Limits

- **Maximum UDP payload:** `MAX_PACKET_BYTES = 1232`.
  - This limit prevents IPv4 and IPv6 fragmentation over Tailscale's 1280-byte TUN MTU (`1280 - 40 IPv6 - 8 UDP = 1232`).
- **Default audio quantum:** `256` frames at `48,000 Hz` stereo `S16LE` (`5.33 ms/pkt`). `[advanced].frame_count` allows `128`, `256`, or `288` frames.
  - `AB01`: `48 (header) + 1024 (PCM) + 16 (Poly1305 tag) = 1088 bytes <= 1232`.
  - `VBAN`: `28 (header) + 1024 (PCM) = 1052 bytes <= 1232`.

---

## 3. `AB01` Authenticated Encrypted Audio and Control Protocol

### 3.1 Wire Layout

```text
+---------------------------+------------------------------+--------------------+
| Header / AAD (48 bytes)   | Ciphertext (N bytes)         | Poly1305 Tag (16B) |
+---------------------------+------------------------------+--------------------+
|<----------------------- Minimum 64 B, Maximum 1232 B ------------------------>|
```

All multi-byte integers use **unsigned little-endian** byte order.

### 3.2 Header / AAD Fields (48 Bytes)

| Offset | Length | Name | Type | Allowed Values / Rules |
|---|---|---|---|---|
| `0..4` | 4 | `magic` | `[u8; 4]` | Exact ASCII `"AB01"` (`0x41, 0x42, 0x30, 0x31`) |
| `4` | 1 | `version` | `u8` | `0x01` |
| `5` | 1 | `packet_type` | `u8` | `1`=Audio PCM, `2`=TestTone PCM, `3`=Keepalive, `4`=ListSinksReq, `5`=SinkListResp, `6`=PingReq, `7`=PongResp |
| `6` | 1 | `sample_format` | `u8` | Audio/TestTone/Keepalive: `1`=`S16LE`, `2`=`F32LE`. Control (`4..=7`): MUST be `0` |
| `7` | 1 | `channels` | `u8` | Audio/TestTone/Keepalive: `1` or `2`. Control (`4..=7`): MUST be `0` |
| `8..12` | 4 | `sample_rate` | `u32` LE | Audio/TestTone/Keepalive: `44100`, `48000`, `96000`. Control (`4..=7`): MUST be `0` |
| `12..14` | 2 | `frame_count` | `u16` LE | Audio/TestTone: `1..=288` frames (`<= 1168 B` payload). Keepalive/ListSinksReq/PingReq/PongResp: `0`. SinkListResp: exact payload byte length (`<= 1168`) |
| `14` | 1 | `flags` | `u8` | Bit 0 (`0x01`): `FLAG_MUTED`. Bits `1..7` MUST be `0` |
| `15` | 1 | `sink_slot` | `u8` | `0` = receiver default exposed sink; `1..=255` = specific exposed sink slot on receiver |
| `16..32` | 16 | `session_id` | `[u8; 16]` | 128-bit CSPRNG random session salt generated on every sender start |
| `32..40` | 8 | `sequence` | `u64` LE | Strictly monotonic counter starting at `1` (`0` is invalid; fails closed before `u64::MAX`) |
| `40..48` | 8 | `timestamp_sec` | `u64` LE | Sender Unix epoch seconds (UTC). Receiver enforces `abs_diff(now, ts) <= max_clock_skew_sec` (default `30`, bounded `5..=120`) |

### 3.3 Authenticated Control Payloads (`4..=7`)

- `ListSinksReq (4)`: 0-byte plaintext payload. The receiver drops unauthenticated packets silently to prevent reflection and enumeration. Authenticated peers receive an encrypted `SinkListResp (5)`.
- `SinkListResp (5)`: UTF-8 JSON array (`<= 1168 B`). Example:
  ```json
  [{"slot":1,"name":"Desk Speakers","rate":48000,"default":true},{"slot":2,"name":"HDMI Monitor","rate":48000,"default":false}]
  ```
- `PingReq (6)` / `PongResp (7)`: 0-byte payload liveness and RTT check. The receiver stays silent to unauthenticated callers.

### 3.4 Key Schedule and Zero-Allocation AEAD Construction

- **Master key (`psk`):** 32 bytes (256-bit CSPRNG), stored atomically with mode `0600` as unpadded base64url (43 characters).
  - **Pairwise mode (default):** Unique key file per peer pair (`keys/<peer>.key`), with `info = b"audiobridge-ab01-session-key-v1"`.
  - **Shared pool key mode (optional):** Shared pool key file with domain separation (`b"audiobridge-ab01-pool-v1:" || pool_id`).
- **Per-session subkey (HKDF-SHA256, RFC 5869):** `HKDF-SHA256(ikm=psk, salt=session_id, info=...) -> 32-byte session_key`.
- **AEAD cipher (`ChaCha20-Poly1305`, RFC 8439, `AeadInPlace`):**
  - `nonce (12 B) = [0, 0, 0, 0] || sequence.to_le_bytes()`
  - `aad = header[0..48]` (covers `sink_slot`, `flags`, `packet_type`, `session_id`, `sequence`, `timestamp_sec`)
  - Output: `header[0..48] || ciphertext[0..N] || tag[0..16]`

### 3.5 Receiver Verification Order (Fail-Closed)

The receiver executes these steps in exact order:

1. Verify `64 <= packet.len() <= 1232`.
2. Parse and validate all 48 header bytes and exact payload length.
3. Verify the source IP against the allowlist (when configured; mandatory on Tailscale profiles).
4. Verify timestamp freshness (`abs_diff(now, ts) <= max_clock_skew_sec`).
5. If `session_id` is in the LRU cache (capacity 4), run non-mutating anti-replay `check(sequence)`.
6. If `session_id` is uncached, enforce the token-bucket rate limit (`8/s`) before HKDF without inserting into the cache or evicting active sessions.
7. Run `ChaCha20-Poly1305` open (`AeadInPlace`). If verification fails, drop the packet silently with zero replies and zero state changes.
8. Only after AEAD succeeds: insert or promote the session in the LRU cache, commit `sequence` to the 64-packet sliding bitmap, enforce contention and sink-switch rate limits, sanitize `F32LE` (`NaN`/`±Inf`/subnormals -> `0.0`, clamp `[-1, 1]`), and honor `FLAG_MUTED`.

---

## 4. `VBAN` 28-Byte Format (`tailscale-vban` and `127.0.0.1` PipeWire Loopback)

The `VBAN` format uses the standard 28-byte header:
- `magic`: `"VBAN"` (4 bytes).
- `format_sr`: `48000 -> 3`, `44100 -> 16`, `96000 -> 4`.
- `nbs`: `frames - 1`.
- `nbc`: `channels - 1`.
- `bit`: `0x01` (`S16LE`) or `0x04` (`F32LE`).
- `stream_name`: 16-byte ASCII matching `[A-Za-z0-9_-]{1,16}`.
- `nu_frame`: `u32` little-endian frame counter.
- Payload: raw little-endian PCM (`<= 1204 B`).
