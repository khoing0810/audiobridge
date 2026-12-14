#![forbid(unsafe_code)]

//! Generates canonical cross-language v0.2 golden test vectors at `spec/test-vectors.json`.

use audiobridge_core::crypto::{
    build_nonce, derive_session_key, derive_session_key_with_domain, Ab01Sender, Psk, HKDF_INFO,
    HKDF_POOL_INFO_PREFIX,
};
use audiobridge_core::protocol::{
    encode_sink_list, PacketType, SampleFormat, SinkDescriptor, DEFAULT_SINK_SLOT, FLAG_MUTED,
    HEADER_BYTES, TAG_BYTES,
};
use audiobridge_core::vban::{VbanHeader, VbanSampleFormat};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

fn main() {
    // Fixed deterministic test PSK (0x00..=0x1f) and session_id (0xa0..=0xaf)
    let psk_bytes: [u8; 32] = std::array::from_fn(|i| i as u8);
    let session_id: [u8; 16] = std::array::from_fn(|i| 0xa0u8 + (i as u8));
    let psk = Psk::from_bytes(psk_bytes);
    let session_key = derive_session_key(&psk, &session_id);
    let pool_domain = "home-studio";
    let pool_session_key =
        derive_session_key_with_domain(&psk, &session_id, Some(pool_domain)).unwrap();

    // Vector 1: AB01 Audio S16LE 48kHz 2ch 4-frame packet (seq=1, ts=1765680000, flags=0, sink_slot=2)
    let v1_samples: [i16; 8] = [0, 1000, -1000, 16384, -16384, 32767, -32768, 42];
    let mut v1_plaintext = Vec::with_capacity(16);
    for s in v1_samples {
        v1_plaintext.extend_from_slice(&s.to_le_bytes());
    }
    let mut sender1 = Ab01Sender::with_session_id_and_sequence(&psk, session_id, 1).unwrap();
    let mut v1_wire = Vec::new();
    let v1_hdr = sender1
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            2,
            1_765_680_000,
            &v1_plaintext,
            &mut v1_wire,
        )
        .unwrap();
    let v1_nonce = build_nonce(v1_hdr.sequence);

    // Vector 2: AB01 TestTone F32LE 48kHz 2ch 2-frame packet with FLAG_MUTED (seq=42, ts=1765680005, flags=1, sink_slot=0)
    let v2_samples: [f32; 4] = [0.25, -0.25, 0.5, -0.5];
    let mut v2_plaintext = Vec::with_capacity(16);
    for s in v2_samples {
        v2_plaintext.extend_from_slice(&s.to_le_bytes());
    }
    let mut sender2 = Ab01Sender::with_session_id_and_sequence(&psk, session_id, 42).unwrap();
    let mut v2_wire = Vec::new();
    let v2_hdr = sender2
        .seal_packet(
            PacketType::TestTone,
            SampleFormat::F32Le,
            2,
            48_000,
            2,
            FLAG_MUTED,
            DEFAULT_SINK_SLOT,
            1_765_680_005,
            &v2_plaintext,
            &mut v2_wire,
        )
        .unwrap();
    let v2_nonce = build_nonce(v2_hdr.sequence);

    // Vector 3: AB01 Keepalive 0-frame packet (seq=100, ts=1765680010, flags=0, sink_slot=0)
    let mut sender3 = Ab01Sender::with_session_id_and_sequence(&psk, session_id, 100).unwrap();
    let mut v3_wire = Vec::new();
    let v3_hdr = sender3
        .seal_keepalive(
            SampleFormat::S16Le,
            2,
            48_000,
            0,
            DEFAULT_SINK_SLOT,
            1_765_680_010,
            &mut v3_wire,
        )
        .unwrap();
    assert_eq!(v3_wire.len(), 64);
    let v3_nonce = build_nonce(v3_hdr.sequence);

    // Vector 4: AB01 Control ListSinksReq (seq=101, ts=1765680011, 64 bytes)
    let mut sender4 = Ab01Sender::with_session_id_and_sequence(&psk, session_id, 101).unwrap();
    let mut v4_wire = Vec::new();
    let v4_hdr = sender4
        .seal_list_sinks_req(1_765_680_011, &mut v4_wire)
        .unwrap();
    assert_eq!(v4_wire.len(), 64);
    let v4_nonce = build_nonce(v4_hdr.sequence);

    // Vector 5: AB01 Control SinkListResp (seq=102, ts=1765680012, encrypted JSON sink list)
    let sinks = vec![
        SinkDescriptor {
            slot: 1,
            name: "Desk Speakers".to_string(),
            rate: 48_000,
            default: true,
        },
        SinkDescriptor {
            slot: 2,
            name: "HDMI Monitor".to_string(),
            rate: 48_000,
            default: false,
        },
    ];
    let v5_plaintext = encode_sink_list(&sinks).unwrap();
    let mut sender5 = Ab01Sender::with_session_id_and_sequence(&psk, session_id, 102).unwrap();
    let mut v5_wire = Vec::new();
    let v5_hdr = sender5
        .seal_sink_list_resp(&sinks, 1_765_680_012, &mut v5_wire)
        .unwrap();
    let v5_nonce = build_nonce(v5_hdr.sequence);

    // VBAN Vector: 48kHz 2ch S16LE 4-frame packet (stream_name="AudioBridge", nu_frame=7)
    let vban_hdr = VbanHeader {
        sample_rate: 48_000,
        frame_count: 4,
        channels: 2,
        sample_format: VbanSampleFormat::S16Le,
        stream_name: "AudioBridge".to_string(),
        nu_frame: 7,
    };
    let mut vban_wire = Vec::new();
    vban_hdr
        .encode_packet(&v1_plaintext, &mut vban_wire)
        .unwrap();

    // Negative / tampered wire packets derived from Vector 1
    let mut neg_flipped_aad_ts = v1_wire.clone();
    neg_flipped_aad_ts[40] ^= 0x01; // flip LSB of timestamp_sec (still within clock skew, fails AEAD AAD)

    let mut neg_flipped_aad_sink_slot = v1_wire.clone();
    neg_flipped_aad_sink_slot[15] ^= 0x01; // tamper sink_slot from 2 -> 3 (valid header, fails AEAD AAD)

    let mut neg_flipped_ciphertext = v1_wire.clone();
    neg_flipped_ciphertext[HEADER_BYTES] ^= 0x80; // flip first ciphertext byte

    let mut neg_flipped_tag = v1_wire.clone();
    let last_idx = neg_flipped_tag.len() - 1;
    neg_flipped_tag[last_idx] ^= 0x01; // flip last tag byte

    let mut neg_invalid_magic = v1_wire.clone();
    neg_invalid_magic[3] = b'2'; // "AB02"

    let mut neg_reserved_flag = v1_wire.clone();
    neg_reserved_flag[14] |= 0x02; // set reserved flag bit 1

    let doc = json!({
        "spec_version": "2.0",
        "hkdf_info_ascii": std::str::from_utf8(HKDF_INFO).unwrap(),
        "hkdf_pool_info_prefix_ascii": std::str::from_utf8(HKDF_POOL_INFO_PREFIX).unwrap(),
        "key_material": {
            "psk_hex": hex::encode(psk.as_bytes()),
            "psk_base64url": psk.to_base64url(),
            "session_id_hex": hex::encode(session_id),
            "session_key_hex": hex::encode(session_key.as_bytes()),
            "pool_domain": pool_domain,
            "pool_session_key_hex": hex::encode(pool_session_key.as_bytes()),
        },
        "ab01_vectors": [
            {
                "name": "ab01_audio_s16le_48k_2ch_4frames_slot2",
                "packet_type": 1,
                "sample_format": 1,
                "channels": 2,
                "sample_rate": 48000,
                "frame_count": 4,
                "flags": 0,
                "sink_slot": 2,
                "session_id_hex": hex::encode(session_id),
                "sequence": 1,
                "timestamp_sec": 1765680000u64,
                "nonce_hex": hex::encode(v1_nonce),
                "plaintext_pcm_hex": hex::encode(&v1_plaintext),
                "expected_opened_pcm_hex": hex::encode(&v1_plaintext),
                "header_hex": hex::encode(&v1_wire[..HEADER_BYTES]),
                "ciphertext_hex": hex::encode(&v1_wire[HEADER_BYTES..v1_wire.len() - TAG_BYTES]),
                "tag_hex": hex::encode(&v1_wire[v1_wire.len() - TAG_BYTES..]),
                "wire_packet_hex": hex::encode(&v1_wire),
            },
            {
                "name": "ab01_test_tone_f32le_48k_2ch_2frames_muted",
                "packet_type": 2,
                "sample_format": 2,
                "channels": 2,
                "sample_rate": 48000,
                "frame_count": 2,
                "flags": 1,
                "sink_slot": 0,
                "session_id_hex": hex::encode(session_id),
                "sequence": 42,
                "timestamp_sec": 1765680005u64,
                "nonce_hex": hex::encode(v2_nonce),
                "plaintext_pcm_hex": hex::encode(&v2_plaintext),
                "expected_opened_pcm_hex": hex::encode(vec![0u8; v2_plaintext.len()]),
                "header_hex": hex::encode(&v2_wire[..HEADER_BYTES]),
                "ciphertext_hex": hex::encode(&v2_wire[HEADER_BYTES..v2_wire.len() - TAG_BYTES]),
                "tag_hex": hex::encode(&v2_wire[v2_wire.len() - TAG_BYTES..]),
                "wire_packet_hex": hex::encode(&v2_wire),
            },
            {
                "name": "ab01_keepalive_0frames",
                "packet_type": 3,
                "sample_format": 1,
                "channels": 2,
                "sample_rate": 48000,
                "frame_count": 0,
                "flags": 0,
                "sink_slot": 0,
                "session_id_hex": hex::encode(session_id),
                "sequence": 100,
                "timestamp_sec": 1765680010u64,
                "nonce_hex": hex::encode(v3_nonce),
                "plaintext_pcm_hex": "",
                "expected_opened_pcm_hex": "",
                "header_hex": hex::encode(&v3_wire[..HEADER_BYTES]),
                "ciphertext_hex": "",
                "tag_hex": hex::encode(&v3_wire[HEADER_BYTES..]),
                "wire_packet_hex": hex::encode(&v3_wire),
            },
            {
                "name": "ab01_control_list_sinks_req",
                "packet_type": 4,
                "sample_format": 0,
                "channels": 0,
                "sample_rate": 0,
                "frame_count": 0,
                "flags": 0,
                "sink_slot": 0,
                "session_id_hex": hex::encode(session_id),
                "sequence": 101,
                "timestamp_sec": 1765680011u64,
                "nonce_hex": hex::encode(v4_nonce),
                "plaintext_pcm_hex": "",
                "expected_opened_pcm_hex": "",
                "header_hex": hex::encode(&v4_wire[..HEADER_BYTES]),
                "ciphertext_hex": "",
                "tag_hex": hex::encode(&v4_wire[HEADER_BYTES..]),
                "wire_packet_hex": hex::encode(&v4_wire),
            },
            {
                "name": "ab01_control_sink_list_resp",
                "packet_type": 5,
                "sample_format": 0,
                "channels": 0,
                "sample_rate": 0,
                "frame_count": v5_hdr.frame_count,
                "flags": 0,
                "sink_slot": 0,
                "session_id_hex": hex::encode(session_id),
                "sequence": 102,
                "timestamp_sec": 1765680012u64,
                "nonce_hex": hex::encode(v5_nonce),
                "plaintext_json_utf8": std::str::from_utf8(&v5_plaintext).unwrap(),
                "plaintext_pcm_hex": hex::encode(&v5_plaintext),
                "expected_opened_pcm_hex": hex::encode(&v5_plaintext),
                "header_hex": hex::encode(&v5_wire[..HEADER_BYTES]),
                "ciphertext_hex": hex::encode(&v5_wire[HEADER_BYTES..v5_wire.len() - TAG_BYTES]),
                "tag_hex": hex::encode(&v5_wire[v5_wire.len() - TAG_BYTES..]),
                "wire_packet_hex": hex::encode(&v5_wire),
            }
        ],
        "vban_vectors": [
            {
                "name": "vban_s16le_48k_2ch_4frames",
                "sample_rate": 48000,
                "channels": 2,
                "frame_count": 4,
                "sample_format_bit": 1,
                "stream_name": "AudioBridge",
                "nu_frame": 7,
                "header_hex": hex::encode(&vban_wire[..28]),
                "plaintext_pcm_hex": hex::encode(&v1_plaintext),
                "wire_packet_hex": hex::encode(&vban_wire),
            }
        ],
        "negative_ab01_vectors": [
            {
                "name": "flipped_aad_timestamp_bit",
                "expected_failure": "authentication_failed",
                "now_unix_sec": 1765680000u64,
                "wire_packet_hex": hex::encode(&neg_flipped_aad_ts),
            },
            {
                "name": "flipped_aad_sink_slot_byte",
                "expected_failure": "authentication_failed",
                "now_unix_sec": 1765680000u64,
                "wire_packet_hex": hex::encode(&neg_flipped_aad_sink_slot),
            },
            {
                "name": "flipped_ciphertext_bit",
                "expected_failure": "authentication_failed",
                "now_unix_sec": 1765680000u64,
                "wire_packet_hex": hex::encode(&neg_flipped_ciphertext),
            },
            {
                "name": "flipped_poly1305_tag_bit",
                "expected_failure": "authentication_failed",
                "now_unix_sec": 1765680000u64,
                "wire_packet_hex": hex::encode(&neg_flipped_tag),
            },
            {
                "name": "invalid_magic",
                "expected_failure": "invalid_magic",
                "now_unix_sec": 1765680000u64,
                "wire_packet_hex": hex::encode(&neg_invalid_magic),
            },
            {
                "name": "reserved_flag_bit_set",
                "expected_failure": "reserved_flags_set",
                "now_unix_sec": 1765680000u64,
                "wire_packet_hex": hex::encode(&neg_reserved_flag),
            }
        ]
    });

    let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("spec/test-vectors.json");
    let serialized = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    fs::write(&out_path, serialized).expect("write spec/test-vectors.json");
    println!("Wrote {}", out_path.display());
}
