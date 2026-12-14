#![forbid(unsafe_code)]

//! Comprehensive adversarial security regression suite mapped to `docs/SECURITY.md`
//! plus bit-exact verification against `spec/test-vectors.json`.

use audiobridge_core::config::{BridgeConfig, BridgeRole, ConfigError};
use audiobridge_core::crypto::{
    build_nonce, derive_session_key, derive_session_key_with_domain, Ab01Receiver, Ab01Sender,
    CryptoError, Psk, ReceiverConfig,
};
use audiobridge_core::dsp::{f32_to_s16le_interleaved, sanitize_f32_sample, sanitize_f32_slice};
use audiobridge_core::pipewire::{
    render_vban_recv_conf, render_virtual_sink_conf, validate_pipewire_ident, VbanRecvBindMode,
    VbanRecvConfig, VirtualSinkConfig,
};
use audiobridge_core::protocol::{
    decode_sink_list, encode_sink_list, Ab01Header, PacketType, ProtocolError, SampleFormat,
    SinkDescriptor, DEFAULT_SINK_SLOT, FLAG_MUTED, HEADER_BYTES, MAX_PACKET_BYTES,
    MIN_PACKET_BYTES,
};
use audiobridge_core::transport::{
    validate_transport_policy, TransportError, TransportProfile, WireFormat,
};
use audiobridge_core::vban::{VbanError, VbanHeader, VbanSampleFormat, VBAN_MAX_PACKET_BYTES};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

const BASE_TS: u64 = 1_765_680_000;

fn sample_s16_payload(frames: usize, channels: usize) -> Vec<u8> {
    (0..frames * channels * 2)
        .map(|i| (i % 251) as u8)
        .collect()
}

fn temp_test_path(label: &str) -> PathBuf {
    let mut rand_bytes = [0u8; 8];
    let psk = Psk::generate();
    rand_bytes.copy_from_slice(&psk.as_bytes()[..8]);
    std::env::temp_dir().join(format!(
        "audiobridge-core-{label}-{}.tmp",
        hex::encode(rand_bytes)
    ))
}

#[test]
fn test_lan_refuses_plaintext() {
    let err = validate_transport_policy(
        TransportProfile::DirectLan,
        Some(WireFormat::Vban),
        Some(Ipv4Addr::new(192, 168, 1, 10)),
        Some(Ipv4Addr::new(192, 168, 1, 20)),
        false,
        true,
    )
    .unwrap_err();
    assert_eq!(err, TransportError::PlaintextRefusedOnLan);

    let cfg = BridgeConfig {
        role: BridgeRole::Sender,
        profile: TransportProfile::DirectLan,
        wire_format: Some(WireFormat::Vban),
        bind_ip: None,
        bind_port: 6980,
        peer_ip: Some(Ipv4Addr::new(192, 168, 1, 20)),
        peer_port: 6980,
        allow_wildcard_bind: false,
        key_file: Some(PathBuf::from("/tmp/key")),
        stream_name: "AudioBridge".to_string(),
        target_sink: None,
        sample_rate: 48_000,
        channels: 2,
        latency_ms: 20,
        max_clock_skew_sec: 30,
    };
    assert!(matches!(
        cfg.validate(),
        Err(ConfigError::Transport(
            TransportError::PlaintextRefusedOnLan
        ))
    ));
}

#[test]
fn test_tampered_ciphertext_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());

    let payload = sample_s16_payload(16, 2);
    let mut pkt = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            16,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut pkt,
        )
        .unwrap();

    pkt[HEADER_BYTES + 3] ^= 0x01;
    let mut out = Vec::new();
    let err = receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert!(out.is_empty());
    assert_eq!(receiver.active_session_count(), 0);
}

#[test]
fn test_tampered_aad_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());

    let payload = sample_s16_payload(16, 2);
    let mut pkt = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            16,
            0,
            2,
            BASE_TS,
            &payload,
            &mut pkt,
        )
        .unwrap();

    // Flip timestamp LSB in AAD header (still valid and within ±30s skew).
    let mut bad_ts = pkt.clone();
    bad_ts[40] ^= 0x01;
    let mut out = Vec::new();
    let err = receiver
        .open_packet(&bad_ts, None, BASE_TS, 1_000, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert!(out.is_empty());

    // Tamper sink_slot byte (offset 15) in AAD header!
    let mut bad_slot = pkt;
    bad_slot[15] = 3;
    let err = receiver
        .open_packet(&bad_slot, None, BASE_TS, 1_001, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert!(out.is_empty());
}

#[test]
fn test_unauthenticated_control_probes_dropped_silently() {
    let psk = Psk::generate();
    let wrong_psk = Psk::generate();
    let mut attacker = Ab01Sender::new(&wrong_psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());

    let mut req = Vec::new();
    attacker.seal_list_sinks_req(BASE_TS, &mut req).unwrap();
    let mut out = Vec::new();
    let err = receiver
        .open_packet(&req, None, BASE_TS, 1_000, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert!(out.is_empty());
    assert_eq!(receiver.active_session_count(), 0);

    attacker.seal_ping_req(BASE_TS, &mut req).unwrap();
    let err = receiver
        .open_packet(&req, None, BASE_TS, 1_001, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert!(out.is_empty());
    assert_eq!(receiver.active_session_count(), 0);
}

#[test]
fn test_shared_pool_domain_mismatch_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new_with_domain(&psk, Some("pool-alpha")).unwrap();
    let mut receiver = Ab01Receiver::try_new(
        psk,
        ReceiverConfig {
            pool_domain: Some("pool-beta".to_string()),
            ..ReceiverConfig::default()
        },
    )
    .unwrap();

    let payload = sample_s16_payload(4, 2);
    let mut pkt = Vec::new();
    sender
        .seal_audio_packet(
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            1,
            BASE_TS,
            &payload,
            &mut pkt,
        )
        .unwrap();

    let mut out = Vec::new();
    let err = receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::AuthenticationFailed));
    assert_eq!(receiver.active_session_count(), 0);
}

#[test]
fn test_control_payload_untouched_by_audio_sanitization() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());

    let sinks = vec![SinkDescriptor {
        slot: 1,
        name: "Studio Monitors".to_string(),
        rate: 48_000,
        default: true,
    }];
    let json_bytes = encode_sink_list(&sinks).unwrap();
    let mut pkt = Vec::new();
    // Even if FLAG_MUTED is set on a control packet, control JSON must NOT be zeroed!
    sender
        .seal_control_packet(
            PacketType::SinkListResp,
            FLAG_MUTED,
            0,
            BASE_TS,
            &json_bytes,
            &mut pkt,
        )
        .unwrap();

    let mut opened = Vec::new();
    let hdr = receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut opened)
        .unwrap();
    assert_eq!(hdr.packet_type, PacketType::SinkListResp);
    assert_eq!(decode_sink_list(&opened).unwrap(), sinks);
}

#[test]
fn test_replay_duplicate_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());

    let payload = sample_s16_payload(8, 2);
    let mut pkt = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            8,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut pkt,
        )
        .unwrap();

    let mut out = Vec::new();
    receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap();
    assert_eq!(out, payload);

    let err = receiver
        .open_packet(&pkt, None, BASE_TS, 1_001, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::ReplayDetected { sequence: 1 }));
}

#[test]
fn test_replay_outside_window_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());
    let payload = sample_s16_payload(4, 2);

    let mut first_pkt = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut first_pkt,
        )
        .unwrap();

    // Advance sender to sequence 66 (66 - 1 = 65 >= 64 window width).
    let mut pkt = Vec::new();
    let mut out = Vec::new();
    for _ in 2..=66 {
        sender
            .seal_packet(
                PacketType::Audio,
                SampleFormat::S16Le,
                2,
                48_000,
                4,
                0,
                DEFAULT_SINK_SLOT,
                BASE_TS,
                &payload,
                &mut pkt,
            )
            .unwrap();
    }
    receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap();

    // Packet #1 is now outside the 64-packet window.
    let err = receiver
        .open_packet(&first_pkt, None, BASE_TS, 1_010, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::ReplayDetected { sequence: 1 }));
}

#[test]
fn test_out_of_order_within_window_accepted_once() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());
    let payload = sample_s16_payload(4, 2);

    let mut pkts = Vec::new();
    for _ in 1..=10 {
        let mut p = Vec::new();
        sender
            .seal_packet(
                PacketType::Audio,
                SampleFormat::S16Le,
                2,
                48_000,
                4,
                0,
                DEFAULT_SINK_SLOT,
                BASE_TS,
                &payload,
                &mut p,
            )
            .unwrap();
        pkts.push(p);
    }

    let mut out = Vec::new();
    // Deliver #10 first, then #5 out of order.
    receiver
        .open_packet(&pkts[9], None, BASE_TS, 1_000, &mut out)
        .unwrap();
    let hdr = receiver
        .open_packet(&pkts[4], None, BASE_TS, 1_001, &mut out)
        .unwrap();
    assert_eq!(hdr.sequence, 5);

    // Replaying #5 a second time MUST fail.
    let err = receiver
        .open_packet(&pkts[4], None, BASE_TS, 1_002, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::ReplayDetected { sequence: 5 }));
}

#[test]
fn test_stale_timestamp_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());
    let payload = sample_s16_payload(4, 2);
    let mut pkt = Vec::new();

    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS - 31,
            &payload,
            &mut pkt,
        )
        .unwrap();

    let mut out = Vec::new();
    let err = receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::TimestampOutOfWindow { .. }));
}

#[test]
fn test_future_timestamp_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());
    let payload = sample_s16_payload(4, 2);
    let mut pkt = Vec::new();

    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS + 31,
            &payload,
            &mut pkt,
        )
        .unwrap();

    let mut out = Vec::new();
    let err = receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::TimestampOutOfWindow { .. }));
}

#[test]
fn test_forged_high_sequence_does_not_poison_window() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());
    let payload = sample_s16_payload(4, 2);

    // Establish legitimate session with sequence 1.
    let mut pkt1 = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut pkt1,
        )
        .unwrap();
    let mut out = Vec::new();
    receiver
        .open_packet(&pkt1, None, BASE_TS, 1_000, &mut out)
        .unwrap();

    // Attacker forges a packet with the SAME session_id and sequence = u64::MAX - 1.
    let mut forged = pkt1.clone();
    forged[32..40].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
    let err = receiver
        .open_packet(&forged, None, BASE_TS, 1_001, &mut out)
        .unwrap_err();
    assert!(matches!(err, CryptoError::AuthenticationFailed));

    // Legitimate sequence 2 MUST still succeed (window was NOT poisoned!).
    let mut pkt2 = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut pkt2,
        )
        .unwrap();
    let hdr = receiver
        .open_packet(&pkt2, None, BASE_TS, 1_002, &mut out)
        .unwrap();
    assert_eq!(hdr.sequence, 2);
}

#[test]
fn test_unknown_session_flood_rate_limited_and_preserves_active_session() {
    let psk = Psk::generate();
    let wrong_psk = Psk::generate();
    let mut legit_sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(
        psk,
        ReceiverConfig {
            max_sessions: 4,
            hkdf_rate_limit_per_sec: 8,
            hkdf_burst: 8,
            ..ReceiverConfig::default()
        },
    );

    let payload = sample_s16_payload(4, 2);
    let mut legit_pkt = Vec::new();
    legit_sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut legit_pkt,
        )
        .unwrap();

    let mut out = Vec::new();
    receiver
        .open_packet(&legit_pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap();
    assert_eq!(receiver.active_session_count(), 1);
    assert!(receiver.has_session(legit_sender.session_id()));

    // Flood 50 forged unknown sessions at the same monotonic timestamp.
    let mut auth_failures = 0usize;
    let mut rate_limited = 0usize;
    for i in 0..50u8 {
        let mut attacker = Ab01Sender::with_session_id(&wrong_psk, [i.wrapping_add(1); 16]);
        let mut fake_pkt = Vec::new();
        attacker
            .seal_packet(
                PacketType::Audio,
                SampleFormat::S16Le,
                2,
                48_000,
                4,
                0,
                DEFAULT_SINK_SLOT,
                BASE_TS,
                &payload,
                &mut fake_pkt,
            )
            .unwrap();
        match receiver.open_packet(&fake_pkt, None, BASE_TS, 1_000, &mut out) {
            Err(CryptoError::AuthenticationFailed) => auth_failures += 1,
            Err(CryptoError::HkdfRateLimited) => rate_limited += 1,
            other => panic!("unexpected result during flood: {other:?}"),
        }
    }

    // Legit session consumed 1 burst token, leaving 7 for the flood; remaining 43 must be rate-limited.
    assert_eq!(auth_failures, 7);
    assert_eq!(rate_limited, 43);
    // Legitimate session must NOT have been evicted!
    assert_eq!(receiver.active_session_count(), 1);
    assert!(receiver.has_session(legit_sender.session_id()));

    // Next packet from legitimate sender succeeds immediately (uses cached session, bypasses HKDF limiter).
    legit_sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut legit_pkt,
        )
        .unwrap();
    let hdr = receiver
        .open_packet(&legit_pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap();
    assert_eq!(hdr.sequence, 2);
}

#[test]
fn test_distinct_sessions_derive_distinct_keys() {
    let psk = Psk::generate();
    let k1 = derive_session_key(&psk, &[0x11; 16]);
    let k2 = derive_session_key(&psk, &[0x22; 16]);
    assert_ne!(k1, k2);
}

#[test]
fn test_sequence_exhaustion_fails_closed() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::with_session_id_and_sequence(&psk, [0x55; 16], u64::MAX).unwrap();
    let mut out = Vec::new();
    let err = sender
        .seal_keepalive(
            SampleFormat::S16Le,
            2,
            48_000,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &mut out,
        )
        .unwrap_err();
    assert!(matches!(err, CryptoError::SequenceExhausted));
}

#[test]
fn test_truncated_and_oversized_packets_rejected() {
    let truncated = vec![0u8; MIN_PACKET_BYTES - 1];
    assert!(matches!(
        Ab01Header::decode_packet_header(&truncated),
        Err(ProtocolError::PacketTooShort { .. })
    ));

    let oversized = vec![0u8; MAX_PACKET_BYTES + 1];
    assert!(matches!(
        Ab01Header::decode_packet_header(&oversized),
        Err(ProtocolError::PacketTooLarge { .. })
    ));
}

#[test]
fn test_mismatched_payload_length_rejected() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let payload = sample_s16_payload(8, 2);
    let mut pkt = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            8,
            0,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &payload,
            &mut pkt,
        )
        .unwrap();

    // Append 2 stray bytes without changing frame_count.
    pkt.extend_from_slice(&[0x00, 0x00]);
    assert!(matches!(
        Ab01Header::decode_packet_header(&pkt),
        Err(ProtocolError::PayloadLengthMismatch { .. })
    ));
}

#[test]
fn test_reserved_flags_rejected() {
    let hdr = Ab01Header {
        packet_type: PacketType::Audio,
        sample_format: SampleFormat::S16Le,
        channels: 2,
        sample_rate: 48_000,
        frame_count: 8,
        flags: 0x02,
        sink_slot: DEFAULT_SINK_SLOT,
        session_id: [0x01; 16],
        sequence: 1,
        timestamp_sec: BASE_TS,
    };
    assert_eq!(hdr.validate(), Err(ProtocolError::ReservedFlagsSet(0x02)));
}

#[test]
fn test_dsp_sanitizes_nan_inf_and_clamps() {
    let mut samples = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        1e-40_f32,
        1e9_f32,
        -1e9_f32,
        0.5,
    ];
    sanitize_f32_slice(&mut samples);
    assert_eq!(samples, [0.0, 0.0, 0.0, 0.0, 1.0, -1.0, 0.5]);
    assert_eq!(sanitize_f32_sample(-0.0), 0.0);

    let mut s16_bytes = Vec::new();
    f32_to_s16le_interleaved(&[f32::NAN, f32::INFINITY, 5.0, -5.0], &mut s16_bytes);
    let s16: Vec<i16> = s16_bytes
        .chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(s16, vec![0, 0, 32767, -32767]);
}

#[test]
fn test_muted_flag_zeroes_output() {
    let psk = Psk::generate();
    let mut sender = Ab01Sender::new(&psk);
    let mut receiver = Ab01Receiver::new(psk, ReceiverConfig::default());

    let non_zero_payload = vec![0x7fu8; 16];
    let mut pkt = Vec::new();
    sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            4,
            FLAG_MUTED,
            DEFAULT_SINK_SLOT,
            BASE_TS,
            &non_zero_payload,
            &mut pkt,
        )
        .unwrap();

    let mut out = Vec::new();
    let hdr = receiver
        .open_packet(&pkt, None, BASE_TS, 1_000, &mut out)
        .unwrap();
    assert!(hdr.is_muted());
    assert_eq!(out, vec![0u8; 16]);
}

#[cfg(unix)]
#[test]
fn test_insecure_keyfile_permissions_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let path = temp_test_path("insecure-key");
    let psk = Psk::generate();
    psk.write_file_atomic(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

    let err = Psk::read_file_strict(&path).unwrap_err();
    let _ = fs::remove_file(&path);
    assert!(matches!(err, CryptoError::InsecureKeyPermissions { .. }));
}

#[cfg(unix)]
#[test]
fn test_keygen_writes_0600() {
    use std::os::unix::fs::PermissionsExt;

    let path = temp_test_path("secure-key");
    let psk = Psk::generate();
    psk.write_file_atomic(&path).unwrap();

    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let loaded = Psk::read_file_strict(&path).unwrap();
    let _ = fs::remove_file(&path);
    assert_eq!(psk, loaded);
}

#[test]
fn test_tailscale_rejects_non_cgnat_and_wildcard() {
    for profile in [
        TransportProfile::TailscaleE2e,
        TransportProfile::TailscaleVban,
    ] {
        let has_key = profile.uses_ab01();
        assert!(matches!(
            validate_transport_policy(
                profile,
                None,
                Some(Ipv4Addr::UNSPECIFIED),
                Some(Ipv4Addr::new(100, 64, 0, 2)),
                true,
                has_key,
            ),
            Err(TransportError::WildcardBindRefused { .. })
        ));
        assert!(matches!(
            validate_transport_policy(
                profile,
                None,
                Some(Ipv4Addr::new(192, 168, 1, 10)),
                Some(Ipv4Addr::new(100, 64, 0, 2)),
                false,
                has_key,
            ),
            Err(TransportError::NonTailscaleBindIp { .. })
        ));
        assert!(matches!(
            validate_transport_policy(
                profile,
                None,
                Some(Ipv4Addr::new(100, 64, 0, 1)),
                Some(Ipv4Addr::new(10, 0, 0, 5)),
                false,
                has_key,
            ),
            Err(TransportError::NonTailscalePeerIp { .. })
        ));
        // Valid Tailscale CGNAT pair succeeds.
        validate_transport_policy(
            profile,
            None,
            Some(Ipv4Addr::new(100, 64, 0, 1)),
            Some(Ipv4Addr::new(100, 127, 255, 254)),
            false,
            has_key,
        )
        .unwrap();
    }
}

#[test]
fn test_pipewire_config_rejects_injection() {
    let malicious = [
        "sink\" } { name = libpipewire-module-evil",
        "sink\nnode.name = hacked",
        "sink;rm -rf /",
        "../etc/passwd",
        "sink with spaces",
        "sink\\escape",
        "",
    ];
    for bad in malicious {
        assert!(
            validate_pipewire_ident(bad).is_err(),
            "expected rejection for {bad:?}"
        );
    }

    // Refuse LAN / wildcard bind IPs in render_vban_recv_conf
    let bad_ip_cfg = VbanRecvConfig {
        bind_mode: VbanRecvBindMode::Tailscale,
        bind_ip: Ipv4Addr::new(192, 168, 1, 50),
        port: 6980,
        stream_name: "AudioBridge".to_string(),
        node_name: "audiobridge-vban-recv".to_string(),
        node_description: None,
        target_sink: None,
        sample_rate: 48_000,
        channels: 2,
    };
    assert!(render_vban_recv_conf(&bad_ip_cfg).is_err());

    let bad_desc_sink = VirtualSinkConfig {
        node_name: "audiobridge-remote-speakers".to_string(),
        node_description: "Bad \"Quote\" { Brace }".to_string(),
        sample_rate: 48_000,
        channels: 2,
    };
    assert!(render_virtual_sink_conf(&bad_desc_sink).is_err());
}

#[test]
fn test_vban_roundtrip_and_bounds() {
    let hdr = VbanHeader {
        sample_rate: 48_000,
        frame_count: 256,
        channels: 2,
        sample_format: VbanSampleFormat::S16Le,
        stream_name: "AudioBridge".to_string(),
        nu_frame: 99,
    };
    let payload = sample_s16_payload(256, 2);
    let mut pkt = Vec::new();
    hdr.encode_packet(&payload, &mut pkt).unwrap();
    assert!(pkt.len() <= VBAN_MAX_PACKET_BYTES);

    let (decoded, decoded_payload) = VbanHeader::decode_packet(&pkt).unwrap();
    assert_eq!(decoded, hdr);
    assert_eq!(decoded_payload, payload.as_slice());

    // Oversized VBAN packet rejected.
    let too_big = vec![0u8; VBAN_MAX_PACKET_BYTES + 1];
    assert!(matches!(
        VbanHeader::decode_packet(&too_big),
        Err(VbanError::PacketTooLarge { .. })
    ));

    // Invalid stream name rejected.
    let mut bad_hdr = hdr;
    bad_hdr.stream_name = "bad name!".to_string();
    assert!(matches!(
        bad_hdr.validate(),
        Err(VbanError::InvalidStreamName(_))
    ));
}

#[test]
fn test_golden_vectors_match_spec() {
    let spec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("spec/test-vectors.json");
    let raw = fs::read_to_string(&spec_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", spec_path.display()));
    let v: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");

    let km = &v["key_material"];
    let psk_bytes: [u8; 32] = hex::decode(km["psk_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let psk = Psk::from_bytes(psk_bytes);
    assert_eq!(psk.to_base64url(), km["psk_base64url"].as_str().unwrap());

    let session_id: [u8; 16] = hex::decode(km["session_id_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let derived = derive_session_key(&psk, &session_id);
    assert_eq!(
        hex::encode(derived.as_bytes()),
        km["session_key_hex"].as_str().unwrap()
    );

    let pool_domain = km["pool_domain"].as_str().unwrap();
    let pool_derived =
        derive_session_key_with_domain(&psk, &session_id, Some(pool_domain)).unwrap();
    assert_eq!(
        hex::encode(pool_derived.as_bytes()),
        km["pool_session_key_hex"].as_str().unwrap()
    );

    // Verify every AB01 golden vector bit-for-bit on both seal and open.
    for vec in v["ab01_vectors"].as_array().unwrap() {
        let packet_type = PacketType::from_u8(vec["packet_type"].as_u64().unwrap() as u8).unwrap();
        let sample_format =
            SampleFormat::from_u8(vec["sample_format"].as_u64().unwrap() as u8).unwrap();
        let channels = vec["channels"].as_u64().unwrap() as u8;
        let sample_rate = vec["sample_rate"].as_u64().unwrap() as u32;
        let frame_count = vec["frame_count"].as_u64().unwrap() as u16;
        let flags = vec["flags"].as_u64().unwrap() as u8;
        let sink_slot = vec["sink_slot"].as_u64().unwrap() as u8;
        let sequence = vec["sequence"].as_u64().unwrap();
        let timestamp_sec = vec["timestamp_sec"].as_u64().unwrap();
        let plaintext = hex::decode(vec["plaintext_pcm_hex"].as_str().unwrap()).unwrap();
        let expected_opened =
            hex::decode(vec["expected_opened_pcm_hex"].as_str().unwrap()).unwrap();
        let expected_wire = hex::decode(vec["wire_packet_hex"].as_str().unwrap()).unwrap();

        assert_eq!(
            hex::encode(build_nonce(sequence)),
            vec["nonce_hex"].as_str().unwrap()
        );

        let mut sender =
            Ab01Sender::with_session_id_and_sequence(&psk, session_id, sequence).unwrap();
        let mut wire = Vec::new();
        sender
            .seal_packet(
                packet_type,
                sample_format,
                channels,
                sample_rate,
                frame_count,
                flags,
                sink_slot,
                timestamp_sec,
                &plaintext,
                &mut wire,
            )
            .unwrap();
        assert_eq!(wire, expected_wire, "wire mismatch for {}", vec["name"]);

        let mut receiver = Ab01Receiver::new(
            psk.clone(),
            ReceiverConfig {
                allowed_peer_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))),
                ..ReceiverConfig::default()
            },
        );
        let mut opened = Vec::new();
        let hdr = receiver
            .open_packet(
                &expected_wire,
                Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))),
                timestamp_sec,
                1_000,
                &mut opened,
            )
            .unwrap();
        assert_eq!(hdr.sequence, sequence);
        assert_eq!(hdr.sink_slot, sink_slot);
        assert_eq!(opened, expected_opened);

        if packet_type == PacketType::SinkListResp {
            let sinks = decode_sink_list(&opened).unwrap();
            assert_eq!(sinks.len(), 2);
            assert_eq!(sinks[0].slot, 1);
            assert!(sinks[0].default);
        }
    }

    // Verify VBAN golden vectors bit-for-bit.
    for vec in v["vban_vectors"].as_array().unwrap() {
        let hdr = VbanHeader {
            sample_rate: vec["sample_rate"].as_u64().unwrap() as u32,
            channels: vec["channels"].as_u64().unwrap() as u8,
            frame_count: vec["frame_count"].as_u64().unwrap() as u16,
            sample_format: VbanSampleFormat::from_format_bit(
                vec["sample_format_bit"].as_u64().unwrap() as u8,
            )
            .unwrap(),
            stream_name: vec["stream_name"].as_str().unwrap().to_string(),
            nu_frame: vec["nu_frame"].as_u64().unwrap() as u32,
        };
        let pcm = hex::decode(vec["plaintext_pcm_hex"].as_str().unwrap()).unwrap();
        let expected_wire = hex::decode(vec["wire_packet_hex"].as_str().unwrap()).unwrap();
        let mut wire = Vec::new();
        hdr.encode_packet(&pcm, &mut wire).unwrap();
        assert_eq!(wire, expected_wire);

        let (decoded, decoded_pcm) = VbanHeader::decode_packet(&expected_wire).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(decoded_pcm, pcm.as_slice());
    }

    // Verify all negative/tampered golden vectors are rejected with the exact expected failure class.
    for vec in v["negative_ab01_vectors"].as_array().unwrap() {
        let wire = hex::decode(vec["wire_packet_hex"].as_str().unwrap()).unwrap();
        let now_unix_sec = vec["now_unix_sec"].as_u64().unwrap();
        let expected_failure = vec["expected_failure"].as_str().unwrap();

        let mut receiver = Ab01Receiver::new(psk.clone(), ReceiverConfig::default());
        let mut out = Vec::new();
        let err = receiver
            .open_packet(&wire, None, now_unix_sec, 1_000, &mut out)
            .unwrap_err();

        match expected_failure {
            "authentication_failed" => assert!(
                matches!(err, CryptoError::AuthenticationFailed),
                "vector {} failed with {err:?}",
                vec["name"]
            ),
            "invalid_magic" => assert!(matches!(
                err,
                CryptoError::Protocol(ProtocolError::InvalidMagic(_))
            )),
            "reserved_flags_set" => assert!(matches!(
                err,
                CryptoError::Protocol(ProtocolError::ReservedFlagsSet(_))
            )),
            other => panic!("unhandled expected_failure: {other}"),
        }
    }
}
