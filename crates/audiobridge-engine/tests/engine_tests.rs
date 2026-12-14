//! Comprehensive integration and concurrency tests for `audiobridge-engine`.

use audiobridge_core::config::{
    AdvancedConfig, ContentionPolicy, DriftMode, KeyMode, NodeConfig, PeerEntry, PoolConfig,
};
use audiobridge_core::crypto::{Ab01Sender, Psk};
use audiobridge_core::protocol::{is_allowed_sample_rate, SampleFormat, SinkDescriptor};
use audiobridge_core::transport::{TransportProfile, WireFormat};
use audiobridge_engine::linux_audio::parse_pactl_sinks_json;
use audiobridge_engine::pool::{
    parse_tailscale_status_json, ping_peer, query_peer_sinks, PoolController,
};
use audiobridge_engine::receiver::{
    run_receiver_on_socket, LiveReceiver, ReceiverStartConfig, RunSinkOptions,
};
use audiobridge_engine::sender::{LiveSender, RouteTarget, SenderConfig};
use audiobridge_engine::spsc::spsc_audio_ring;
use audiobridge_engine::traits::{filter_exposed_sinks, AudioSink, ExposedSink};
use audiobridge_engine::{unix_now_sec, EngineError};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn test_spsc_concurrency_stress_500k_frames() {
    const TOTAL_FRAMES: usize = 500_000;
    const CHANNELS: usize = 2;
    const RING_CAP: usize = 4096;
    const CHUNK_FRAMES: usize = 256;

    let (mut producer, mut consumer) = spsc_audio_ring(RING_CAP, CHANNELS);
    assert_eq!(producer.capacity_frames(), RING_CAP);
    assert_eq!(consumer.capacity_frames(), RING_CAP);

    let consumer_handle = thread::spawn(move || {
        let mut out = vec![0.0_f32; CHUNK_FRAMES * CHANNELS];
        let mut received_frames = 0usize;
        let mut expected_idx = 0usize;

        while received_frames < TOTAL_FRAMES {
            let popped = consumer.pop_interleaved(&mut out);
            if popped == 0 {
                thread::park_timeout(Duration::from_millis(1));
                continue;
            }
            for f in 0..popped {
                let l = out[f * 2];
                let r = out[f * 2 + 1];
                let exp_l = ((expected_idx % 1000) as f32) / 1000.0;
                let exp_r = -exp_l;
                assert!(
                    (l - exp_l).abs() < 1e-6,
                    "L mismatch at frame {expected_idx}: got {l}, expected {exp_l}"
                );
                assert!(
                    (r - exp_r).abs() < 1e-6,
                    "R mismatch at frame {expected_idx}: got {r}, expected {exp_r}"
                );
                expected_idx += 1;
            }
            received_frames += popped;
        }
        assert_eq!(consumer.dropped_frames(), 0);
        received_frames
    });

    producer.set_consumer_thread(consumer_handle.thread().clone());
    producer.set_wake_quantum_frames(CHUNK_FRAMES);

    let mut left = vec![0.0_f32; CHUNK_FRAMES];
    let mut right = vec![0.0_f32; CHUNK_FRAMES];
    let mut produced = 0usize;

    while produced < TOTAL_FRAMES {
        let batch = (TOTAL_FRAMES - produced).min(CHUNK_FRAMES);
        for i in 0..batch {
            let v = (((produced + i) % 1000) as f32) / 1000.0;
            left[i] = v;
            right[i] = -v;
        }
        let mut offset = 0usize;
        while offset < batch {
            // Back off cleanly when ring is full so stress test verifies zero-drop exact sequence.
            let free = producer.capacity_frames() - producer.available_frames();
            if free == 0 {
                producer.force_notify_consumer();
                thread::yield_now();
                continue;
            }
            let take = (batch - offset).min(free);
            let pushed = producer
                .push_planar_stereo(&left[offset..offset + take], &right[offset..offset + take]);
            offset += pushed;
        }
        produced += batch;
    }
    producer.force_notify_consumer();

    let total_rx = consumer_handle.join().expect("consumer thread panicked");
    assert_eq!(total_rx, TOTAL_FRAMES);
    assert_eq!(producer.dropped_frames(), 0);

    // Overrun drop-newest verification on a fresh ring without consumer draining.
    let (mut prod2, mut cons2) = spsc_audio_ring(64, 2);
    let data = vec![0.5_f32; 100 * 2]; // 100 frames into 64-frame ring -> 36 dropped
    let pushed = prod2.push_interleaved(&data);
    assert_eq!(pushed, 64);
    assert_eq!(prod2.dropped_frames(), 36);
    assert_eq!(cons2.dropped_frames(), 36);
    assert_eq!(cons2.available_frames(), 64);

    let mut frame = [0.0_f32; 2];
    assert!(cons2.pop_single_frame(&mut frame));
    assert!((frame[0] - 0.5).abs() < 1e-6);
}

#[test]
fn test_live_sender_to_live_receiver_spsc_and_drift_resampler() {
    let psk = Psk::generate();
    let rx_cfg = ReceiverStartConfig {
        profile: TransportProfile::DirectLan,
        wire_format: WireFormat::Ab01,
        bind_ip: Ipv4Addr::LOCALHOST,
        port: 0,
        allowed_peer_ip: Some(Ipv4Addr::LOCALHOST),
        allow_wildcard_bind: false,
        psk: Some(psk.clone()),
        pool_domain: Some("test-pool".to_string()),
        stream_name: "AudioBridge".to_string(),
        sample_rate: 48_000,
        channels: 2,
        advanced: AdvancedConfig {
            drift_compensation: DriftMode::Auto,
            target_latency_ms: 25,
            ..AdvancedConfig::default()
        },
        exposed_sinks: vec![ExposedSink {
            slot: 1,
            os_id: "alsa_output.desk".to_string(),
            name: "Desk Speakers".to_string(),
            sample_rate: 48_000,
            is_default: true,
        }],
    };

    let (receiver, mut pull_handle) = LiveReceiver::start(rx_cfg).expect("start receiver");
    let rx_port = receiver.local_addr().port();

    let tx_cfg = SenderConfig {
        target: RouteTarget {
            profile: TransportProfile::DirectLan,
            wire_format: WireFormat::Ab01,
            peer_ip: Ipv4Addr::LOCALHOST,
            port: rx_port,
            bind_ip: Some(Ipv4Addr::LOCALHOST),
            psk: Some(psk),
            pool_domain: Some("test-pool".to_string()),
            stream_name: "AudioBridge".to_string(),
            sink_slot: 1,
        },
        sample_rate: 48_000,
        channels: 2,
        frame_count: 256,
        ring_capacity_frames: 4096,
    };

    let (sender, mut push_handle) = LiveSender::start(tx_cfg).expect("start sender");

    // Push 16 packets (4096 frames) of a 440 Hz stereo sine wave.
    const PACKETS: usize = 16;
    const QUANTUM: usize = 256;
    let mut wave = vec![0.0_f32; QUANTUM * 2];
    for p in 0..PACKETS {
        for i in 0..QUANTUM {
            let t = ((p * QUANTUM + i) as f32) / 48_000.0;
            let sample = (2.0 * std::f32::consts::PI * 440.0 * t).sin() * 0.4;
            wave[i * 2] = sample;
            wave[i * 2 + 1] = sample;
        }
        assert_eq!(push_handle.push_interleaved(&wave), QUANTUM);
        thread::sleep(Duration::from_millis(2));
    }

    // Wait for packets to arrive in the receiver SPSC ring.
    let deadline = Instant::now() + Duration::from_secs(2);
    while receiver.stats().accepted_packets < (PACKETS as u64) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }

    let rx_stats = receiver.stats();
    let tx_stats = sender.stats();
    assert_eq!(tx_stats.packets_sent, PACKETS as u64);
    assert_eq!(tx_stats.send_errors, 0);
    assert_eq!(rx_stats.accepted_packets, PACKETS as u64);
    assert_eq!(rx_stats.rejected_packets, 0);
    assert_eq!(rx_stats.active_sink_slot, 1);

    // Pull audio through AdaptiveDriftResampler and verify non-silent finite waveform.
    let mut pulled_buf = vec![0.0_f32; 512 * 2];
    let produced = pull_handle.pull_interleaved(&mut pulled_buf);
    assert!(produced >= 256, "expected >= 256 frames, got {produced}");
    let max_abs = pulled_buf.iter().fold(0.0_f32, |acc, &s| {
        assert!(s.is_finite() && (-1.0..=1.0).contains(&s));
        acc.max(s.abs())
    });
    assert!(
        max_abs > 0.1,
        "expected non-silent sine waveform, got max_abs={max_abs}"
    );

    sender.stop();
    receiver.stop();
}

#[test]
fn test_authenticated_list_sinks_and_ping_and_silent_drop_on_unauth() {
    let psk = Psk::generate();
    let wrong_psk = Psk::generate();

    // Write valid PSK to a temp file with strict 0600 permissions for PeerEntry.
    let key_path = std::env::temp_dir().join(format!(
        "audiobridge-engine-test-{}.key",
        std::process::id()
    ));
    psk.write_file_atomic(&key_path).expect("write key");

    let exposed = vec![
        ExposedSink {
            slot: 1,
            os_id: "alsa_output.secret_internal_id_1".to_string(),
            name: "Desk Speakers".to_string(),
            sample_rate: 48_000,
            is_default: true,
        },
        ExposedSink {
            slot: 2,
            os_id: "alsa_output.secret_internal_id_2".to_string(),
            name: "HDMI Monitor".to_string(),
            sample_rate: 48_000,
            is_default: false,
        },
    ];

    let rx_cfg = ReceiverStartConfig {
        profile: TransportProfile::DirectLan,
        wire_format: WireFormat::Ab01,
        bind_ip: Ipv4Addr::LOCALHOST,
        port: 0,
        allowed_peer_ip: Some(Ipv4Addr::LOCALHOST),
        allow_wildcard_bind: false,
        psk: Some(psk),
        pool_domain: None,
        stream_name: "AudioBridge".to_string(),
        sample_rate: 48_000,
        channels: 2,
        advanced: AdvancedConfig::default(),
        exposed_sinks: exposed.clone(),
    };

    let (receiver, _pull) = LiveReceiver::start(rx_cfg).expect("start receiver");
    let rx_port = receiver.local_addr().port();

    let peer = PeerEntry {
        id: "local-rx".to_string(),
        name: "Local Receiver".to_string(),
        profile: TransportProfile::DirectLan,
        host: "127.0.0.1".to_string(),
        port: rx_port,
        key_file: Some(key_path.clone()),
        key_mode: KeyMode::Pairwise,
        pool_domain: None,
        stream_name: "AudioBridge".to_string(),
        static_sink_slot: None,
    };

    // 1. Authenticated LIST_SINKS returns exact descriptors (and never os_id).
    let sinks = query_peer_sinks(&peer, Some(Ipv4Addr::LOCALHOST), 500).expect("list sinks");
    let expected_descriptors: Vec<SinkDescriptor> =
        exposed.iter().map(ExposedSink::to_descriptor).collect();
    assert_eq!(sinks, expected_descriptors);

    // 2. Authenticated PING returns RTT in microseconds.
    let rtt_us = ping_peer(&peer, Some(Ipv4Addr::LOCALHOST), 500).expect("ping peer");
    assert!(
        rtt_us < 500_000,
        "unexpectedly high loopback RTT: {rtt_us} us"
    );

    // 3. Wrong-key ListSinksReq and raw garbage MUST receive ZERO bytes back (silent drop).
    let attacker = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    attacker
        .set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    let mut wrong_tx = Ab01Sender::new(&wrong_psk);
    let mut forged = Vec::new();
    wrong_tx
        .seal_list_sinks_req(unix_now_sec(), &mut forged)
        .unwrap();
    attacker
        .send_to(&forged, SocketAddrV4::new(Ipv4Addr::LOCALHOST, rx_port))
        .unwrap();
    attacker
        .send_to(
            b"GARBAGE_PROBE_PACKET",
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, rx_port),
        )
        .unwrap();

    let mut reply_buf = [0u8; 256];
    let recv_res = attacker.recv_from(&mut reply_buf);
    assert!(
        recv_res.is_err(),
        "receiver MUST be strictly silent on wrong-key/garbage probes!"
    );

    let stats = receiver.stats();
    assert_eq!(stats.control_responses, 2);
    assert!(stats.rejected_packets >= 2);

    // Also verify PoolController integration with this live peer.
    let pool_cfg = PoolConfig {
        node: NodeConfig {
            name: "Test Node".to_string(),
            listen_ip: Some(Ipv4Addr::LOCALHOST),
            listen_port: 6980,
            expose_sinks: vec![],
            default_profile: TransportProfile::DirectLan,
        },
        advanced: AdvancedConfig::default(),
        peers: vec![peer],
    };
    let mut controller = PoolController::new(pool_cfg).expect("pool controller");
    let cached = controller
        .refresh_peer_sinks("local-rx", 500)
        .expect("refresh sinks");
    assert_eq!(cached, expected_descriptors);
    assert_eq!(
        controller.cached_sinks("local-rx"),
        Some(expected_descriptors.as_slice())
    );
    let route = controller
        .build_route_target("local-rx", 2)
        .expect("build route");
    assert_eq!(route.sink_slot, 2);
    assert_eq!(controller.active_route(), Some(("local-rx", 2)));

    receiver.stop();
    let _ = std::fs::remove_file(&key_path);
}

struct RecordingSink {
    selected: Arc<Mutex<Vec<String>>>,
    pcm_bytes: usize,
}

impl AudioSink for RecordingSink {
    fn write_pcm(
        &mut self,
        _sample_rate: u32,
        _channels: u8,
        _format: SampleFormat,
        pcm: &[u8],
    ) -> Result<(), EngineError> {
        self.pcm_bytes += pcm.len();
        Ok(())
    }

    fn select_sink(&mut self, os_id: &str) -> Result<(), EngineError> {
        self.selected.lock().unwrap().push(os_id.to_string());
        Ok(())
    }
}

#[test]
fn test_live_multi_sink_hot_switch_and_rate_limit() {
    let psk = Psk::generate();
    let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let rx_port = match socket.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => v4.port(),
        _ => panic!("expected v4"),
    };

    let exposed = vec![
        ExposedSink {
            slot: 1,
            os_id: "sink.desk".to_string(),
            name: "Desk".to_string(),
            sample_rate: 48_000,
            is_default: true,
        },
        ExposedSink {
            slot: 2,
            os_id: "sink.hdmi".to_string(),
            name: "HDMI".to_string(),
            sample_rate: 48_000,
            is_default: false,
        },
    ];

    let rx_cfg = ReceiverStartConfig {
        profile: TransportProfile::DirectLan,
        wire_format: WireFormat::Ab01,
        bind_ip: Ipv4Addr::LOCALHOST,
        port: rx_port,
        allowed_peer_ip: Some(Ipv4Addr::LOCALHOST),
        allow_wildcard_bind: false,
        psk: Some(psk.clone()),
        pool_domain: None,
        stream_name: "AudioBridge".to_string(),
        sample_rate: 48_000,
        channels: 2,
        advanced: AdvancedConfig {
            sink_switch_rate_limit_per_sec: 2,
            ..AdvancedConfig::default()
        },
        exposed_sinks: exposed,
    };

    let selected = Arc::new(Mutex::new(Vec::<String>::new()));
    let selected_clone = Arc::clone(&selected);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);

    let rx_handle = thread::spawn(move || {
        let mut sink = RecordingSink {
            selected: selected_clone,
            pcm_bytes: 0,
        };
        let report = run_receiver_on_socket(
            rx_cfg,
            socket,
            &mut sink,
            RunSinkOptions {
                expect_packets: None,
                timeout: Some(Duration::from_secs(2)),
                stop_flag: Some(stop_clone),
            },
        )
        .expect("run receiver");
        (report, sink.pcm_bytes)
    });

    // Send 10 rapid alternating packets (slot 1 -> 2 -> 1 -> 2 -> ...) within ~20 ms.
    // With rate limit = 2/sec (burst 2), only the first 2 switches should be honored!
    let tx_sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut tx = Ab01Sender::new(&psk);
    let pcm = vec![0x11u8; 256 * 2 * 2];
    let mut pkt = Vec::with_capacity(1232);
    let slots = [1u8, 2, 1, 2, 1, 2, 1, 2, 1, 2];

    for &slot in &slots {
        tx.seal_audio_packet(
            SampleFormat::S16Le,
            2,
            48_000,
            256,
            0,
            slot,
            unix_now_sec(),
            &pcm,
            &mut pkt,
        )
        .unwrap();
        tx_sock
            .send_to(&pkt, SocketAddrV4::new(Ipv4Addr::LOCALHOST, rx_port))
            .unwrap();
        thread::sleep(Duration::from_millis(2));
    }

    thread::sleep(Duration::from_millis(60));
    stop_flag.store(true, Ordering::Release);
    let (report, pcm_bytes) = rx_handle.join().expect("rx thread");

    assert_eq!(report.accepted, slots.len() as u64);
    assert_eq!(report.rejected, 0);
    assert_eq!(pcm_bytes, slots.len() * pcm.len());

    let switches = selected.lock().unwrap();
    // Initial active slot is 1 (default). First packet is slot 1 (no switch).
    // Second packet switches 1 -> 2 ("sink.hdmi"), third switches 2 -> 1 ("sink.desk").
    // Remaining rapid switches within <50ms are throttled by the 2/s token bucket!
    assert_eq!(
        switches.as_slice(),
        &["sink.hdmi".to_string(), "sink.desk".to_string()],
        "expected exactly 2 switches before rate-limit throttling, got {switches:?}"
    );
}

#[test]
fn test_contention_policies_mix_reject_busy_last_wins() {
    let psk = Psk::generate();
    let pcm = vec![0x22u8; 256 * 2 * 2];

    let run_policy = |policy: ContentionPolicy| -> (u64, u64) {
        let rx_cfg = ReceiverStartConfig {
            profile: TransportProfile::DirectLan,
            wire_format: WireFormat::Ab01,
            bind_ip: Ipv4Addr::LOCALHOST,
            port: 0,
            allowed_peer_ip: Some(Ipv4Addr::LOCALHOST),
            allow_wildcard_bind: false,
            psk: Some(psk.clone()),
            pool_domain: None,
            stream_name: "AudioBridge".to_string(),
            sample_rate: 48_000,
            channels: 2,
            advanced: AdvancedConfig {
                contention_policy: policy,
                max_concurrent_senders: 4,
                ..AdvancedConfig::default()
            },
            exposed_sinks: vec![],
        };

        let (receiver, _pull) = LiveReceiver::start(rx_cfg).expect("start rx");
        let port = receiver.local_addr().port();
        let dest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);

        let sock_a = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sock_b = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut sender_a = Ab01Sender::new(&psk);
        let mut sender_b = Ab01Sender::new(&psk);
        let mut pkt = Vec::with_capacity(1232);

        // Interleave 5 packets from A and 5 packets from B simultaneously.
        for _ in 0..5 {
            sender_a
                .seal_audio_packet(
                    SampleFormat::S16Le,
                    2,
                    48_000,
                    256,
                    0,
                    0,
                    unix_now_sec(),
                    &pcm,
                    &mut pkt,
                )
                .unwrap();
            sock_a.send_to(&pkt, dest).unwrap();

            sender_b
                .seal_audio_packet(
                    SampleFormat::S16Le,
                    2,
                    48_000,
                    256,
                    0,
                    0,
                    unix_now_sec(),
                    &pcm,
                    &mut pkt,
                )
                .unwrap();
            sock_b.send_to(&pkt, dest).unwrap();
            thread::sleep(Duration::from_millis(5));
        }

        let deadline = Instant::now() + Duration::from_millis(400);
        while Instant::now() < deadline {
            let s = receiver.stats();
            if s.accepted_packets + s.contention_dropped >= 10 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let s = receiver.stats();
        receiver.stop();
        (s.accepted_packets, s.contention_dropped)
    };

    // 1. Mix: both A and B accepted (10 accepted, 0 dropped).
    let (mix_acc, mix_drop) = run_policy(ContentionPolicy::Mix);
    assert_eq!(mix_acc, 10, "Mix should accept both senders");
    assert_eq!(mix_drop, 0, "Mix should drop 0 packets");

    // 2. RejectBusy: first sender owns the sink; second sender's 5 packets are dropped.
    let (busy_acc, busy_drop) = run_policy(ContentionPolicy::RejectBusy);
    assert_eq!(
        busy_acc, 5,
        "RejectBusy should accept only the active owner"
    );
    assert_eq!(busy_drop, 5, "RejectBusy should drop the busy challenger");

    // 3. LastSenderWins: newest authenticated sender takes ownership immediately (0 dropped).
    let (lsw_acc, lsw_drop) = run_policy(ContentionPolicy::LastSenderWins);
    assert_eq!(lsw_acc, 10, "LastSenderWins should accept each takeover");
    assert_eq!(lsw_drop, 0, "LastSenderWins should drop 0 packets");
}

#[test]
fn test_parse_pactl_sinks_json_and_expose_filter() {
    let sample_json = r#"[
      {
        "index": 42,
        "name": "alsa_output.pci-0000_00_1f.3.analog-stereo",
        "description": "Built-in Audio Analog Stereo",
        "sample_specification": "s32le 2ch 48000Hz"
      },
      {
        "index": 43,
        "name": "alsa_output.usb-DAC-00.pro-output-0",
        "description": "Desk Studio DAC",
        "sample_specification": "float32le 2ch 96000Hz"
      },
      {
        "index": 44,
        "name": "alsa_output.pci-0000_01_00.1.hdmi-stereo",
        "description": "HDMI Monitor",
        "sample_specification": "s16le 2ch 44100Hz"
      }
    ]"#;

    let all = parse_pactl_sinks_json(sample_json, Some("alsa_output.usb-DAC-00.pro-output-0"))
        .expect("parse pactl json");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].sample_rate, 48_000);
    assert!(!all[0].is_default);
    assert_eq!(all[1].sample_rate, 96_000);
    assert!(all[1].is_default);
    assert_eq!(all[2].sample_rate, 44_100);
    assert!(all.iter().all(|s| is_allowed_sample_rate(s.sample_rate)));

    // Empty expose_rules -> send-only (empty).
    assert!(filter_exposed_sinks(&all, &[]).is_empty());

    // Wildcard "*" -> all sinks, slots 1..=3, preserves default on slot 2.
    let wild = filter_exposed_sinks(&all, &["*".to_string()]);
    assert_eq!(wild.len(), 3);
    assert_eq!(wild[0].slot, 1);
    assert_eq!(wild[1].slot, 2);
    assert!(wild[1].is_default);
    assert_eq!(wild[2].slot, 3);

    // Explicit rules: case-insensitive name + exact os_id, deterministic slot assignment.
    let explicit = filter_exposed_sinks(
        &all,
        &[
            "hdmi monitor".to_string(),
            "alsa_output.pci-0000_00_1f.3.analog-stereo".to_string(),
        ],
    );
    assert_eq!(explicit.len(), 2);
    assert_eq!(explicit[0].slot, 1);
    assert_eq!(explicit[0].name, "Built-in Audio Analog Stereo");
    assert!(explicit[0].is_default); // neither was default, so first becomes default
    assert_eq!(explicit[1].slot, 2);
    assert_eq!(explicit[1].name, "HDMI Monitor");
    assert!(!explicit[1].is_default);

    // Wire descriptor never exposes os_id.
    let desc = explicit[0].to_descriptor();
    assert_eq!(desc.slot, 1);
    assert_eq!(desc.name, "Built-in Audio Analog Stereo");
    assert!(desc.default);
}

#[test]
fn test_parse_tailscale_status_json() {
    let status_json = r#"{
      "BackendState": "Running",
      "Peer": {
        "nodekey:aaaa": {
          "HostName": "fedora-studio",
          "DNSName": "fedora-studio.tail1234.ts.net.",
          "TailscaleIPs": ["100.100.50.10", "fd7a:115c:a1e0::1"],
          "OS": "linux",
          "Online": true
        },
        "nodekey:bbbb": {
          "HostName": "MacBook-Pro",
          "DNSName": "macbook-pro.tail1234.ts.net.",
          "TailscaleIPs": ["fd7a:115c:a1e0::2", "100.64.0.22"],
          "OS": "macOS",
          "Online": false
        },
        "nodekey:cccc": {
          "HostName": "ipv6-only-node",
          "DNSName": "ipv6-only.tail1234.ts.net.",
          "TailscaleIPs": ["fd7a:115c:a1e0::3"],
          "OS": "linux",
          "Online": true
        },
        "nodekey:dddd": {
          "HostName": "exit-wg-001",
          "DNSName": "exit-wg-001.mullvad.ts.net.",
          "TailscaleIPs": ["100.64.200.1"],
          "OS": "",
          "Online": true,
          "Location": {"Country": "Example"},
          "Tags": ["tag:mullvad-exit-node"]
        },
        "nodekey:eeee": {
          "HostName": "localhost",
          "DNSName": "mobile-client.tail1234.ts.net.",
          "TailscaleIPs": ["100.64.0.99"],
          "OS": "iOS",
          "Online": false
        }
      }
    }"#;

    let peers = parse_tailscale_status_json(status_json).expect("parse tailscale status");
    assert_eq!(peers.len(), 3);
    // Online peers sort first.
    assert_eq!(peers[0].hostname, "fedora-studio");
    assert_eq!(peers[0].dns_name, "fedora-studio.tail1234.ts.net");
    assert_eq!(peers[0].ip, Ipv4Addr::new(100, 100, 50, 10));
    assert_eq!(peers[0].os, "linux");
    assert!(peers[0].online);

    // Offline peers sort alphabetically; "localhost" falls back to MagicDNS short name.
    assert_eq!(peers[1].hostname, "MacBook-Pro");
    assert_eq!(peers[1].dns_name, "macbook-pro.tail1234.ts.net");
    assert_eq!(peers[1].ip, Ipv4Addr::new(100, 64, 0, 22));
    assert_eq!(peers[1].os, "macOS");
    assert!(!peers[1].online);

    assert_eq!(peers[2].hostname, "mobile-client");
    assert_eq!(peers[2].ip, Ipv4Addr::new(100, 64, 0, 99));
    assert_eq!(peers[2].os, "iOS");
    assert!(!peers[2].online);
}

#[test]
fn test_live_sender_hot_switch_between_two_receivers() {
    let psk_a = Psk::generate();
    let psk_b = Psk::generate();

    let make_rx = |psk: Psk| {
        LiveReceiver::start(ReceiverStartConfig {
            profile: TransportProfile::DirectLan,
            wire_format: WireFormat::Ab01,
            bind_ip: Ipv4Addr::LOCALHOST,
            port: 0,
            allowed_peer_ip: Some(Ipv4Addr::LOCALHOST),
            allow_wildcard_bind: false,
            psk: Some(psk),
            pool_domain: None,
            stream_name: "AudioBridge".to_string(),
            sample_rate: 48_000,
            channels: 2,
            advanced: AdvancedConfig::default(),
            exposed_sinks: vec![],
        })
        .expect("start rx")
    };

    let (rx_a, _pull_a) = make_rx(psk_a.clone());
    let (rx_b, _pull_b) = make_rx(psk_b.clone());

    let target_a = RouteTarget {
        profile: TransportProfile::DirectLan,
        wire_format: WireFormat::Ab01,
        peer_ip: Ipv4Addr::LOCALHOST,
        port: rx_a.local_addr().port(),
        bind_ip: Some(Ipv4Addr::LOCALHOST),
        psk: Some(psk_a),
        pool_domain: None,
        stream_name: "AudioBridge".to_string(),
        sink_slot: 1,
    };
    let target_b = RouteTarget {
        profile: TransportProfile::DirectLan,
        wire_format: WireFormat::Ab01,
        peer_ip: Ipv4Addr::LOCALHOST,
        port: rx_b.local_addr().port(),
        bind_ip: Some(Ipv4Addr::LOCALHOST),
        psk: Some(psk_b),
        pool_domain: None,
        stream_name: "AudioBridge".to_string(),
        sink_slot: 2,
    };

    let (sender, mut push) = LiveSender::start(SenderConfig {
        target: target_a,
        sample_rate: 48_000,
        channels: 2,
        frame_count: 256,
        ring_capacity_frames: 2048,
    })
    .expect("start sender");

    let chunk = vec![0.25_f32; 256 * 2];
    for _ in 0..4 {
        assert_eq!(push.push_interleaved(&chunk), 256);
        thread::sleep(Duration::from_millis(3));
    }

    let deadline = Instant::now() + Duration::from_secs(1);
    while rx_a.stats().accepted_packets < 4 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(rx_a.stats().accepted_packets, 4);

    // Hot-switch live to receiver B (different port + different PSK + slot 2).
    sender.switch_target(target_b).expect("switch target");
    thread::sleep(Duration::from_millis(5));

    for _ in 0..4 {
        assert_eq!(push.push_interleaved(&chunk), 256);
        thread::sleep(Duration::from_millis(3));
    }

    let deadline = Instant::now() + Duration::from_secs(1);
    while rx_b.stats().accepted_packets < 4 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(rx_b.stats().accepted_packets, 4);
    assert_eq!(rx_b.stats().rejected_packets, 0);
    assert_eq!(sender.stats().active_sink_slot, 2);

    sender.stop();
    rx_a.stop();
    rx_b.stop();
}
