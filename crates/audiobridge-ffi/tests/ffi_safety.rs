use audiobridge_ffi::*;
use std::ffi::{c_char, CStr, CString};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "audiobridge-ffi-test-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("CString")
}

unsafe fn take_json(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null JSON output");
    let s = CStr::from_ptr(ptr)
        .to_str()
        .expect("valid UTF-8")
        .to_owned();
    ab_free_string(ptr);
    s
}

#[test]
fn null_pointers_never_panic_or_segfault() {
    unsafe {
        let ver = CStr::from_ptr(ab_version()).to_str().expect("version utf8");
        assert!(!ver.is_empty());

        ab_free_string(ptr::null_mut());

        let mut err = [0 as c_char; 256];
        let mut out_json: *mut c_char = ptr::null_mut();
        let mut out_pkts: u64 = 0;

        assert_eq!(
            ab_keygen_file(ptr::null(), false, err.as_mut_ptr(), err.len()),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_verify_vectors(ptr::null(), &mut out_json, err.as_mut_ptr(), err.len()),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_verify_vectors(
                cstr("/tmp/x").as_ptr(),
                ptr::null_mut(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_load_or_default(ptr::null(), &mut out_json, err.as_mut_ptr(), err.len()),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_load_or_default(
                cstr("/tmp/x").as_ptr(),
                ptr::null_mut(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_save(
                ptr::null(),
                cstr("{}").as_ptr(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_save(
                cstr("/tmp/x").as_ptr(),
                ptr::null(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_query_sinks(
                ptr::null(),
                cstr("p1").as_ptr(),
                ptr::null(),
                100,
                &mut out_json,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_query_sinks(
                cstr("/tmp/x").as_ptr(),
                ptr::null(),
                ptr::null(),
                100,
                &mut out_json,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_query_sinks(
                cstr("/tmp/x").as_ptr(),
                cstr("p1").as_ptr(),
                ptr::null(),
                100,
                ptr::null_mut(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_query_sinks_direct(ptr::null(), 100, &mut out_json, err.as_mut_ptr(), err.len()),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_pool_discover_tailscale(ptr::null_mut(), err.as_mut_ptr(), err.len()),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_send_test_tone(
                ptr::null(),
                200,
                0.2,
                &mut out_pkts,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_send_packets_json(
                ptr::null(),
                5,
                1,
                &mut out_json,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );

        // Sender null checks
        assert!(ab_sender_start(ptr::null(), err.as_mut_ptr(), err.len()).is_null());
        assert_eq!(
            ab_sender_push_planar_f32(ptr::null_mut(), ptr::null(), ptr::null(), 128),
            0
        );
        assert_eq!(
            ab_sender_push_interleaved_f32(ptr::null_mut(), ptr::null(), 128),
            0
        );
        ab_sender_set_gain(ptr::null_mut(), 0.5);
        ab_sender_set_muted(ptr::null_mut(), true);
        ab_sender_set_sink_slot(ptr::null_mut(), 2);
        assert_eq!(
            ab_sender_switch_target(
                ptr::null_mut(),
                cstr("{}").as_ptr(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        let mut s_stats = AbSenderStats::default();
        assert_eq!(ab_sender_stats(ptr::null(), &mut s_stats), AB_ERR_NULL);
        assert_eq!(ab_sender_stats(ptr::null(), ptr::null_mut()), AB_ERR_NULL);
        ab_sender_stop(ptr::null_mut());

        // Receiver null checks
        assert!(ab_receiver_start(ptr::null(), ptr::null(), err.as_mut_ptr(), err.len()).is_null());
        assert_eq!(ab_receiver_local_port(ptr::null()), 0);
        assert_eq!(
            ab_receiver_pull_interleaved_f32(ptr::null_mut(), ptr::null_mut(), 128),
            0
        );
        assert_eq!(
            ab_receiver_pull_planar_f32(ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), 128),
            0
        );
        let mut r_stats = AbReceiverStats::default();
        assert_eq!(ab_receiver_stats(ptr::null(), &mut r_stats), AB_ERR_NULL);
        assert_eq!(ab_receiver_stats(ptr::null(), ptr::null_mut()), AB_ERR_NULL);
        ab_receiver_stop(ptr::null_mut());

        // Capture helper null checks
        assert_eq!(
            ab_recv_capture_json(
                ptr::null(),
                ptr::null(),
                1,
                1,
                &mut out_json,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
        assert_eq!(
            ab_recv_capture_json(
                cstr("{}").as_ptr(),
                ptr::null(),
                1,
                1,
                ptr::null_mut(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_NULL
        );
    }
}

#[test]
fn invalid_utf8_and_malformed_json_rejected() {
    unsafe {
        let mut err = [0 as c_char; 256];
        let mut out_json: *mut c_char = ptr::null_mut();

        // Invalid UTF-8 byte sequence (0xFF, 0xFE, NUL)
        let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
        let bad_ptr = bad_utf8.as_ptr() as *const c_char;
        assert_eq!(
            ab_keygen_file(bad_ptr, false, err.as_mut_ptr(), err.len()),
            AB_ERR_INVALID_ARG
        );
        assert_eq!(
            ab_pool_save(
                cstr("/tmp/ignored.toml").as_ptr(),
                bad_ptr,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_INVALID_ARG
        );
        assert!(ab_sender_start(bad_ptr, err.as_mut_ptr(), err.len()).is_null());
        assert!(ab_receiver_start(bad_ptr, ptr::null(), err.as_mut_ptr(), err.len()).is_null());

        // Malformed JSON
        let bad_json = cstr("{not valid json");
        assert_eq!(
            ab_pool_save(
                cstr("/tmp/ignored.toml").as_ptr(),
                bad_json.as_ptr(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_INVALID_ARG
        );
        assert!(ab_sender_start(bad_json.as_ptr(), err.as_mut_ptr(), err.len()).is_null());
        assert!(
            ab_receiver_start(bad_json.as_ptr(), ptr::null(), err.as_mut_ptr(), err.len())
                .is_null()
        );
        assert_eq!(
            ab_recv_capture_json(
                bad_json.as_ptr(),
                ptr::null(),
                1,
                1,
                &mut out_json,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_ERR_INVALID_ARG
        );
    }
}

#[test]
fn keygen_writes_0600_and_refuses_overwrite_without_force() {
    let dir = temp_dir("keygen");
    let key_path = dir.join("test.key");
    let key_c = cstr(key_path.to_str().unwrap());
    let mut err = [0 as c_char; 256];

    unsafe {
        assert_eq!(
            ab_keygen_file(key_c.as_ptr(), false, err.as_mut_ptr(), err.len()),
            AB_OK
        );
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let first_contents = fs::read_to_string(&key_path).unwrap();
        assert_eq!(first_contents.trim().len(), 43);

        // Second call with force=false MUST fail and keep original key
        assert_eq!(
            ab_keygen_file(key_c.as_ptr(), false, err.as_mut_ptr(), err.len()),
            AB_ERR_IO
        );
        assert_eq!(fs::read_to_string(&key_path).unwrap(), first_contents);

        // With force=true it overwrites with a fresh 0600 key
        assert_eq!(
            ab_keygen_file(key_c.as_ptr(), true, err.as_mut_ptr(), err.len()),
            AB_OK
        );
        let mode2 = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode2, 0o600);
        assert_ne!(fs::read_to_string(&key_path).unwrap(), first_contents);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_canonical_test_vectors() {
    let vectors_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/test-vectors.json")
        .canonicalize()
        .expect("spec/test-vectors.json exists");
    let path_c = cstr(vectors_path.to_str().unwrap());
    let mut out_json: *mut c_char = ptr::null_mut();
    let mut err = [0 as c_char; 256];

    unsafe {
        let rc = ab_verify_vectors(path_c.as_ptr(), &mut out_json, err.as_mut_ptr(), err.len());
        assert_eq!(
            rc,
            AB_OK,
            "verify_vectors failed: {}",
            CStr::from_ptr(err.as_ptr()).to_string_lossy()
        );
        let json_str = take_json(out_json);
        let v: serde_json::Value = serde_json::from_str(&json_str).expect("valid json");
        assert_eq!(v["ab01_passed"], 5);
        assert_eq!(v["negative_passed"], 6);
        assert_eq!(v["vban_passed"], 1);
        assert_eq!(v["total_passed"], 12);
    }
}

#[test]
fn pool_load_default_and_save_atomic_0600() {
    let dir = temp_dir("pool");
    let pool_path = dir.join("pool.toml");
    let path_c = cstr(pool_path.to_str().unwrap());
    let mut out_json: *mut c_char = ptr::null_mut();
    let mut err = [0 as c_char; 256];

    unsafe {
        assert_eq!(
            ab_pool_load_or_default(path_c.as_ptr(), &mut out_json, err.as_mut_ptr(), err.len()),
            AB_OK
        );
        let default_json = take_json(out_json);
        let default_c = cstr(&default_json);

        assert_eq!(
            ab_pool_save(
                path_c.as_ptr(),
                default_c.as_ptr(),
                err.as_mut_ptr(),
                err.len()
            ),
            AB_OK
        );
        let mode = fs::metadata(&pool_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Reload saved file
        let mut out_json2: *mut c_char = ptr::null_mut();
        assert_eq!(
            ab_pool_load_or_default(path_c.as_ptr(), &mut out_json2, err.as_mut_ptr(), err.len()),
            AB_OK
        );
        let reloaded = take_json(out_json2);
        let v1: serde_json::Value = serde_json::from_str(&default_json).unwrap();
        let v2: serde_json::Value = serde_json::from_str(&reloaded).unwrap();
        assert_eq!(v1, v2);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn live_loopback_sender_receiver_and_sink_query_roundtrip() {
    let dir = temp_dir("loopback");
    let key_path = dir.join("loopback.key");
    let key_c = cstr(key_path.to_str().unwrap());
    let mut err = [0 as c_char; 512];

    unsafe {
        assert_eq!(
            ab_keygen_file(key_c.as_ptr(), false, err.as_mut_ptr(), err.len()),
            AB_OK
        );

        let recv_cfg = serde_json::json!({
            "profile": "lan",
            "bind_ip": "127.0.0.1",
            "port": 0,
            "key_file": key_path.to_str().unwrap(),
            "sample_rate": 48000,
            "channels": 2,
            "advanced": {
                "frame_count": 256,
                "target_latency_ms": 20,
                "ring_capacity_frames": 4096
            }
        })
        .to_string();
        let sinks_json = serde_json::json!([
            {
                "slot": 1,
                "os_id": "BuiltInSpeakerDevice",
                "name": "MacBook Speakers",
                "sample_rate": 48000,
                "is_default": true
            },
            {
                "slot": 2,
                "os_id": "ExternalDAC",
                "name": "USB DAC",
                "sample_rate": 48000,
                "is_default": false
            }
        ])
        .to_string();

        let recv_cfg_c = cstr(&recv_cfg);
        let sinks_c = cstr(&sinks_json);
        let rx = ab_receiver_start(
            recv_cfg_c.as_ptr(),
            sinks_c.as_ptr(),
            err.as_mut_ptr(),
            err.len(),
        );
        assert!(
            !rx.is_null(),
            "ab_receiver_start failed: {}",
            CStr::from_ptr(err.as_ptr()).to_string_lossy()
        );
        let port = ab_receiver_local_port(rx);
        assert!(port > 0);

        // Query exposed sinks via authenticated LIST_SINKS control packet
        let target_json = serde_json::json!({
            "profile": "lan",
            "peer_host": "127.0.0.1",
            "port": port,
            "key_file": key_path.to_str().unwrap(),
            "sink_slot": 2
        })
        .to_string();
        let target_c = cstr(&target_json);
        let mut sinks_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            ab_query_sinks_direct(
                target_c.as_ptr(),
                1500,
                &mut sinks_out,
                err.as_mut_ptr(),
                err.len()
            ),
            AB_OK,
            "ab_query_sinks_direct failed: {}",
            CStr::from_ptr(err.as_ptr()).to_string_lossy()
        );
        let discovered: serde_json::Value = serde_json::from_str(&take_json(sinks_out)).unwrap();
        assert_eq!(discovered.as_array().unwrap().len(), 2);
        assert_eq!(discovered[1]["slot"], 2);
        assert_eq!(discovered[1]["name"], "USB DAC");

        // Start live sender targeting sink_slot 2
        let sender_cfg = serde_json::json!({
            "target": {
                "profile": "lan",
                "peer_host": "127.0.0.1",
                "port": port,
                "key_file": key_path.to_str().unwrap(),
                "sink_slot": 2
            },
            "sample_rate": 48000,
            "channels": 2,
            "frame_count": 256,
            "ring_capacity_frames": 4096
        })
        .to_string();
        let sender_cfg_c = cstr(&sender_cfg);
        let tx = ab_sender_start(sender_cfg_c.as_ptr(), err.as_mut_ptr(), err.len());
        assert!(
            !tx.is_null(),
            "ab_sender_start failed: {}",
            CStr::from_ptr(err.as_ptr()).to_string_lossy()
        );

        ab_sender_set_gain(tx, 0.8);
        ab_sender_set_muted(tx, false);
        ab_sender_set_sink_slot(tx, 2);

        // Push 1024 planar stereo frames (4 packets of 256 frames)
        let left = vec![0.25_f32; 256];
        let right = vec![-0.25_f32; 256];
        for _ in 0..4 {
            let pushed = ab_sender_push_planar_f32(tx, left.as_ptr(), right.as_ptr(), 256);
            assert_eq!(pushed, 256);
        }

        // Wait up to 2s for packets to arrive at receiver
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut r_stats = AbReceiverStats::default();
        let mut s_stats = AbSenderStats::default();
        while Instant::now() < deadline {
            assert_eq!(ab_sender_stats(tx, &mut s_stats), AB_OK);
            assert_eq!(ab_receiver_stats(rx, &mut r_stats), AB_OK);
            if r_stats.accepted_packets >= 4 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        assert!(s_stats.is_running);
        assert!(s_stats.packets_sent >= 4);
        assert_eq!(s_stats.active_sink_slot, 2);
        assert!(r_stats.is_running);
        assert!(r_stats.accepted_packets >= 4);
        assert_eq!(r_stats.rejected_packets, 0);
        assert_eq!(r_stats.active_sink_slot, 2);
        assert!(r_stats.control_responses >= 1);

        // Pull planar stereo audio through Rust's AdaptiveDriftResampler
        let mut out_l = vec![0.0_f32; 512];
        let mut out_r = vec![0.0_f32; 512];
        let pulled = ab_receiver_pull_planar_f32(rx, out_l.as_mut_ptr(), out_r.as_mut_ptr(), 512);
        assert!(pulled > 0, "expected non-zero pulled frames");
        let energy: f32 =
            out_l.iter().map(|v| v.abs()).sum::<f32>() + out_r.iter().map(|v| v.abs()).sum::<f32>();
        assert!(
            energy > 1.0,
            "expected non-silent reconstructed audio, energy={energy}"
        );

        ab_sender_stop(tx);
        ab_receiver_stop(rx);
    }

    let _ = fs::remove_dir_all(&dir);
}
