//! End-to-end CLI integration tests invoking the compiled `audiobridge` binary.

use audiobridge_core::crypto::{Ab01Sender, Psk};
use audiobridge_core::protocol::{PacketType, SampleFormat};
use serde::Deserialize;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn audiobridge_bin() -> &'static str {
    env!("CARGO_BIN_EXE_audiobridge")
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "audiobridge-cli-test-{label}-{}-{nanos:x}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn free_loopback_udp_port() -> u16 {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    sock.local_addr().unwrap().port()
}

fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Debug, Deserialize)]
struct CaptureReport {
    accepted: u64,
    rejected: u64,
    frames: u64,
    sha256_pcm: String,
}

#[test]
fn keygen_writes_0600_and_never_prints_secret() {
    let dir = TempDir::new("keygen");
    let key_path = dir.join("peer.key");

    let out = Command::new(audiobridge_bin())
        .args(["keygen", "--output"])
        .arg(&key_path)
        .output()
        .expect("run keygen");
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let key_contents = fs::read_to_string(&key_path).expect("read key file");
    let key_trimmed = key_contents.trim();
    assert_eq!(key_trimmed.len(), 43, "expected 43-char base64url PSK");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains(key_trimmed) && !stderr.contains(key_trimmed),
        "SECURITY VIOLATION: keygen printed secret bytes to stdout/stderr!"
    );

    #[cfg(unix)]
    {
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 permissions on generated key");
    }

    // Refuses overwrite without --force
    let overwrite_refused = Command::new(audiobridge_bin())
        .args(["keygen", "--output"])
        .arg(&key_path)
        .output()
        .expect("run keygen second time");
    assert!(
        !overwrite_refused.status.success(),
        "keygen should refuse to overwrite existing key without --force"
    );

    // Succeeds with --force
    let overwrite_ok = Command::new(audiobridge_bin())
        .args(["keygen", "--output"])
        .arg(&key_path)
        .arg("--force")
        .output()
        .expect("run keygen --force");
    assert!(overwrite_ok.status.success());
}

#[test]
fn init_accepts_valid_configs_and_refuses_policy_violations() {
    let dir = TempDir::new("init");
    let key_path = dir.join("peer.key");
    Psk::generate().write_file_atomic(&key_path).unwrap();

    // Valid LAN receiver config
    let lan_cfg = dir.join("lan.toml");
    let ok_lan = Command::new(audiobridge_bin())
        .args([
            "init",
            "--output",
            lan_cfg.to_str().unwrap(),
            "--profile",
            "lan",
            "--role",
            "receiver",
            "--bind-ip",
            "192.168.1.50",
            "--peer-ip",
            "192.168.1.42",
            "--port",
            "6981",
            "--key-file",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run init lan");
    assert!(
        ok_lan.status.success(),
        "init lan failed: {}",
        String::from_utf8_lossy(&ok_lan.stderr)
    );
    #[cfg(unix)]
    {
        let mode = fs::metadata(&lan_cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Valid Tailscale E2E bidirectional config
    let ts_cfg = dir.join("ts.toml");
    let ok_ts = Command::new(audiobridge_bin())
        .args([
            "init",
            "--output",
            ts_cfg.to_str().unwrap(),
            "--profile",
            "tailscale-e2e",
            "--role",
            "bidirectional",
            "--bind-ip",
            "100.64.0.10",
            "--peer-ip",
            "100.64.0.20",
            "--key-file",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run init tailscale-e2e");
    assert!(
        ok_ts.status.success(),
        "init tailscale-e2e failed: {}",
        String::from_utf8_lossy(&ok_ts.stderr)
    );

    // REFUSE plaintext VBAN on LAN
    let bad_lan = dir.join("bad-lan.toml");
    let refused_lan_vban = Command::new(audiobridge_bin())
        .args([
            "init",
            "--output",
            bad_lan.to_str().unwrap(),
            "--profile",
            "lan",
            "--role",
            "receiver",
            "--wire-format",
            "vban",
            "--bind-ip",
            "192.168.1.50",
            "--key-file",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run init lan vban");
    assert!(
        !refused_lan_vban.status.success(),
        "init must refuse plaintext VBAN on lan"
    );
    assert!(!Path::new(&bad_lan).exists());

    // REFUSE LAN IP on tailscale-vban
    let bad_ts = dir.join("bad-ts.toml");
    let refused_ts_lan_ip = Command::new(audiobridge_bin())
        .args([
            "init",
            "--output",
            bad_ts.to_str().unwrap(),
            "--profile",
            "tailscale-vban",
            "--role",
            "receiver",
            "--bind-ip",
            "192.168.1.50",
            "--peer-ip",
            "192.168.1.42",
        ])
        .output()
        .expect("run init tailscale-vban with lan ip");
    assert!(
        !refused_ts_lan_ip.status.success(),
        "init must refuse LAN IP on tailscale-vban"
    );
    assert!(!Path::new(&bad_ts).exists());
}

#[test]
fn pipewire_config_rejects_injection_attempts() {
    // Valid loopback config
    let ok = Command::new(audiobridge_bin())
        .args([
            "pipewire-config",
            "--mode",
            "loopback",
            "--target-sink",
            "alsa_output.pci-0000_00_1f.3.analog-stereo",
            "--stream-name",
            "AudioBridge",
        ])
        .output()
        .expect("run pipewire-config valid");
    assert!(ok.status.success());
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("libpipewire-module-vban-recv"));
    assert!(stdout.contains("source.ip = \"127.0.0.1\""));

    // Injection via --target-sink
    let bad_sink = Command::new(audiobridge_bin())
        .args([
            "pipewire-config",
            "--mode",
            "loopback",
            "--target-sink",
            "foo\" } { name = evil }",
        ])
        .output()
        .expect("run pipewire-config bad sink");
    assert!(
        !bad_sink.status.success(),
        "pipewire-config must reject quote/brace injection in --target-sink"
    );

    // Injection via --stream-name
    let bad_stream = Command::new(audiobridge_bin())
        .args([
            "pipewire-config",
            "--mode",
            "loopback",
            "--stream-name",
            "Audio;rm -rf",
        ])
        .output()
        .expect("run pipewire-config bad stream");
    assert!(
        !bad_stream.status.success(),
        "pipewire-config must reject shell/SPA injection in --stream-name"
    );
}

#[test]
fn live_loopback_udp_e2e_with_forged_tampered_replayed_packets() {
    let dir = TempDir::new("e2e-udp");
    let key_path = dir.join("peer.key");
    let psk = Psk::generate();
    psk.write_file_atomic(&key_path).unwrap();

    let port = free_loopback_udp_port();
    let expected_packets: u64 = 10;

    let mut recv_child = Command::new(audiobridge_bin())
        .args([
            "recv",
            "--profile",
            "lan",
            "--bind-ip",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--peer-ip",
            "127.0.0.1",
            "--key-file",
            key_path.to_str().unwrap(),
            "--output",
            "capture-json",
            "--expect",
            &expected_packets.to_string(),
            "--timeout",
            "10",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn audiobridge recv");

    // Wait deterministically until receiver binds its UDP socket and logs readiness.
    {
        let stderr = recv_child.stderr.take().expect("recv stderr");
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read readiness line");
        assert!(
            line.contains("Listening on 127.0.0.1:"),
            "unexpected recv readiness output: {line:?}"
        );
    }

    let dest = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let attacker = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    attacker
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();

    // 1. Send forged garbage packet
    attacker.send_to(b"FORGED_NOT_AB01_GARBAGE", dest).unwrap();

    // 2. Send packet encrypted with wrong PSK
    let wrong_psk = Psk::generate();
    let mut wrong_sender = Ab01Sender::new(&wrong_psk);
    let mut pkt = Vec::new();
    let pcm = vec![0x12u8; 256 * 2 * 2];
    wrong_sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            256,
            0,
            unix_now_sec(),
            &pcm,
            &mut pkt,
        )
        .unwrap();
    attacker.send_to(&pkt, dest).unwrap();

    // 3. Send valid packet with tampered ciphertext byte
    let mut real_sender = Ab01Sender::new(&psk);
    real_sender
        .seal_packet(
            PacketType::Audio,
            SampleFormat::S16Le,
            2,
            48_000,
            256,
            0,
            unix_now_sec(),
            &pcm,
            &mut pkt,
        )
        .unwrap();
    let mut tampered = pkt.clone();
    tampered[60] ^= 0xFF;
    attacker.send_to(&tampered, dest).unwrap();

    // Verify receiver is STRICTLY SILENT (zero UDP reflection replies)
    let mut reply_buf = [0u8; 256];
    assert!(
        attacker.recv_from(&mut reply_buf).is_err(),
        "SECURITY VIOLATION: receiver replied to forged/tampered UDP packets!"
    );

    // 4. Send 1 valid packet twice (second copy must be rejected as replay!)
    attacker.send_to(&pkt, dest).unwrap();
    attacker.send_to(&pkt, dest).unwrap();

    // 5. Run `audiobridge send --source test-tone --packets 9` so total accepted == 1 + 9 == 10
    let send_out = Command::new(audiobridge_bin())
        .args([
            "send",
            "--profile",
            "lan",
            "--peer-ip",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--source",
            "test-tone",
            "--packets",
            "9",
        ])
        .output()
        .expect("run audiobridge send");
    assert!(
        send_out.status.success(),
        "audiobridge send failed: {}",
        String::from_utf8_lossy(&send_out.stderr)
    );

    let recv_out = recv_child
        .wait_with_output()
        .expect("wait for audiobridge recv");
    assert!(
        recv_out.status.success(),
        "audiobridge recv exited non-zero: stdout={} stderr={}",
        String::from_utf8_lossy(&recv_out.stdout),
        String::from_utf8_lossy(&recv_out.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&recv_out.stdout);
    let report: CaptureReport = serde_json::from_str(stdout_str.trim())
        .unwrap_or_else(|e| panic!("invalid JSON from recv: {e}; stdout={stdout_str:?}"));
    assert_eq!(report.accepted, expected_packets);
    assert!(
        report.rejected >= 4,
        "expected >= 4 rejected packets (forged + wrong key + tampered + replay), got {}",
        report.rejected
    );
    assert_eq!(report.frames, expected_packets * 256);
    assert_eq!(report.sha256_pcm.len(), 64);
    assert!(report.sha256_pcm.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn doctor_passes_on_valid_0600_config_and_fails_on_644_keyfile() {
    let dir = TempDir::new("doctor");
    let key_path = dir.join("peer.key");
    let cfg_path = dir.join("receiver.toml");

    Psk::generate().write_file_atomic(&key_path).unwrap();

    // Create valid config via `init`
    let init_out = Command::new(audiobridge_bin())
        .args([
            "init",
            "--output",
            cfg_path.to_str().unwrap(),
            "--profile",
            "lan",
            "--role",
            "receiver",
            "--bind-ip",
            "192.168.1.50",
            "--peer-ip",
            "192.168.1.42",
            "--key-file",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run init");
    assert!(init_out.status.success());

    // Doctor passes with 0600 keyfile & 0600 config
    let doc_ok = Command::new(audiobridge_bin())
        .args(["doctor", "--config", cfg_path.to_str().unwrap()])
        .output()
        .expect("run doctor ok");
    assert!(
        doc_ok.status.success(),
        "doctor should pass on valid 0600 config: stdout={} stderr={}",
        String::from_utf8_lossy(&doc_ok.stdout),
        String::from_utf8_lossy(&doc_ok.stderr)
    );

    // Chmod keyfile to 0644 -> doctor MUST fail!
    #[cfg(unix)]
    {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let doc_fail = Command::new(audiobridge_bin())
            .args(["doctor", "--config", cfg_path.to_str().unwrap()])
            .output()
            .expect("run doctor on 644 key");
        assert!(
            !doc_fail.status.success(),
            "doctor must fail when keyfile has 0644 permissions"
        );
    }
}
