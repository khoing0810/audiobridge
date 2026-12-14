#!/usr/bin/env python3
"""AudioBridge v0.2 cross-language (Rust <-> Swift+FFI) live UDP interop,
multi-sink LIST_SINKS discovery, shared-pool domain HKDF, and 35-attack
adversarial MITM security regression suite.

Uses Python 3 standard library only (zero third-party dependencies).
Uses ephemeral 127.0.0.1 ports and temporary directories with fresh ephemeral PSKs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class CaseResult:
    group: str
    name: str
    passed: bool
    detail: str


def alloc_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def find_rust_bin(override: Optional[str]) -> Optional[Path]:
    if override:
        p = Path(override).expanduser().resolve()
        return p if p.is_file() and os.access(p, os.X_OK) else None
    for candidate in (
        REPO_ROOT / "target" / "debug" / "audiobridge",
        REPO_ROOT / "target" / "release" / "audiobridge",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def find_swift_bin(override: Optional[str]) -> Optional[Path]:
    if override:
        p = Path(override).expanduser().resolve()
        return p if p.is_file() and os.access(p, os.X_OK) else None
    candidate = REPO_ROOT / "macos" / "build" / "AudioBridgeInterop"
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return candidate
    return None


def run_cmd(
    cmd: list[str],
    timeout: float = 20.0,
    cwd: Optional[Path] = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def parse_json_stdout(proc_out: str, label: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in proc_out.splitlines() if ln.strip()]
    for line in reversed(lines):
        if line.startswith("{") and line.endswith("}"):
            try:
                data = json.loads(line)
                if isinstance(data, dict):
                    return data
            except json.JSONDecodeError:
                pass
    raise AssertionError(f"{label}: expected JSON object in stdout, got: {proc_out!r}")


def parse_json_array_stdout(proc_out: str, label: str) -> list[Any]:
    text = proc_out.strip()
    if text:
        try:
            data = json.loads(text)
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass
    lines = [ln.strip() for ln in proc_out.splitlines() if ln.strip()]
    for line in reversed(lines):
        if line.startswith("[") and line.endswith("]"):
            try:
                data = json.loads(line)
                if isinstance(data, list):
                    return data
            except json.JSONDecodeError:
                pass
    raise AssertionError(f"{label}: expected JSON array in stdout, got: {proc_out!r}")


def assert_hex64(value: Any, label: str) -> str:
    if not isinstance(value, str) or not HEX64_RE.match(value):
        raise AssertionError(f"{label}: expected 64-char hex sha256_pcm, got {value!r}")
    return value


def generate_ephemeral_key(rust_bin: Path, tmp_dir: Path, name: str = "ephemeral.key") -> Path:
    key_path = tmp_dir / name
    res = run_cmd([str(rust_bin), "keygen", "--output", str(key_path)])
    if res.returncode != 0:
        raise AssertionError(f"keygen failed ({res.returncode}): {res.stderr.strip()}")
    return key_path


def build_forged_list_sinks_req() -> bytes:
    """Build a 64-byte forged/unauthenticated AB01 ListSinksReq (packet_type=4) packet."""
    # AB01 header (48 bytes):
    #   0..4   magic ("AB01")
    #   4      version (1)
    #   5      packet_type (4 = ListSinksReq)
    #   6      sample_format (0)
    #   7      channels (0)
    #   8..12  sample_rate (0)
    #   12..14 frame_count (0)
    #   14     flags (0)
    #   15     sink_slot (0)
    #   16..32 session_id (16 random bytes)
    #   32..40 sequence (1)
    #   40..48 timestamp_sec (current UTC unix seconds)
    # + 16-byte forged Poly1305 tag = 64 bytes total.
    header = struct.pack(
        "<4sBBBBIHBB16sQQ",
        b"AB01",
        1,
        4,
        0,
        0,
        0,
        0,
        0,
        0,
        os.urandom(16),
        1,
        int(time.time()),
    )
    assert len(header) == 48
    forged_tag = os.urandom(16)
    return header + forged_tag


def assert_exposed_sinks_match(sinks: list[Any], label: str) -> None:
    if len(sinks) != 2:
        raise AssertionError(f"{label}: expected 2 exposed sinks, got {sinks!r}")
    by_slot = {entry.get("slot"): entry for entry in sinks if isinstance(entry, dict)}
    s1 = by_slot.get(1)
    s2 = by_slot.get(2)
    if not s1 or s1.get("name") != "Desk Speakers":
        raise AssertionError(f"{label}: expected slot 1 = 'Desk Speakers', got {sinks!r}")
    if not s2 or s2.get("name") != "HDMI Monitor":
        raise AssertionError(f"{label}: expected slot 2 = 'HDMI Monitor', got {sinks!r}")


def wait_for_receiver_ready(
    proc: subprocess.Popen[str],
    label: str,
    timeout: float = 10.0,
) -> None:
    """Block until receiver emits 'Listening on ' on stderr (after UdpSocket::bind)."""
    assert proc.stderr is not None
    fd = proc.stderr.fileno()
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        remaining = max(0.01, min(0.1, deadline - time.monotonic()))
        readable, _, _ = select.select([fd], [], [], remaining)
        if readable:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf.extend(chunk)
            if b"Listening on " in buf:
                return
        if proc.poll() is not None:
            break
    out, err = proc.communicate(timeout=2)
    seen = buf.decode("utf-8", errors="replace")
    raise AssertionError(
        f"{label} did not become ready within {timeout:.1f}s (rc={proc.returncode}): "
        f"stderr_prefix={seen!r} stdout={out!r} stderr={err!r}"
    )


def run_mitm_attack_against_receiver(
    *,
    receiver_label: str,
    receiver_cmd_factory: Callable[[int], list[str]],
    sender_cmd_factory: Callable[[int], list[str]],
    expected_genuine: int,
    expected_frames: int,
    expected_sha256: str,
) -> str:
    """Run full 35-attack live UDP MITM suite against a real receiver process.

    Captures genuine encrypted packets from the peer sender, injects 35 crafted
    attacks before and during genuine delivery, verifies zero UDP reflection,
    and verifies the receiver accepts all genuine packets with exact PCM SHA-256.
    """
    recv_port = alloc_udp_port()
    relay_port = alloc_udp_port()

    recv_cmd = receiver_cmd_factory(recv_port)
    sender_cmd = sender_cmd_factory(relay_port)

    relay_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    attacker_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    recv_proc: Optional[subprocess.Popen[str]] = None

    try:
        relay_sock.bind(("127.0.0.1", relay_port))
        relay_sock.settimeout(0.25)
        attacker_sock.bind(("127.0.0.1", 0))
        attacker_sock.setblocking(False)

        recv_proc = subprocess.Popen(
            recv_cmd,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        wait_for_receiver_ready(recv_proc, receiver_label, timeout=10.0)

        target_addr = ("127.0.0.1", recv_port)
        injected_count = 0

        # Phase 1: Pre-delivery attacks (3 attacks: truncated, oversized > 1232 MTU, garbage)
        pre_attacks = [
            b"AB01" + os.urandom(16),           # 20 bytes (truncated)
            b"AB01" + os.urandom(1296),         # 1300 bytes (> 1232 MTU)
            os.urandom(1088),                   # 1088 bytes random garbage
        ]
        for pkt in pre_attacks:
            attacker_sock.sendto(pkt, target_addr)
            injected_count += 1
            time.sleep(0.002)

        # Phase 2: Capture genuine encrypted packets from the real peer sender
        sender_proc = subprocess.Popen(
            sender_cmd,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        genuine_packets: list[bytes] = []
        reflected_packets = 0
        capture_deadline = time.monotonic() + 10.0

        while len(genuine_packets) < expected_genuine and time.monotonic() < capture_deadline:
            try:
                data, src = relay_sock.recvfrom(4096)
            except socket.timeout:
                if sender_proc.poll() is not None:
                    # Drain briefly in case final datagrams are in flight
                    time.sleep(0.05)
                    try:
                        data, src = relay_sock.recvfrom(4096)
                    except socket.timeout:
                        break
                else:
                    continue

            if src[1] == recv_port:
                reflected_packets += 1
            else:
                genuine_packets.append(data)

        s_out, s_err = sender_proc.communicate(timeout=10)
        if sender_proc.returncode != 0:
            raise AssertionError(
                f"MITM peer sender failed ({sender_proc.returncode}): stdout={s_out!r} stderr={s_err!r}"
            )
        if len(genuine_packets) != expected_genuine:
            raise AssertionError(
                f"MITM relay captured {len(genuine_packets)}/{expected_genuine} genuine packets"
            )

        # Phase 3: Forward packet 0 to establish genuine session in receiver LRU cache
        pkt0 = genuine_packets[0]
        if len(pkt0) < 64:
            raise AssertionError(f"unexpected genuine AB01 packet length: {len(pkt0)}")
        relay_sock.sendto(pkt0, target_addr)
        time.sleep(0.008)

        # Craft 32 during-delivery attacks (total = 3 + 32 = 35 attacks):
        # 1) Bit-flipped AAD header (offset 10)
        aad_flip = bytearray(pkt0)
        aad_flip[10] ^= 0x01

        # 2) Bit-flipped sink_slot AAD byte (offset 15)
        sink_slot_flip = bytearray(pkt0)
        sink_slot_flip[15] ^= 0x01

        # 3) Bit-flipped ciphertext (offset 60)
        ct_flip = bytearray(pkt0)
        ct_flip[60] ^= 0x01

        # 4) Bit-flipped Poly1305 tag (last byte)
        tag_flip = bytearray(pkt0)
        tag_flip[-1] ^= 0x01

        # 5) Forged high-sequence anti-replay poisoning packet (seq = 2^63, invalid tag)
        high_seq = bytearray(pkt0)
        high_seq[32:40] = struct.pack("<Q", 1 << 63)

        # 6) Forged unauthenticated ListSinksReq control probe (64 bytes, packet_type = 4)
        forged_list_sinks = build_forged_list_sinks_req()

        during_attacks: list[bytes] = [
            bytes(aad_flip),
            bytes(sink_slot_flip),
            bytes(ct_flip),
            bytes(tag_flip),
            bytes(high_seq),
            forged_list_sinks,
        ]

        # 7..31) 25 forged random-session_id packets (unknown-session HKDF flood)
        for _ in range(25):
            flood = bytearray(pkt0)
            flood[16:32] = os.urandom(16)
            during_attacks.append(bytes(flood))

        # 32) Exact post-delivery replay duplicate of first genuine packet
        during_attacks.append(pkt0)

        for pkt in during_attacks:
            attacker_sock.sendto(pkt, target_addr)
            injected_count += 1
            time.sleep(0.0015)

        if injected_count != 35:
            raise AssertionError(f"internal test bug: expected 35 injected attacks, got {injected_count}")

        # Let receiver process all injected attacks before delivering remaining genuine packets
        time.sleep(0.03)

        # Forward remaining genuine packets (1..expected_genuine-1)
        for pkt in genuine_packets[1:]:
            relay_sock.sendto(pkt, target_addr)
            time.sleep(0.003)

        # Poll attacker socket (and relay socket) for any reflected UDP packets
        reflect_deadline = time.monotonic() + 0.15
        while time.monotonic() < reflect_deadline:
            remaining = max(0.0, reflect_deadline - time.monotonic())
            readable, _, _ = select.select([attacker_sock, relay_sock], [], [], remaining)
            if not readable:
                break
            for sock in readable:
                try:
                    _data, src = sock.recvfrom(4096)
                    if sock is attacker_sock or src[1] == recv_port:
                        reflected_packets += 1
                except BlockingIOError:
                    pass

        r_out, r_err = recv_proc.communicate(timeout=15)
        if recv_proc.returncode != 0:
            raise AssertionError(
                f"{receiver_label} failed ({recv_proc.returncode}): stdout={r_out!r} stderr={r_err!r}"
            )

        report = parse_json_stdout(r_out, receiver_label)
        accepted = report.get("accepted")
        rejected = report.get("rejected")
        frames = report.get("frames")
        sha256_pcm = assert_hex64(report.get("sha256_pcm"), receiver_label)

        if reflected_packets != 0:
            raise AssertionError(f"{receiver_label} reflected {reflected_packets} UDP packets (expected 0)")
        if accepted != expected_genuine:
            raise AssertionError(f"{receiver_label} accepted={accepted}, expected {expected_genuine}")
        if not isinstance(rejected, int) or rejected < injected_count:
            raise AssertionError(f"{receiver_label} rejected={rejected}, expected >= {injected_count}")
        if frames != expected_frames:
            raise AssertionError(f"{receiver_label} frames={frames}, expected {expected_frames}")
        if sha256_pcm != expected_sha256:
            raise AssertionError(
                f"{receiver_label} sha256_pcm mismatch: got {sha256_pcm}, expected {expected_sha256}"
            )

        return (
            f"accepted={accepted}/{expected_genuine}, rejected={rejected}/{injected_count}, "
            f"reflected=0, frames={frames}, sha256=match"
        )
    finally:
        relay_sock.close()
        attacker_sock.close()
        if recv_proc is not None and recv_proc.poll() is None:
            recv_proc.terminate()
            try:
                recv_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                recv_proc.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="AudioBridge v0.2 live UDP interop & security suite")
    parser.add_argument("--rust-bin", help="Path to Rust audiobridge binary")
    parser.add_argument("--swift-bin", help="Path to Swift+FFI AudioBridgeInterop binary")
    args = parser.parse_args()

    is_macos = sys.platform == "darwin"
    rust_bin = find_rust_bin(args.rust_bin)
    swift_bin = find_swift_bin(args.swift_bin)

    if rust_bin is None:
        print(
            "ERROR: Rust `audiobridge` binary not found. Build with `cargo build --bin audiobridge` or pass --rust-bin.",
            file=sys.stderr,
        )
        return 2

    if is_macos and swift_bin is None:
        print(
            "ERROR: Swift+FFI `AudioBridgeInterop` binary not found on macOS. Build with `cd macos && ./build-app.sh` or pass --swift-bin.",
            file=sys.stderr,
        )
        return 2

    print(f"Rust binary:      {rust_bin}")
    print(f"Swift+FFI binary: {swift_bin if swift_bin else '(Linux Rust-only mode)'}")
    print()

    results: list[CaseResult] = []

    def run_case(group: str, name: str, fn: Callable[[], str]) -> None:
        try:
            detail = fn()
            results.append(CaseResult(group=group, name=name, passed=True, detail=detail))
        except Exception as exc:  # noqa: BLE001
            results.append(CaseResult(group=group, name=name, passed=False, detail=str(exc)))

    with tempfile.TemporaryDirectory(prefix="audiobridge-interop-") as tmp_str:
        tmp_dir = Path(tmp_str)
        psk_path = generate_ephemeral_key(rust_bin, tmp_dir, "interop.key")

        swift_baseline_sha256: Optional[str] = None
        rust_baseline_sha256: Optional[str] = None

        # ------------------------------------------------------------------
        # 1. Canonical v2.0 Golden Vectors (Swift+FFI)
        # ------------------------------------------------------------------
        if swift_bin is not None:
            def test_swift_golden_vectors() -> str:
                vec_path = REPO_ROOT / "spec" / "test-vectors.json"
                res = run_cmd([str(swift_bin), "verify-vectors", str(vec_path)])
                if res.returncode != 0:
                    raise AssertionError(f"exit {res.returncode}: {res.stderr.strip()}")
                rep = parse_json_stdout(res.stdout, "swift verify-vectors")
                expected = {
                    "ab01_passed": 5,
                    "negative_passed": 6,
                    "vban_passed": 1,
                    "total_passed": 12,
                }
                for k, v in expected.items():
                    if rep.get(k) != v:
                        raise AssertionError(f"{k}={rep.get(k)!r}, expected {v}")
                return "ab01=5, negative=6, vban=1, total=12"

            run_case("1. Golden Vectors", "Swift+FFI canonical v2.0 test-vectors.json", test_swift_golden_vectors)

        # ------------------------------------------------------------------
        # 2. Live Swift+FFI -> Rust AEAD UDP (with --sink-slot 2)
        # ------------------------------------------------------------------
        if swift_bin is not None:
            def test_swift_to_rust_udp() -> str:
                nonlocal swift_baseline_sha256
                port = alloc_udp_port()
                recv_proc = subprocess.Popen(
                    [
                        str(rust_bin),
                        "recv",
                        "--profile", "lan",
                        "--bind-ip", "127.0.0.1",
                        "--port", str(port),
                        "--key-file", str(psk_path),
                        "--expose-sinks", "Desk Speakers,HDMI Monitor",
                        "--output", "capture-json",
                        "--expect", "10",
                        "--timeout", "10",
                    ],
                    cwd=str(REPO_ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    wait_for_receiver_ready(recv_proc, "Rust recv", timeout=10.0)
                    send_res = run_cmd(
                        [
                            str(swift_bin),
                            "send-udp",
                            "--host", "127.0.0.1",
                            "--port", str(port),
                            "--key-file", str(psk_path),
                            "--sink-slot", "2",
                            "--packets", "10",
                        ],
                        timeout=10,
                    )
                    if send_res.returncode != 0:
                        raise AssertionError(f"Swift send-udp failed: {send_res.stderr.strip()}")
                    send_rep = parse_json_stdout(send_res.stdout, "Swift send-udp")
                    sender_sha = assert_hex64(send_rep.get("sha256_pcm"), "Swift send-udp")

                    r_out, r_err = recv_proc.communicate(timeout=12)
                    if recv_proc.returncode != 0:
                        raise AssertionError(f"Rust recv failed ({recv_proc.returncode}): {r_err.strip()}")
                    recv_rep = parse_json_stdout(r_out, "Rust recv")
                    recv_sha = assert_hex64(recv_rep.get("sha256_pcm"), "Rust recv")

                    if recv_rep.get("accepted") != 10:
                        raise AssertionError(f"accepted={recv_rep.get('accepted')}, expected 10")
                    if recv_rep.get("rejected") != 0:
                        raise AssertionError(f"rejected={recv_rep.get('rejected')}, expected 0")
                    if recv_rep.get("frames") != 2560:
                        raise AssertionError(f"frames={recv_rep.get('frames')}, expected 2560")
                    if recv_sha != sender_sha:
                        raise AssertionError(f"PCM SHA-256 mismatch: recv={recv_sha} != send={sender_sha}")

                    swift_baseline_sha256 = recv_sha
                    return f"slot=2, accepted=10, rejected=0, frames=2560, sha256={recv_sha[:12]}..."
                finally:
                    if recv_proc.poll() is None:
                        recv_proc.terminate()
                        recv_proc.wait(timeout=3)

            run_case("2. Live UDP Interop", "Swift+FFI -> Rust AB01 AEAD UDP (--sink-slot 2)", test_swift_to_rust_udp)

        # ------------------------------------------------------------------
        # 3. Live Rust -> Swift+FFI AEAD UDP (--sink-slot 1, --pool-domain home-pool)
        #    (or Rust -> Rust on Linux)
        # ------------------------------------------------------------------
        if swift_bin is not None:
            def test_rust_to_swift_udp() -> str:
                nonlocal rust_baseline_sha256
                port = alloc_udp_port()
                recv_proc = subprocess.Popen(
                    [
                        str(swift_bin),
                        "recv-udp",
                        "--bind", "127.0.0.1",
                        "--port", str(port),
                        "--key-file", str(psk_path),
                        "--pool-domain", "home-pool",
                        "--expose-sinks", "Desk Speakers,HDMI Monitor",
                        "--expect", "10",
                        "--timeout", "10",
                    ],
                    cwd=str(REPO_ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    wait_for_receiver_ready(recv_proc, "Rust recv", timeout=10.0)
                    send_res = run_cmd(
                        [
                            str(rust_bin),
                            "send",
                            "--profile", "lan",
                            "--peer-ip", "127.0.0.1",
                            "--port", str(port),
                            "--key-file", str(psk_path),
                            "--pool-domain", "home-pool",
                            "--sink-slot", "1",
                            "--source", "test-tone",
                            "--packets", "10",
                            "--pace-ms", "8",
                        ],
                        timeout=10,
                    )
                    if send_res.returncode != 0:
                        raise AssertionError(f"Rust send failed: {send_res.stderr.strip()}")

                    r_out, r_err = recv_proc.communicate(timeout=12)
                    if recv_proc.returncode != 0:
                        raise AssertionError(f"Swift recv-udp failed ({recv_proc.returncode}): {r_err.strip()}")
                    recv_rep = parse_json_stdout(r_out, "Swift recv-udp")
                    recv_sha = assert_hex64(recv_rep.get("sha256_pcm"), "Swift recv-udp")

                    if recv_rep.get("accepted") != 10:
                        raise AssertionError(f"accepted={recv_rep.get('accepted')}, expected 10")
                    if recv_rep.get("rejected") != 0:
                        raise AssertionError(f"rejected={recv_rep.get('rejected')}, expected 0")
                    if recv_rep.get("frames") != 2560:
                        raise AssertionError(f"frames={recv_rep.get('frames')}, expected 2560")

                    rust_baseline_sha256 = recv_sha
                    return f"slot=1, pool=home-pool, accepted=10, rejected=0, frames=2560, sha256={recv_sha[:12]}..."
                finally:
                    if recv_proc.poll() is None:
                        recv_proc.terminate()
                        recv_proc.wait(timeout=3)

            run_case(
                "3. Live UDP Interop",
                "Rust -> Swift+FFI AB01 AEAD UDP (slot=1, pool=home-pool)",
                test_rust_to_swift_udp,
            )
        else:
            def test_rust_to_rust_udp() -> str:
                nonlocal rust_baseline_sha256
                port = alloc_udp_port()
                recv_proc = subprocess.Popen(
                    [
                        str(rust_bin),
                        "recv",
                        "--profile", "lan",
                        "--bind-ip", "127.0.0.1",
                        "--port", str(port),
                        "--key-file", str(psk_path),
                        "--pool-domain", "home-pool",
                        "--expose-sinks", "Desk Speakers,HDMI Monitor",
                        "--output", "capture-json",
                        "--expect", "10",
                        "--timeout", "10",
                    ],
                    cwd=str(REPO_ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    wait_for_receiver_ready(recv_proc, "Rust recv", timeout=10.0)
                    send_res = run_cmd(
                        [
                            str(rust_bin),
                            "send",
                            "--profile", "lan",
                            "--peer-ip", "127.0.0.1",
                            "--port", str(port),
                            "--key-file", str(psk_path),
                            "--pool-domain", "home-pool",
                            "--sink-slot", "1",
                            "--source", "test-tone",
                            "--packets", "10",
                            "--pace-ms", "8",
                        ],
                        timeout=10,
                    )
                    if send_res.returncode != 0:
                        raise AssertionError(f"Rust send failed: {send_res.stderr.strip()}")

                    r_out, r_err = recv_proc.communicate(timeout=12)
                    if recv_proc.returncode != 0:
                        raise AssertionError(f"Rust recv failed ({recv_proc.returncode}): {r_err.strip()}")
                    recv_rep = parse_json_stdout(r_out, "Rust recv")
                    recv_sha = assert_hex64(recv_rep.get("sha256_pcm"), "Rust recv")

                    if recv_rep.get("accepted") != 10:
                        raise AssertionError(f"accepted={recv_rep.get('accepted')}, expected 10")
                    if recv_rep.get("rejected") != 0:
                        raise AssertionError(f"rejected={recv_rep.get('rejected')}, expected 0")
                    if recv_rep.get("frames") != 2560:
                        raise AssertionError(f"frames={recv_rep.get('frames')}, expected 2560")

                    rust_baseline_sha256 = recv_sha
                    return f"slot=1, pool=home-pool, accepted=10, rejected=0, frames=2560, sha256={recv_sha[:12]}..."
                finally:
                    if recv_proc.poll() is None:
                        recv_proc.terminate()
                        recv_proc.wait(timeout=3)

            run_case(
                "2. Live UDP Interop",
                "Rust -> Rust AB01 AEAD UDP (slot=1, pool=home-pool, Linux)",
                test_rust_to_rust_udp,
            )

        # ------------------------------------------------------------------
        # 4. Live Authenticated LIST_SINKS & Unauthenticated Silent-Drop Oracle
        # ------------------------------------------------------------------
        def test_list_sinks_and_silent_drop_oracle() -> str:
            port = alloc_udp_port()
            pool_cfg = tmp_dir / "sinks_pool.toml"

            init_res = run_cmd(
                [
                    str(rust_bin),
                    "pool", "init",
                    "--output", str(pool_cfg),
                    "--name", "TestNode",
                    "--profile", "lan",
                    "--listen-ip", "127.0.0.1",
                    "--listen-port", str(port),
                ]
            )
            if init_res.returncode != 0:
                raise AssertionError(f"pool init failed: {init_res.stderr.strip()}")

            add_res = run_cmd(
                [
                    str(rust_bin),
                    "pool", "add",
                    "--config", str(pool_cfg),
                    "--id", "desk-rx",
                    "--name", "Desk Receiver",
                    "--profile", "lan",
                    "--host", "127.0.0.1",
                    "--port", str(port),
                    "--key-file", str(psk_path),
                ]
            )
            if add_res.returncode != 0:
                raise AssertionError(f"pool add failed: {add_res.stderr.strip()}")

            recv_proc = subprocess.Popen(
                [
                    str(rust_bin),
                    "recv",
                    "--profile", "lan",
                    "--bind-ip", "127.0.0.1",
                    "--port", str(port),
                    "--key-file", str(psk_path),
                    "--expose-sinks", "Desk Speakers,HDMI Monitor",
                    "--output", "capture-json",
                    "--expect", "100",
                    "--timeout", "15",
                ],
                cwd=str(REPO_ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                wait_for_receiver_ready(recv_proc, "LIST_SINKS receiver", timeout=10.0)

                checked_clients: list[str] = []

                # 4a) Authenticated Rust CLI query (`audiobridge sinks --config <pool.toml> --peer desk-rx --json`)
                rust_q = run_cmd(
                    [
                        str(rust_bin),
                        "sinks",
                        "--config", str(pool_cfg),
                        "--peer", "desk-rx",
                        "--timeout-ms", "2000",
                        "--json",
                    ],
                    timeout=10,
                )
                if rust_q.returncode != 0:
                    raise AssertionError(f"Rust `sinks --peer` failed: {rust_q.stderr.strip()}")
                rust_sinks = parse_json_array_stdout(rust_q.stdout, "Rust sinks --peer")
                assert_exposed_sinks_match(rust_sinks, "Rust sinks --peer")
                checked_clients.append("Rust CLI")

                # 4b) Authenticated Swift+FFI query (`AudioBridgeInterop query-sinks`) on macOS
                if swift_bin is not None:
                    swift_q = run_cmd(
                        [
                            str(swift_bin),
                            "query-sinks",
                            "--host", "127.0.0.1",
                            "--port", str(port),
                            "--key-file", str(psk_path),
                            "--timeout-ms", "2000",
                        ],
                        timeout=10,
                    )
                    if swift_q.returncode != 0:
                        raise AssertionError(f"Swift query-sinks failed: {swift_q.stderr.strip()}")
                    swift_sinks = parse_json_array_stdout(swift_q.stdout, "Swift query-sinks")
                    assert_exposed_sinks_match(swift_sinks, "Swift query-sinks")
                    checked_clients.append("Swift+FFI")

                # 4c) Unauthenticated forged ListSinksReq (64 B, packet_type=4) -> MUST receive ZERO bytes in 250ms
                probe_sock.bind(("127.0.0.1", 0))
                probe_sock.setblocking(False)
                forged = build_forged_list_sinks_req()
                probe_sock.sendto(forged, ("127.0.0.1", port))
                readable, _, _ = select.select([probe_sock], [], [], 0.25)
                if readable:
                    replied, _src = probe_sock.recvfrom(4096)
                    raise AssertionError(
                        f"unauthenticated LIST_SINKS oracle leak: receiver replied {len(replied)} bytes!"
                    )

                return f"clients={'+'.join(checked_clients)}, sinks=[1:Desk Speakers, 2:HDMI Monitor], unauth_reply=0 B"
            finally:
                probe_sock.close()
                if recv_proc.poll() is None:
                    recv_proc.terminate()
                    try:
                        recv_proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        recv_proc.kill()

        run_case(
            "4. Multi-Sink LIST_SINKS",
            "Authenticated LIST_SINKS + unauthenticated silent-drop oracle",
            test_list_sinks_and_silent_drop_oracle,
        )

        # ------------------------------------------------------------------
        # 5. Live 35-Attack Adversarial MITM Relay
        # ------------------------------------------------------------------
        def test_mitm_against_rust_receiver() -> str:
            if swift_bin is not None:
                if swift_baseline_sha256 is None:
                    raise AssertionError("Swift+FFI -> Rust baseline did not establish sha256_pcm")
                baseline = swift_baseline_sha256
                sender_factory = lambda relay_port: [
                    str(swift_bin),
                    "send-udp",
                    "--host", "127.0.0.1",
                    "--port", str(relay_port),
                    "--key-file", str(psk_path),
                    "--sink-slot", "2",
                    "--packets", "10",
                ]
            else:
                if rust_baseline_sha256 is None:
                    raise AssertionError("Rust -> Rust baseline did not establish sha256_pcm")
                baseline = rust_baseline_sha256
                sender_factory = lambda relay_port: [
                    str(rust_bin),
                    "send",
                    "--profile", "lan",
                    "--peer-ip", "127.0.0.1",
                    "--port", str(relay_port),
                    "--key-file", str(psk_path),
                    "--sink-slot", "2",
                    "--source", "test-tone",
                    "--packets", "10",
                    "--pace-ms", "8",
                ]

            return run_mitm_attack_against_receiver(
                receiver_label="Rust receiver",
                receiver_cmd_factory=lambda recv_port: [
                    str(rust_bin),
                    "recv",
                    "--profile", "lan",
                    "--bind-ip", "127.0.0.1",
                    "--port", str(recv_port),
                    "--key-file", str(psk_path),
                    "--expose-sinks", "Desk Speakers,HDMI Monitor",
                    "--output", "capture-json",
                    "--expect", "10",
                    "--timeout", "15",
                ],
                sender_cmd_factory=sender_factory,
                expected_genuine=10,
                expected_frames=2560,
                expected_sha256=baseline,
            )

        run_case(
            "5. Adversarial MITM",
            "Live 35-attack MITM vs Rust receiver (sink_slot AAD + zero reflection)",
            test_mitm_against_rust_receiver,
        )

        if swift_bin is not None:
            def test_mitm_against_swift_receiver() -> str:
                if rust_baseline_sha256 is None:
                    raise AssertionError("Rust -> Swift+FFI baseline did not establish sha256_pcm")
                return run_mitm_attack_against_receiver(
                    receiver_label="Swift+FFI receiver",
                    receiver_cmd_factory=lambda recv_port: [
                        str(swift_bin),
                        "recv-udp",
                        "--bind", "127.0.0.1",
                        "--port", str(recv_port),
                        "--key-file", str(psk_path),
                        "--pool-domain", "home-pool",
                        "--expose-sinks", "Desk Speakers,HDMI Monitor",
                        "--expect", "10",
                        "--timeout", "15",
                    ],
                    sender_cmd_factory=lambda relay_port: [
                        str(rust_bin),
                        "send",
                        "--profile", "lan",
                        "--peer-ip", "127.0.0.1",
                        "--port", str(relay_port),
                        "--key-file", str(psk_path),
                        "--pool-domain", "home-pool",
                        "--sink-slot", "1",
                        "--source", "test-tone",
                        "--packets", "10",
                        "--pace-ms", "8",
                    ],
                    expected_genuine=10,
                    expected_frames=2560,
                    expected_sha256=rust_baseline_sha256,
                )

            run_case(
                "5. Adversarial MITM",
                "Live 35-attack MITM vs Swift+FFI receiver (sink_slot AAD + zero reflection)",
                test_mitm_against_swift_receiver,
            )

        # ------------------------------------------------------------------
        # 6. CLI, Pool, Daemon & Hardening Regression Checks
        # ------------------------------------------------------------------
        def test_keygen_0600_no_leak() -> str:
            gen_key = tmp_dir / "keygen_check.key"
            res = run_cmd([str(rust_bin), "keygen", "--output", str(gen_key)])
            if res.returncode != 0:
                raise AssertionError(f"keygen failed: {res.stderr.strip()}")
            mode = stat.S_IMODE(os.stat(gen_key).st_mode)
            if mode != 0o600:
                raise AssertionError(f"expected mode 0o600, got 0o{mode:04o}")
            secret = gen_key.read_text(encoding="utf-8").strip()
            if len(secret) != 43:
                raise AssertionError(f"expected 43-char base64url PSK, got len={len(secret)}")
            combined = res.stdout + "\n" + res.stderr
            if secret in combined or secret[:12] in combined:
                raise AssertionError("keygen leaked secret key material to stdout/stderr!")
            return "mode=0600, len=43, zero key bytes printed"

        run_case("6. CLI & Hardening", "keygen writes 0600 & prints zero key bytes", test_keygen_0600_no_leak)

        bad_key = tmp_dir / "insecure_0644.key"
        bad_key.write_text(psk_path.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(bad_key, 0o644)

        def test_rust_rejects_0644_keyfile() -> str:
            port = alloc_udp_port()
            res = run_cmd(
                [
                    str(rust_bin),
                    "recv",
                    "--profile", "lan",
                    "--bind-ip", "127.0.0.1",
                    "--port", str(port),
                    "--key-file", str(bad_key),
                    "--output", "capture-json",
                    "--expect", "1",
                    "--timeout", "2",
                ],
                timeout=5,
            )
            if res.returncode == 0:
                raise AssertionError("Rust recv unexpectedly accepted 0644 keyfile")
            return f"rejected with exit={res.returncode}"

        run_case("6. CLI & Hardening", "Rust recv rejects 0644 keyfile", test_rust_rejects_0644_keyfile)

        if swift_bin is not None:
            def test_swift_rejects_0644_keyfile() -> str:
                port = alloc_udp_port()
                res = run_cmd(
                    [
                        str(swift_bin),
                        "recv-udp",
                        "--bind", "127.0.0.1",
                        "--port", str(port),
                        "--key-file", str(bad_key),
                        "--expect", "1",
                        "--timeout", "2",
                    ],
                    timeout=5,
                )
                if res.returncode == 0:
                    raise AssertionError("Swift+FFI recv-udp unexpectedly accepted 0644 keyfile")
                return f"rejected with exit={res.returncode}"

            run_case("6. CLI & Hardening", "Swift+FFI recv-udp rejects 0644 keyfile", test_swift_rejects_0644_keyfile)

        def test_init_rejects_lan_vban() -> str:
            out_cfg = tmp_dir / "lan_vban.toml"
            res = run_cmd(
                [
                    str(rust_bin),
                    "init",
                    "--output", str(out_cfg),
                    "--role", "receiver",
                    "--profile", "lan",
                    "--wire-format", "vban",
                    "--bind-ip", "192.168.1.50",
                ]
            )
            if res.returncode == 0 or out_cfg.exists():
                raise AssertionError("init unexpectedly allowed plaintext VBAN on lan profile")
            return f"rejected with exit={res.returncode}"

        run_case("6. CLI & Hardening", "init rejects --profile lan --wire-format vban", test_init_rejects_lan_vban)

        def test_init_rejects_non_cgnat_tailscale() -> str:
            out_cfg = tmp_dir / "ts_bad.toml"
            res = run_cmd(
                [
                    str(rust_bin),
                    "init",
                    "--output", str(out_cfg),
                    "--role", "receiver",
                    "--profile", "tailscale-vban",
                    "--bind-ip", "192.168.1.5",
                    "--peer-ip", "192.168.1.6",
                ]
            )
            if res.returncode == 0 or out_cfg.exists():
                raise AssertionError("init unexpectedly allowed non-Tailscale IPs on tailscale-vban")
            return f"rejected with exit={res.returncode}"

        run_case(
            "6. CLI & Hardening",
            "init rejects non-CGNAT IPs on tailscale-vban",
            test_init_rejects_non_cgnat_tailscale,
        )

        def test_pipewire_config_rejects_injection() -> str:
            res1 = run_cmd(
                [
                    str(rust_bin),
                    "pipewire-config",
                    "--mode", "loopback",
                    "--stream-name", "foo\nbar",
                ]
            )
            if res1.returncode == 0:
                raise AssertionError("pipewire-config accepted newline injection in --stream-name")

            res2 = run_cmd(
                [
                    str(rust_bin),
                    "pipewire-config",
                    "--mode", "loopback",
                    "--target-sink", 'alsa" ; { }',
                ]
            )
            if res2.returncode == 0:
                raise AssertionError("pipewire-config accepted syntax injection in --target-sink")
            return f"rejected newline (exit={res1.returncode}) & braces/quotes (exit={res2.returncode})"

        run_case(
            "6. CLI & Hardening",
            "pipewire-config rejects newline & syntax injection",
            test_pipewire_config_rejects_injection,
        )

        def test_linux_installers_dry_run_and_validation() -> str:
            recv_sh = str(REPO_ROOT / "linux" / "install-receiver.sh")
            send_sh = str(REPO_ROOT / "linux" / "install-sender.sh")

            good_cmds = [
                [
                    "bash", recv_sh,
                    "--profile", "lan",
                    "--bind-ip", "192.168.1.50",
                    "--peer-ip", "192.168.1.42",
                    "--sink", "alsa_output.usb",
                    "--expose-sinks", "alsa_output.usb,alsa_output.hdmi",
                    "--contention-policy", "mix",
                    "--dry-run",
                ],
                [
                    "bash", recv_sh,
                    "--profile", "tailscale-vban",
                    "--bind-ip", "100.64.0.10",
                    "--peer-ip", "100.64.0.20",
                    "--sink", "alsa_output.usb",
                    "--dry-run",
                ],
                [
                    "bash", send_sh,
                    "--profile", "tailscale-e2e",
                    "--bind-ip", "100.64.0.10",
                    "--peer-ip", "100.64.0.20",
                    "--expose-sinks", "*",
                    "--contention-policy", "reject-busy",
                    "--dry-run",
                ],
            ]
            for cmd in good_cmds:
                r = run_cmd(cmd)
                if r.returncode != 0:
                    raise AssertionError(f"valid dry-run failed ({r.returncode}): {cmd} -> {r.stderr.strip()}")

            bad_cmds = [
                [
                    "bash", recv_sh,
                    "--profile", "tailscale-vban",
                    "--bind-ip", "192.168.1.50",
                    "--peer-ip", "100.64.0.20",
                    "--sink", "alsa_output.usb",
                    "--dry-run",
                ],
                [
                    "bash", send_sh,
                    "--profile", "tailscale-e2e",
                    "--peer-ip", "192.168.1.42",
                    "--dry-run",
                ],
                [
                    "bash", recv_sh,
                    "--profile", "lan",
                    "--bind-ip", "192.168.1.50",
                    "--sink", 'alsa" ; { }',
                    "--dry-run",
                ],
                [
                    "bash", send_sh,
                    "--profile", "lan",
                    "--peer-ip", "192.168.1.42",
                    "--sink", "bad;sink",
                    "--dry-run",
                ],
                [
                    "bash", recv_sh,
                    "--profile", "lan",
                    "--bind-ip", "192.168.1.50",
                    "--sink", "alsa_output.usb",
                    "--expose-sinks", 'bad"sink',
                    "--dry-run",
                ],
                [
                    "bash", recv_sh,
                    "--profile", "lan",
                    "--bind-ip", "192.168.1.50",
                    "--sink", "alsa_output.usb",
                    "--contention-policy", "invalid",
                    "--dry-run",
                ],
            ]
            for cmd in bad_cmds:
                r = run_cmd(cmd)
                if r.returncode == 0:
                    raise AssertionError(f"malicious/invalid installer args unexpectedly succeeded: {cmd}")

            return f"{len(good_cmds)} valid dry-runs passed, {len(bad_cmds)} invalid/injection cases rejected"

        run_case(
            "6. CLI & Hardening",
            "linux/install-{receiver,sender}.sh dry-run & validation",
            test_linux_installers_dry_run_and_validation,
        )

        def test_macos_installer_dry_run_and_validation() -> str:
            install_sh = str(REPO_ROOT / "macos" / "install-app.sh")

            r_default = run_cmd(["bash", install_sh, "--dry-run"])
            if r_default.returncode != 0:
                raise AssertionError(f"default dry-run failed ({r_default.returncode}): {r_default.stderr.strip()}")
            for expected_tok in ("com.audiobridge.app", "--auto-send", "--auto-receive", "KeepAlive", "RunAtLoad"):
                if expected_tok not in r_default.stdout:
                    raise AssertionError(f"default dry-run output missing {expected_tok!r}")

            r_no_auto = run_cmd([
                "bash", install_sh,
                "--install-dir", str(tmp_dir / "Apps"),
                "--bin-dir", str(tmp_dir / "bin"),
                "--plist-path", str(tmp_dir / "com.audiobridge.app.plist"),
                "--no-auto-send",
                "--no-auto-receive",
                "--skip-build",
                "--dry-run",
            ])
            if r_no_auto.returncode != 0:
                raise AssertionError(f"no-auto dry-run failed ({r_no_auto.returncode}): {r_no_auto.stderr.strip()}")
            if "--auto-send" in r_no_auto.stdout or "--auto-receive" in r_no_auto.stdout:
                raise AssertionError("--no-auto-send/--no-auto-receive still appeared in plist dry-run")

            good_cmds = [
                ["bash", install_sh, "--no-launchagent", "--dry-run"],
                ["bash", install_sh, "--uninstall", "--dry-run"],
            ]
            for cmd in good_cmds:
                r = run_cmd(cmd)
                if r.returncode != 0:
                    raise AssertionError(f"valid dry-run failed ({r.returncode}): {cmd} -> {r.stderr.strip()}")

            bad_cmds = [
                ["bash", install_sh, "--install-dir", "/tmp/<xml>bad", "--dry-run"],
                ["bash", install_sh, "--bin-dir", "/tmp/bin;id", "--dry-run"],
                ["bash", install_sh, "--plist-path", "/tmp/a\n/tmp/b.plist", "--dry-run"],
                ["bash", install_sh, "--install-dir", "/tmp/../etc", "--dry-run"],
                ["bash", install_sh, "--plist-path", "/tmp/$(id).plist", "--dry-run"],
                ["bash", install_sh, "--plist-path", "/tmp/dir/", "--dry-run"],
            ]
            for cmd in bad_cmds:
                r = run_cmd(cmd)
                if r.returncode == 0:
                    raise AssertionError(f"malicious/invalid macos/install-app.sh args unexpectedly succeeded: {cmd}")

            return f"{2 + len(good_cmds)} valid dry-runs passed, {len(bad_cmds)} invalid/injection cases rejected"

        run_case(
            "6. CLI & Hardening",
            "macos/install-app.sh dry-run & validation",
            test_macos_installer_dry_run_and_validation,
        )

        def test_pair_peers_dry_run_pairing_and_validation() -> str:
            pair_sh = str(REPO_ROOT / "scripts" / "pair-peers.sh")

            good_dry_runs = [
                [
                    "bash", pair_sh,
                    "--profile", "tailscale-e2e",
                    "--local-id", "mac-host",
                    "--local-name", "Mac Host",
                    "--local-ip", "100.64.0.20",
                    "--peer-id", "linux-host",
                    "--peer-name", "Linux Host",
                    "--peer-ip", "100.64.0.10",
                    "--expose-sinks", "*",
                    "--dry-run",
                ],
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host",
                    "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host",
                    "--peer-ip", "192.168.1.50",
                    "--ssh-target", "alice@192.168.1.50",
                    "--configure-remote",
                    "--dry-run",
                ],
            ]
            for cmd in good_dry_runs:
                r = run_cmd(cmd)
                if r.returncode != 0:
                    raise AssertionError(f"valid pair-peers dry-run failed ({r.returncode}): {cmd} -> {r.stderr.strip()}")
                if "audiobridge ping" not in r.stdout or "audiobridge sinks" not in r.stdout:
                    raise AssertionError(f"pair-peers dry-run missing verification commands: {cmd}")

            # Local execution test into tmp_dir: verify 0600 key & pool.toml and zero key leak
            pair_cfg = tmp_dir / "pair_pool.toml"
            pair_key = tmp_dir / "pair_keys" / "linux-host.key"
            r_exec = run_cmd([
                "bash", pair_sh,
                "--profile", "tailscale-e2e",
                "--local-id", "mac-host",
                "--local-name", "Mac Host",
                "--local-ip", "100.64.0.20",
                "--peer-id", "linux-host",
                "--peer-name", "Linux Host",
                "--peer-ip", "100.64.0.10",
                "--config", str(pair_cfg),
                "--key-file", str(pair_key),
                "--audiobridge-bin", str(rust_bin),
            ])
            if r_exec.returncode != 0:
                raise AssertionError(f"pair-peers local run failed ({r_exec.returncode}): {r_exec.stderr.strip()}")
            if not pair_key.is_file() or not pair_cfg.is_file():
                raise AssertionError("pair-peers did not create expected key file and pool.toml")
            if stat.S_IMODE(os.stat(pair_key).st_mode) != 0o600:
                raise AssertionError(f"pair-peers key mode != 0600: {oct(stat.S_IMODE(os.stat(pair_key).st_mode))}")
            if stat.S_IMODE(os.stat(pair_cfg).st_mode) != 0o600:
                raise AssertionError(f"pair-peers config mode != 0600: {oct(stat.S_IMODE(os.stat(pair_cfg).st_mode))}")
            secret = pair_key.read_text(encoding="utf-8").strip()
            combined = r_exec.stdout + "\n" + r_exec.stderr
            if secret in combined or secret[:12] in combined:
                raise AssertionError("pair-peers leaked secret key material to stdout/stderr!")

            bad_cmds = [
                # Non-CGNAT IP on tailscale-e2e
                [
                    "bash", pair_sh,
                    "--profile", "tailscale-e2e",
                    "--local-id", "mac-host", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host", "--peer-ip", "100.64.0.10",
                    "--dry-run",
                ],
                # Wildcard 0.0.0.0 on lan
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-ip", "0.0.0.0",
                    "--peer-id", "linux-host", "--peer-ip", "192.168.1.50",
                    "--dry-run",
                ],
                # Unsupported profile
                [
                    "bash", pair_sh,
                    "--profile", "tailscale-vban",
                    "--local-id", "mac-host", "--local-ip", "100.64.0.20",
                    "--peer-id", "linux-host", "--peer-ip", "100.64.0.10",
                    "--dry-run",
                ],
                # Shell metacharacter in peer-id
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux;id", "--peer-ip", "192.168.1.50",
                    "--dry-run",
                ],
                # Newline injection in local-name
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-name", "Mac\nHost", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host", "--peer-ip", "192.168.1.50",
                    "--dry-run",
                ],
                # TOML quote injection in peer-name
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host", "--peer-name", 'Linux"Host', "--peer-ip", "192.168.1.50",
                    "--dry-run",
                ],
                # SSH option injection in --ssh-target
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host", "--peer-ip", "192.168.1.50",
                    "--ssh-target", "-oProxyCommand=id@192.168.1.50",
                    "--dry-run",
                ],
                # --configure-remote without --ssh-target
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host", "--peer-ip", "192.168.1.50",
                    "--configure-remote",
                    "--dry-run",
                ],
                # Shell metacharacter in --config
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host", "--peer-ip", "192.168.1.50",
                    "--config", "/tmp/pool.toml;id",
                    "--dry-run",
                ],
                # Invalid --expose-sinks
                [
                    "bash", pair_sh,
                    "--profile", "lan",
                    "--local-id", "mac-host", "--local-ip", "192.168.1.42",
                    "--peer-id", "linux-host", "--peer-ip", "192.168.1.50",
                    "--expose-sinks", 'bad"sink',
                    "--dry-run",
                ],
            ]
            for cmd in bad_cmds:
                r = run_cmd(cmd)
                if r.returncode == 0:
                    raise AssertionError(f"malicious/invalid pair-peers.sh args unexpectedly succeeded: {cmd}")

            return f"{len(good_dry_runs)} dry-runs + 1 live 0600 pairing passed, {len(bad_cmds)} invalid/injection cases rejected"

        run_case(
            "6. CLI & Hardening",
            "scripts/pair-peers.sh dry-run, 0600 pairing & validation",
            test_pair_peers_dry_run_pairing_and_validation,
        )

    # ------------------------------------------------------------------
    # Summary Table
    # ------------------------------------------------------------------
    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed

    col_g = max(len("Group"), max(len(r.group) for r in results))
    col_n = max(len("Test Case"), max(len(r.name) for r in results))
    sep = f"+-{'-' * col_g}-+-{'-' * col_n}-+--------+------------------------------------------------------+"
    print(sep)
    print(f"| {'Group':<{col_g}} | {'Test Case':<{col_n}} | Status | Details")
    print(sep)
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        print(f"| {r.group:<{col_g}} | {r.name:<{col_n}} | {status:<6} | {r.detail}")
    print(sep)
    print(f"Summary: {passed}/{len(results)} passed, {failed} failed.")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
