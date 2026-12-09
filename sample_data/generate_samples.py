"""Generate synthetic, public-safe TLS PCAP samples with no private keys or real traffic."""

from __future__ import annotations

import struct
from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap


def _build_ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(payload)) + payload


def build_synthetic_client_hello(
    sni: str = "lab-demo.example.internal",
    groups: tuple[int, ...] = (0x11EC, 0x001D, 0x0017),
) -> bytes:
    """Build a synthetic TLS ClientHello record (5-byte record header + handshake message)."""
    legacy_version = struct.pack("!H", 0x0303)
    random_bytes = b"\x11" * 32
    session_id = b"\x00"  # length 0
    ciphers = struct.pack("!HHHH", 6, 0x1302, 0x1301, 0x1303)  # len=6 + 3 suites
    compression = b"\x01\x00"

    # Extensions: SNI, supported_groups, supported_versions, key_share
    sni_host = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(sni_host)) + sni_host
    sni_ext = _build_ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    grp_body = b"".join(struct.pack("!H", g) for g in groups)
    sg_ext = _build_ext(0x000A, struct.pack("!H", len(grp_body)) + grp_body)

    sv_ext = _build_ext(0x002B, struct.pack("!BHH", 4, 0x0304, 0x0303))

    # Fake 32-byte x25519 key share public bytes
    ks_entry = struct.pack("!HH", 0x001D, 32) + (b"\xaa" * 32)
    ks_ext = _build_ext(0x0033, struct.pack("!H", len(ks_entry)) + ks_entry)

    exts = sni_ext + sg_ext + sv_ext + ks_ext
    body = (
        legacy_version
        + random_bytes
        + session_id
        + ciphers
        + compression
        + struct.pack("!H", len(exts))
        + exts
    )
    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake
    return record


def build_synthetic_server_hello(
    selected_cipher: int = 0x1302,
    selected_group: int = 0x001D,
) -> bytes:
    """Build a synthetic TLS 1.3 ServerHello + encrypted application-data placeholder record."""
    legacy_version = struct.pack("!H", 0x0303)
    random_bytes = b"\x22" * 32
    session_id = b"\x00"
    cipher = struct.pack("!H", selected_cipher)
    compression = b"\x00"

    sv_ext = _build_ext(0x002B, struct.pack("!H", 0x0304))
    ks_ext = _build_ext(0x0033, struct.pack("!HH", selected_group, 32) + (b"\xbb" * 32))
    exts = sv_ext + ks_ext

    body = legacy_version + random_bytes + session_id + cipher + compression + struct.pack("!H", len(exts)) + exts
    handshake = struct.pack("!B", 2) + len(body).to_bytes(3, "big") + body
    sh_record = struct.pack("!BHH", 22, 0x0303, len(handshake)) + handshake

    # Opaque encrypted TLS 1.3 ApplicationData record (type 23) simulating encrypted EncryptedExtensions/Cert
    enc_record = struct.pack("!BHH", 23, 0x0303, 16) + (b"\xff" * 16)
    return sh_record + enc_record


def generate_samples(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    # Sample 1: Complete ClientHello (split across 2 TCP segments!) + ServerHello (classical x25519)
    ch_bytes = build_synthetic_client_hello()
    split_at = len(ch_bytes) // 2
    part1 = ch_bytes[:split_at]
    part2 = ch_bytes[split_at:]
    sh_bytes = build_synthetic_server_hello(selected_cipher=0x1302, selected_group=0x001D)

    pkts_complete = [
        Ether() / IP(src="127.0.0.10", dst="127.0.0.20") / TCP(sport=51000, dport=443, seq=1000, flags="PA") / Raw(load=part1),
        Ether() / IP(src="127.0.0.10", dst="127.0.0.20") / TCP(sport=51000, dport=443, seq=1000 + len(part1), flags="PA") / Raw(load=part2),
        Ether() / IP(src="127.0.0.20", dst="127.0.0.10") / TCP(sport=443, dport=51000, seq=2000, flags="PA") / Raw(load=sh_bytes),
    ]
    wrpcap(str(out_dir / "sample_tls13_classical.pcap"), pkts_complete)

    # Sample 2: Incomplete capture (ClientHello only, no ServerHello)
    pkts_incomplete = [
        Ether() / IP(src="127.0.0.11", dst="127.0.0.21") / TCP(sport=52000, dport=443, seq=5000, flags="PA") / Raw(load=ch_bytes),
    ]
    wrpcap(str(out_dir / "sample_incomplete_capture.pcap"), pkts_incomplete)


if __name__ == "__main__":
    generate_samples(Path(__file__).resolve().parent)
    print("Generated synthetic PCAP samples.")
