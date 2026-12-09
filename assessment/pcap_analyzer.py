"""Limited Scapy-based TLS PCAP/PCAPNG analyzer with TCP stream reassembly and honest completeness reporting."""

from __future__ import annotations

import logging
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from scapy.error import Scapy_Exception
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw
from scapy.utils import rdpcap

logger = logging.getLogger("quantumaudit.pcap_analyzer")

TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

NAMED_GROUPS = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}

CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
}

HELLO_RETRY_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)


@dataclass
class PcapInspectionResult:
    """Structured result of inspecting a PCAP/PCAPNG file for TLS handshake metadata."""

    parse_status: str  # "Parsed", "Partial / Incomplete", "Malformed / Error"
    packet_count: int = 0
    tcp_stream_count: int = 0
    client_hellos: list[dict[str, Any]] = field(default_factory=list)
    server_hellos: list[dict[str, Any]] = field(default_factory=list)
    completeness_notes: str = ""
    limitations: str = (
        "Passive capture inspection extracts only unencrypted TLS ClientHello and ServerHello "
        "fields visible on the wire. TLS 1.3 handshake messages after ServerHello (Certificate, "
        "CertificateVerify, EncryptedExtensions, Finished) are encrypted and therefore reported as "
        "Unknown / Not visible in capture."
    )
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _format_group(gid: int) -> str:
    return NAMED_GROUPS.get(gid, f"0x{gid:04x}")


def _format_cipher(cid: int) -> str:
    return CIPHER_SUITES.get(cid, f"0x{cid:04x}")


def _format_version(ver: int) -> str:
    return TLS_VERSIONS.get(ver, f"0x{ver:04x}")


def _parse_extensions(ext_bytes: bytes) -> dict[int, bytes]:
    extensions: dict[int, bytes] = {}
    pos = 0
    total = len(ext_bytes)
    while pos + 4 <= total:
        ext_type, ext_len = struct.unpack("!HH", ext_bytes[pos : pos + 4])
        pos += 4
        if pos + ext_len > total:
            break
        extensions[ext_type] = ext_bytes[pos : pos + ext_len]
        pos += ext_len
    return extensions


def _parse_client_hello(body: bytes, flow_label: str) -> dict[str, Any]:
    if len(body) < 38:
        return {"flow": flow_label, "status": "Truncated ClientHello"}

    legacy_ver = struct.unpack("!H", body[0:2])[0]
    pos = 34  # 2 bytes version + 32 bytes random

    sess_len = body[pos]
    pos += 1 + sess_len
    if pos + 2 > len(body):
        return {"flow": flow_label, "status": "Truncated ClientHello"}

    cs_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    if pos + cs_len > len(body):
        return {"flow": flow_label, "status": "Truncated ClientHello"}

    ciphers = [
        _format_cipher(struct.unpack("!H", body[i : i + 2])[0])
        for i in range(pos, pos + cs_len, 2)
        if i + 2 <= pos + cs_len
    ]
    pos += cs_len

    if pos >= len(body):
        return {"flow": flow_label, "status": "Truncated ClientHello"}
    comp_len = body[pos]
    pos += 1 + comp_len

    sni_hosts: list[str] = []
    supported_versions: list[str] = []
    supported_groups: list[str] = []
    key_share_groups: list[str] = []

    if pos + 2 <= len(body):
        ext_total_len = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
        ext_blob = body[pos : pos + ext_total_len]
        exts = _parse_extensions(ext_blob)

        if 0x0000 in exts and len(exts[0x0000]) >= 2:
            sni_data = exts[0x0000]
            list_len = struct.unpack("!H", sni_data[0:2])[0]
            s_pos = 2
            end = min(len(sni_data), 2 + list_len)
            while s_pos + 3 <= end:
                name_type = sni_data[s_pos]
                name_len = struct.unpack("!H", sni_data[s_pos + 1 : s_pos + 3])[0]
                s_pos += 3
                if s_pos + name_len <= end and name_type == 0:
                    sni_hosts.append(sni_data[s_pos : s_pos + name_len].decode("utf-8", errors="replace"))
                s_pos += name_len

        if 0x002B in exts and len(exts[0x002B]) >= 1:
            sv = exts[0x002B]
            sv_len = sv[0]
            for i in range(1, min(len(sv), 1 + sv_len), 2):
                if i + 2 <= len(sv):
                    supported_versions.append(_format_version(struct.unpack("!H", sv[i : i + 2])[0]))

        if 0x000A in exts and len(exts[0x000A]) >= 2:
            sg = exts[0x000A]
            sg_len = struct.unpack("!H", sg[0:2])[0]
            for i in range(2, min(len(sg), 2 + sg_len), 2):
                if i + 2 <= len(sg):
                    supported_groups.append(_format_group(struct.unpack("!H", sg[i : i + 2])[0]))

        if 0x0033 in exts and len(exts[0x0033]) >= 2:
            ks = exts[0x0033]
            ks_len = struct.unpack("!H", ks[0:2])[0]
            k_pos = 2
            end = min(len(ks), 2 + ks_len)
            while k_pos + 4 <= end:
                grp_id, key_len = struct.unpack("!HH", ks[k_pos : k_pos + 4])
                key_share_groups.append(_format_group(grp_id))
                k_pos += 4 + key_len

    return {
        "flow": flow_label,
        "legacy_version": _format_version(legacy_ver),
        "sni": sni_hosts[0] if sni_hosts else "Unknown / Not visible in capture",
        "supported_versions": supported_versions or [_format_version(legacy_ver)],
        "offered_cipher_count": len(ciphers),
        "offered_ciphers_sample": ciphers[:8],
        "supported_groups": supported_groups or ["Unknown / Not present"],
        "key_share_groups": key_share_groups or ["None / Not visible"],
        "hybrid_offered": any("MLKEM" in g or "Kyber" in g for g in supported_groups + key_share_groups),
    }


def _parse_server_hello(body: bytes, flow_label: str) -> dict[str, Any]:
    if len(body) < 38:
        return {"flow": flow_label, "status": "Truncated ServerHello"}

    legacy_ver = struct.unpack("!H", body[0:2])[0]
    random_bytes = body[2:34]
    is_hrr = random_bytes == HELLO_RETRY_RANDOM
    pos = 34

    sess_len = body[pos]
    pos += 1 + sess_len
    if pos + 3 > len(body):
        return {"flow": flow_label, "status": "Truncated ServerHello"}

    selected_cipher = _format_cipher(struct.unpack("!H", body[pos : pos + 2])[0])
    pos += 3  # 2 bytes cipher + 1 byte compression

    negotiated_version = _format_version(legacy_ver)
    selected_group = "Unknown / Not visible in capture"
    encrypted_cert_note = "Unknown / Not visible in capture"

    if pos + 2 <= len(body):
        ext_total_len = struct.unpack("!H", body[pos : pos + 2])[0]
        pos += 2
        exts = _parse_extensions(body[pos : pos + ext_total_len])

        if 0x002B in exts and len(exts[0x002B]) == 2:
            negotiated_version = _format_version(struct.unpack("!H", exts[0x002B])[0])

        if 0x0033 in exts and len(exts[0x0033]) >= 2:
            grp_id = struct.unpack("!H", exts[0x0033][0:2])[0]
            selected_group = _format_group(grp_id)

    if negotiated_version != "TLS 1.3":
        encrypted_cert_note = "Not inspected (only ClientHello/ServerHello parsed)"

    hybrid_selected = any(tag in selected_group for tag in ("MLKEM", "Kyber"))

    return {
        "flow": flow_label,
        "message_role": "HelloRetryRequest" if is_hrr else "ServerHello",
        "negotiated_version": negotiated_version,
        "selected_cipher": selected_cipher,
        "selected_key_exchange_group": selected_group,
        "hybrid_negotiated": hybrid_selected,
        "post_server_hello_messages": encrypted_cert_note,
    }


def _reassemble_tcp_stream(segments: list[tuple[int, bytes]]) -> tuple[bytes, bool]:
    """Reassemble ordered TCP segments and flag whether sequence gaps were detected."""
    if not segments:
        return b"", False

    segments_sorted = sorted(segments, key=lambda item: item[0])
    chunks: list[bytes] = []
    expected_seq: int | None = None
    gap_detected = False

    for seq, payload in segments_sorted:
        if not payload:
            continue
        if expected_seq is None:
            chunks.append(payload)
            expected_seq = seq + len(payload)
            continue

        if seq == expected_seq:
            chunks.append(payload)
            expected_seq = seq + len(payload)
        elif seq > expected_seq:
            gap_detected = True
            chunks.append(payload)
            expected_seq = seq + len(payload)
        else:
            # Handle duplicate/overlapping retransmission cleanly
            overlap = expected_seq - seq
            if overlap < len(payload):
                chunks.append(payload[overlap:])
                expected_seq = seq + len(payload)

    return b"".join(chunks), gap_detected


def _extract_tls_handshakes(stream_bytes: bytes, flow_label: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Parse TLS record layer and extract unencrypted ClientHello/ServerHello messages."""
    client_hellos: list[dict[str, Any]] = []
    server_hellos: list[dict[str, Any]] = []
    truncated = False

    handshake_buf = bytearray()
    pos = 0
    total = len(stream_bytes)

    # First check if stream looks like TLS records
    while pos + 5 <= total:
        content_type = stream_bytes[pos]
        rec_ver = struct.unpack("!H", stream_bytes[pos + 1 : pos + 3])[0]
        rec_len = struct.unpack("!H", stream_bytes[pos + 3 : pos + 5])[0]
        if content_type not in (20, 21, 22, 23) or (rec_ver >> 8) != 0x03 or rec_len > 18432:
            break
        pos += 5
        if pos + rec_len > total:
            truncated = True
            handshake_buf.extend(stream_bytes[pos:total])
            break
        if content_type == 22:  # Handshake
            handshake_buf.extend(stream_bytes[pos : pos + rec_len])
        pos += rec_len

    if pos < total and pos + 5 > total and len(handshake_buf) > 0:
        truncated = True

    hs_pos = 0
    hs_len = len(handshake_buf)
    while hs_pos + 4 <= hs_len:
        msg_type = handshake_buf[hs_pos]
        msg_len = int.from_bytes(handshake_buf[hs_pos + 1 : hs_pos + 4], "big")
        hs_pos += 4
        if hs_pos + msg_len > hs_len:
            truncated = True
            break
        msg_body = bytes(handshake_buf[hs_pos : hs_pos + msg_len])
        hs_pos += msg_len

        if msg_type == 1:
            client_hellos.append(_parse_client_hello(msg_body, flow_label))
        elif msg_type == 2:
            server_hellos.append(_parse_server_hello(msg_body, flow_label))

    return client_hellos, server_hellos, truncated


def analyze_pcap_file(file_path: str | Path) -> PcapInspectionResult:
    """Safely parse a .pcap or .pcapng file and extract visible TLS handshake metadata."""
    path = Path(file_path)
    if not path.is_file():
        return PcapInspectionResult(
            parse_status="Malformed / Error",
            error_message="Uploaded capture file was not found on disk.",
        )

    try:
        packets = rdpcap(str(path))
    except (Scapy_Exception, EOFError, OSError, ValueError, struct.error) as exc:
        logger.info("PCAP parse failure for %s: %s", path.name, exc)
        return PcapInspectionResult(
            parse_status="Malformed / Error",
            completeness_notes="Capture could not be decoded as a valid PCAP/PCAPNG file.",
            error_message=f"PCAP parser error: {exc}",
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        return PcapInspectionResult(
            parse_status="Malformed / Error",
            completeness_notes="Unexpected parser error while reading capture.",
            error_message=f"Unexpected error: {exc}",
        )

    packet_count = len(packets)
    if packet_count == 0:
        return PcapInspectionResult(
            parse_status="Partial / Incomplete",
            packet_count=0,
            tcp_stream_count=0,
            completeness_notes="Capture contains 0 packets; no TLS evidence is available.",
        )

    streams: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = {}
    for pkt in packets:
        if not pkt.haslayer(TCP):
            continue
        tcp = pkt[TCP]
        if pkt.haslayer(IP):
            src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst
        else:
            continue

        payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else bytes(tcp.payload)
        if not payload:
            continue
        key = (src_ip, int(tcp.sport), dst_ip, int(tcp.dport))
        streams.setdefault(key, []).append((int(tcp.seq), payload))

    client_hellos: list[dict[str, Any]] = []
    server_hellos: list[dict[str, Any]] = []
    incomplete_reasons: list[str] = []

    for key, segs in streams.items():
        flow_label = f"{key[0]}:{key[1]} -> {key[2]}:{key[3]}"
        stream_bytes, gap = _reassemble_tcp_stream(segs)
        if gap:
            incomplete_reasons.append(f"TCP sequence gap detected on flow {flow_label}.")
        chs, shs, trunc = _extract_tls_handshakes(stream_bytes, flow_label)
        if trunc:
            incomplete_reasons.append(f"Truncated TLS record or handshake message on flow {flow_label}.")
        client_hellos.extend(chs)
        server_hellos.extend(shs)

    if len(streams) == 0:
        return PcapInspectionResult(
            parse_status="Partial / Incomplete",
            packet_count=packet_count,
            tcp_stream_count=0,
            completeness_notes="No TCP payload streams found in capture; no TLS handshakes observed.",
        )

    if not client_hellos and not server_hellos:
        incomplete_reasons.append("No plaintext TLS ClientHello or ServerHello records detected in TCP payloads.")
    elif client_hellos and not server_hellos:
        incomplete_reasons.append(
            "ClientHello was observed, but no matching ServerHello was present in the capture; "
            "server cipher and key-exchange negotiation remain Unknown."
        )
    elif server_hellos and not client_hellos:
        incomplete_reasons.append(
            "ServerHello was observed without a preceding ClientHello; client offered groups/SNI remain Unknown."
        )

    status = "Partial / Incomplete" if incomplete_reasons else "Parsed"
    if not incomplete_reasons:
        notes = (
            f"Observed {len(client_hellos)} ClientHello and {len(server_hellos)} ServerHello message(s) "
            f"across {len(streams)} directional TCP stream(s)."
        )
    else:
        notes = " ".join(incomplete_reasons)

    return PcapInspectionResult(
        parse_status=status,
        packet_count=packet_count,
        tcp_stream_count=len(streams),
        client_hellos=client_hellos,
        server_hellos=server_hellos,
        completeness_notes=notes,
    )
