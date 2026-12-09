"""Tests for Scapy-based limited TLS PCAP analyzer."""

from __future__ import annotations

from pathlib import Path

from assessment.pcap_analyzer import analyze_pcap_file


SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_data"


def test_parse_complete_synthetic_capture_with_tcp_reassembly():
    res = analyze_pcap_file(SAMPLE_DIR / "sample_tls13_classical.pcap")
    assert res.parse_status == "Parsed"
    assert res.packet_count == 3
    assert res.tcp_stream_count == 2
    assert len(res.client_hellos) == 1
    assert len(res.server_hellos) == 1

    ch = res.client_hellos[0]
    assert ch["sni"] == "lab-demo.example.internal"
    assert "X25519MLKEM768" in ch["supported_groups"]
    assert ch["hybrid_offered"] is True

    sh = res.server_hellos[0]
    assert sh["negotiated_version"] == "TLS 1.3"
    assert sh["selected_cipher"] == "TLS_AES_256_GCM_SHA384"
    assert sh["selected_key_exchange_group"] == "x25519"
    assert sh["hybrid_negotiated"] is False
    assert sh["post_server_hello_messages"] == "Unknown / Not visible in capture"


def test_parse_incomplete_synthetic_capture():
    res = analyze_pcap_file(SAMPLE_DIR / "sample_incomplete_capture.pcap")
    assert res.parse_status == "Partial / Incomplete"
    assert len(res.client_hellos) == 1
    assert len(res.server_hellos) == 0
    assert "no matching ServerHello" in res.completeness_notes


def test_malformed_pcap_handled_safely(tmp_path: Path):
    bad_file = tmp_path / "corrupt.pcap"
    bad_file.write_bytes(b"NOT_A_VALID_PCAP_HEADER_1234567890")
    res = analyze_pcap_file(bad_file)
    assert res.parse_status == "Malformed / Error"
    assert res.error_message is not None
