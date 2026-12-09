"""Tests for strict input validation."""

from __future__ import annotations

import pytest

from core.validation import (
    ValidationError,
    validate_host,
    validate_pcap_filename,
    validate_port,
    validate_years,
)


def test_validate_host_accepts_valid_inputs():
    assert validate_host("Example.COM.") == "example.com"
    assert validate_host("127.0.0.1") == "127.0.0.1"
    assert validate_host("[::1]") == "::1"
    assert validate_host("tls-lab.internal") == "tls-lab.internal"


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "   ",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "example.com;rm -rf /",
        "host$(whoami)",
        "bad host",
        "-leadinghyphen.com",
    ],
)
def test_validate_host_rejects_invalid_inputs(bad_host: str):
    with pytest.raises(ValidationError):
        validate_host(bad_host)


def test_validate_port_bounds():
    assert validate_port("443") == 443
    assert validate_port(8443) == 8443
    for bad in ("0", "65536", "-1", "abc", ""):
        with pytest.raises(ValidationError):
            validate_port(bad)


def test_validate_years_bounds_and_finite():
    assert validate_years("5.25", "X") == 5.25
    for bad in ("-1", "101", "nan", "inf", "abc", ""):
        with pytest.raises(ValidationError):
            validate_years(bad, "X")


def test_validate_pcap_filename():
    assert validate_pcap_filename("capture.pcap") == "capture.pcap"
    assert validate_pcap_filename("/tmp/test.PCAPNG") == "test.PCAPNG"
    with pytest.raises(ValidationError):
        validate_pcap_filename("notes.txt")
    with pytest.raises(ValidationError):
        validate_pcap_filename("")
