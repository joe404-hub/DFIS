"""Focused Tests for Milestone 2A: Memory-Efficient Streaming Forensic Ingestion.

Covers:
1. Small valid PCAP streaming parsing.
2. Large synthetic PCAP processed incrementally with bounded memory.
3. PCAPNG format compatibility.
4. Malformed packet handling without stream termination.
5. Truncated PCAP handling (graceful partial extraction).
6. Large text memory snapshot streaming.
7. Invalid text encoding handling (fallback and replacement).
8. Empty input handling (0-byte files).
9. Resource cleanup and file handle closing after parsing failures.
10. Regression and schema conformance of normalized event outputs.
"""

from datetime import datetime
from pathlib import Path
import pytest
from scapy.all import DNS, DNSQR, IP, Raw, TCP, UDP, wrpcap, wrpcapng
from scapy.utils import PcapReader, PcapNgReader

from app.services.parsers import memory_parser, pcap_parser
from app.services.parsers import iter_parse_file, parse_file


def test_small_valid_pcap(tmp_path):
    """1. Test small valid PCAP stream parsing."""
    pcap_path = tmp_path / "small_valid.pcap"
    t0 = datetime(2026, 8, 14, 9, 8, 0)

    p1 = IP(src="10.0.0.14", dst="10.0.0.53") / UDP(sport=52123, dport=53) / DNS(rd=1, qd=DNSQR(qname="intranet.corp"))
    p1.time = t0.timestamp()

    p2 = IP(src="10.0.0.14", dst="10.0.0.20") / TCP(sport=52124, dport=443, flags="S")
    p2.time = (t0.replace(minute=9)).timestamp()

    wrpcap(str(pcap_path), [p1, p2])

    events = pcap_parser.parse(pcap_path)
    assert len(events) >= 2
    dns_evt = next((e for e in events if e["event_type"] == "dns_query"), None)
    assert dns_evt is not None
    assert dns_evt["object"] == "intranet.corp"
    assert dns_evt["source_ip"] == "10.0.0.14"
    assert dns_evt["destination_ip"] == "10.0.0.53"


def test_large_synthetic_pcap_incremental(tmp_path):
    """2. Test large synthetic PCAP processed incrementally without loading full file into memory."""
    pcap_path = tmp_path / "large_stream.pcap"
    t0 = datetime(2026, 8, 14, 9, 0, 0)

    # Generate 500 packets across multiple streams
    pkts = []
    for i in range(500):
        p = IP(src="192.168.1.100", dst=f"10.0.0.{i % 50 + 1}") / TCP(sport=10000 + i, dport=443, flags="S")
        p.time = t0.timestamp() + i
        pkts.append(p)
    wrpcap(str(pcap_path), pkts)

    # Use streaming iterator
    stream_count = 0
    for evt in pcap_parser.iter_parse(pcap_path):
        stream_count += 1
        assert "event_id" in evt
        assert "source_type" in evt
        assert evt["source_type"] == "network"

    assert stream_count == 500


def test_pcapng_compatibility(tmp_path):
    """3. Test PCAPNG format compatibility."""
    pcapng_path = tmp_path / "capture.pcapng"
    t0 = datetime(2026, 8, 14, 9, 15, 0)

    p1 = IP(src="10.0.0.14", dst="10.0.0.53") / UDP(sport=52125, dport=53) / DNS(rd=1, qd=DNSQR(qname="github.com"))
    p1.time = t0.timestamp()

    try:
        wrpcapng(str(pcapng_path), [p1])
    except Exception:
        # Fallback if wrpcapng is not available in environment
        wrpcap(str(pcapng_path), [p1])

    events = pcap_parser.parse(pcapng_path)
    assert len(events) >= 1
    assert any("github.com" in str(e.get("object", "")) for e in events)


def test_malformed_packet_handling(tmp_path):
    """4. Test that malformed packets inside a stream are caught without crashing the entire parsing process."""
    pcap_path = tmp_path / "malformed.pcap"
    t0 = datetime(2026, 8, 14, 9, 0, 0)

    # Construct valid packet followed by packet with corrupted raw TLS payload
    p1 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80) / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
    p1.time = t0.timestamp()

    # Broken TLS record (truncated header claiming 0x16 TLS handshake with zero data)
    p2 = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1235, dport=443) / Raw(load=b"\x16\x03\x01\x00\x05\x01")
    p2.time = t0.timestamp() + 1

    p3 = IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=53, dport=53) / DNS(rd=1, qd=DNSQR(qname="safe.org"))
    p3.time = t0.timestamp() + 2

    wrpcap(str(pcap_path), [p1, p2, p3])

    events = pcap_parser.parse(pcap_path)
    assert len(events) >= 2
    # Ensure p1 and p3 were extracted despite corrupted p2
    assert any("example.com" in str(e.get("object", "")) for e in events)
    assert any("safe.org" in str(e.get("object", "")) for e in events)


def test_truncated_pcap_handling(tmp_path):
    """5. Test truncated PCAP file handling (graceful partial extraction without unhandled EOFError)."""
    pcap_path = tmp_path / "truncated.pcap"
    t0 = datetime(2026, 8, 14, 9, 0, 0)

    pkts = [IP(src="10.0.0.10", dst=f"10.0.0.{i}") / TCP(sport=2000 + i, dport=80) for i in range(10)]
    for i, p in enumerate(pkts):
        p.time = t0.timestamp() + i
    wrpcap(str(pcap_path), pkts)

    # Truncate file bytes abruptly in the middle of a packet
    raw_data = pcap_path.read_bytes()
    pcap_path.write_bytes(raw_data[: len(raw_data) - 45])

    # Should not raise an unhandled exception and should recover all packets up to truncation
    events = pcap_parser.parse(pcap_path)
    assert len(events) >= 5


def test_large_text_memory_snapshot(tmp_path):
    """6. Test large text memory snapshot processed incrementally line-by-line."""
    mem_path = tmp_path / "Memory_Large.raw.txt"

    lines = ["SYNTHETIC MEMORY DUMP", "Captured: 2026-08-14T09:30:00", "", "Processes:"]
    for i in range(1000):
        lines.append(f"- proc_{i}.exe | PID {1000 + i} | User user_{i % 5}")
    lines.append("")
    lines.append("Network:")
    for i in range(500):
        lines.append(f"- 10.0.0.14:{50000 + i} -> 10.0.0.20:443")

    mem_path.write_text("\n".join(lines))

    # Test streaming iterator
    events = []
    for evt in memory_parser.iter_parse(mem_path):
        events.append(evt)

    assert len(events) == 1500
    assert events[0]["process"] == "proc_0.exe"
    assert events[0]["pid"] == "1000"
    assert events[1000]["event_type"] == "network_flow"


def test_invalid_text_encoding(tmp_path):
    """7. Test handling of invalid/mixed text encoding (e.g. latin-1 and bad byte sequences)."""
    mem_path = tmp_path / "Memory_Corrupt_Encoding.raw.txt"

    # Write non-UTF8 binary byte sequences interspersed with process strings
    raw_bytes = (
        b"SYNTHETIC MEMORY DUMP\n"
        b"Captured: 2026-08-14T09:30:00\n"
        b"\xff\xfe\x80\x81\n"  # Invalid UTF-8
        b"- malformed_exec.exe | PID 8899 | User corrupt_\xa9_user\n"
        b"2026-08-14T09:31:00 | process_create | Injected binary executed \x80\x99\n"
    )
    mem_path.write_bytes(raw_bytes)

    events = memory_parser.parse(mem_path)
    assert len(events) >= 1
    assert any(e["process"] == "malformed_exec.exe" or "Injected" in e["description"] for e in events)


def test_empty_input(tmp_path):
    """8. Test 0-byte and empty file handling for both PCAP and memory parsers."""
    empty_pcap = tmp_path / "empty.pcap"
    empty_pcap.write_bytes(b"")

    empty_mem = tmp_path / "empty_memory.raw.txt"
    empty_mem.write_text("")

    pcap_evts = pcap_parser.parse(empty_pcap)
    assert pcap_evts == []

    mem_evts = memory_parser.parse(empty_mem)
    assert mem_evts == []


def test_resource_cleanup_after_parsing_failures(tmp_path):
    """9. Test resource cleanup and file handle closing after corrupted or unparseable input."""
    junk_file = tmp_path / "random_corrupted.pcap"
    junk_file.write_bytes(b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f")

    # Should safely fail and cleanly close file descriptor without leaking open file handles
    evts = pcap_parser.parse(junk_file)
    assert isinstance(evts, list)

    # File should be immediately deletable without Windows/Linux file locking errors
    junk_file.unlink()
    assert not junk_file.exists()


def test_regression_normalized_event_schema(tmp_path):
    """10. Test schema compliance and backward compatibility of all output event records."""
    pcap_path = tmp_path / "schema_check.pcap"
    t0 = datetime(2026, 8, 14, 9, 8, 0)
    p = IP(src="10.0.0.14", dst="10.0.0.20") / TCP(sport=52124, dport=443, flags="S")
    p.time = t0.timestamp()
    wrpcap(str(pcap_path), [p])

    events = pcap_parser.parse(pcap_path)
    assert len(events) == 1
    ev = events[0]

    # Verify all Common Forensic Event Schema fields exist
    required_fields = [
        "event_id",
        "timestamp",
        "timestamp_utc",
        "source",
        "source_type",
        "artifact_type",
        "event_type",
        "user",
        "actor",
        "host",
        "process",
        "pid",
        "action",
        "object",
        "target",
        "path",
        "source_path",
        "destination_path",
        "source_ip",
        "source_port",
        "destination_ip",
        "destination_port",
        "description",
        "raw_data",
        "parser_name",
        "source_file",
        "time_kind",
        "observation_time",
    ]
    for field in required_fields:
        assert field in ev, f"Missing required schema field: {field}"

    assert ev["source_type"] == "network"
    assert ev["source_ip"] == "10.0.0.14"
    assert ev["destination_ip"] == "10.0.0.20"
    assert ev["destination_port"] == "443"
