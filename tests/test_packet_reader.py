"""Tests for packet_capture/packet_reader.py.

All packets are built in memory with Scapy and written to a temporary .pcap,
so no external capture file is needed. These are synthetic TEST packets, not
demo traffic.
"""

import pytest
from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    IPv6,
    Raw,
    wrpcap,
)

from packet_capture.packet_reader import (
    PACKET_FIELDS,
    packet_to_record,
    read_pcap,
    read_pcap_df,
)


def _roundtrip(pkt, tmp_path):
    """Write one packet to a pcap and read it back (so it is dissected from bytes)."""
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [pkt])
    records = read_pcap(path)
    assert len(records) == 1
    return records[0]


def test_tcp_syn(tmp_path):
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=51000, dport=80, flags="S")
    pkt.time = 100.5
    rec = _roundtrip(pkt, tmp_path)

    assert list(rec.keys()) == PACKET_FIELDS
    assert rec["timestamp"] == pytest.approx(100.5)
    assert rec["src_ip"] == "10.0.0.1"
    assert rec["dst_ip"] == "10.0.0.2"
    assert rec["protocol"] == "TCP"
    assert rec["src_port"] == 51000
    assert rec["dst_port"] == 80
    assert rec["tcp_flags"] == "S"
    assert rec["dns_query"] is None
    assert rec["length"] == len(pkt)
    assert rec["payload_length"] == 0


def test_tcp_syn_ack_flags(tmp_path):
    pkt = Ether() / IP() / TCP(sport=80, dport=51000, flags="SA")
    assert _roundtrip(pkt, tmp_path)["tcp_flags"] == "SA"


def test_udp_dns_query(tmp_path):
    pkt = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=40000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    rec = _roundtrip(pkt, tmp_path)

    assert rec["protocol"] == "UDP"
    assert rec["dst_port"] == 53
    assert rec["tcp_flags"] is None
    assert rec["dns_query"] == "example.com"
    assert rec["dns_is_response"] is False


def test_udp_dns_response(tmp_path):
    pkt = (
        Ether()
        / IP(src="8.8.8.8", dst="192.168.1.10")
        / UDP(sport=53, dport=40000)
        / DNS(qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34"))
    )
    rec = _roundtrip(pkt, tmp_path)

    assert rec["dns_query"] == "example.com"
    assert rec["dns_is_response"] is True


def test_udp_non_dns_has_no_dns_fields(tmp_path):
    pkt = Ether() / IP() / UDP(sport=5000, dport=6000) / Raw(b"hello")
    rec = _roundtrip(pkt, tmp_path)

    assert rec["protocol"] == "UDP"
    assert rec["payload_length"] == 5
    assert rec["dns_query"] is None
    assert rec["dns_is_response"] is None


def test_icmp_echo_has_no_ports_or_flags(tmp_path):
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
    rec = _roundtrip(pkt, tmp_path)

    assert rec["protocol"] == "ICMP"
    assert rec["src_ip"] == "10.0.0.1"
    assert rec["src_port"] is None
    assert rec["dst_port"] is None
    assert rec["tcp_flags"] is None


def test_icmp_error_does_not_report_quoted_ports(tmp_path):
    """ICMP 'port unreachable' quotes the original UDP header. Its ports must
    NOT be reported as this packet's ports."""
    pkt = (
        Ether()
        / IP(src="10.0.0.2", dst="10.0.0.1")
        / ICMP(type=3, code=3)
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / UDP(sport=1234, dport=9999)
    )
    rec = _roundtrip(pkt, tmp_path)

    assert rec["protocol"] == "ICMP"
    assert rec["src_ip"] == "10.0.0.2"  # outer header, not the quoted one
    assert rec["src_port"] is None
    assert rec["dst_port"] is None


def test_arp_is_other_with_no_ip(tmp_path):
    pkt = Ether() / ARP()
    rec = _roundtrip(pkt, tmp_path)

    assert rec["protocol"] == "OTHER"
    assert rec["src_ip"] is None
    assert rec["dst_ip"] is None
    assert rec["src_port"] is None


def test_ipv6_tcp(tmp_path):
    pkt = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=1000, dport=443, flags="S")
    rec = _roundtrip(pkt, tmp_path)

    assert rec["protocol"] == "TCP"
    assert rec["src_ip"] == "2001:db8::1"
    assert rec["dst_port"] == 443


def test_unknown_payload_is_other(tmp_path):
    pkt = Ether() / Raw(b"not a known protocol")
    rec = _roundtrip(pkt, tmp_path)
    assert rec["protocol"] == "OTHER"


def test_packet_to_record_directly():
    pkt = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1, dport=2, flags="FA")
    rec = packet_to_record(pkt)
    assert rec["tcp_flags"] == "FA"
    assert rec["protocol"] == "TCP"


def test_read_pcap_keeps_order_and_count(tmp_path):
    pkts = []
    for i in range(5):
        p = Ether() / IP() / TCP(sport=1000 + i, dport=80, flags="S")
        p.time = 10.0 + i
        pkts.append(p)
    path = tmp_path / "many.pcap"
    wrpcap(str(path), pkts)

    records = read_pcap(path)
    assert [r["src_port"] for r in records] == [1000, 1001, 1002, 1003, 1004]
    assert [r["timestamp"] for r in records] == pytest.approx([10.0, 11.0, 12.0, 13.0, 14.0])


def test_max_packets_limit(tmp_path):
    path = tmp_path / "many.pcap"
    wrpcap(str(path), [Ether() / IP() / TCP() for _ in range(10)])
    assert len(read_pcap(path, max_packets=3)) == 3


def test_empty_capture_returns_empty_list_and_dataframe(tmp_path):
    path = tmp_path / "empty.pcap"
    wrpcap(str(path), [])

    assert read_pcap(path) == []
    df = read_pcap_df(path)
    assert len(df) == 0
    assert list(df.columns) == PACKET_FIELDS


def test_dataframe_columns_and_nullable_ports(tmp_path):
    path = tmp_path / "mix.pcap"
    wrpcap(str(path), [Ether() / IP() / TCP(sport=1, dport=2), Ether() / IP() / ICMP()])

    df = read_pcap_df(path)
    assert list(df.columns) == PACKET_FIELDS
    assert df["src_port"].isna().tolist() == [False, True]
    assert df["protocol"].tolist() == ["TCP", "ICMP"]


def test_missing_file_raises_filenotfound(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_pcap(tmp_path / "does_not_exist.pcap")


def test_non_capture_file_raises_valueerror(tmp_path):
    bad = tmp_path / "notes.pcap"
    bad.write_text("this is not a packet capture")
    with pytest.raises(ValueError):
        read_pcap(bad)