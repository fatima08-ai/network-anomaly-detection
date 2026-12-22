import pandas as pd

from traffic_analysis.packet_parser import decode_tcp_flags, identify_protocol


def test_syn_only():
    assert decode_tcp_flags("S") == {"syn": 1, "ack": 0, "fin": 0, "rst": 0, "psh": 0, "urg": 0}


def test_syn_ack():
    flags = decode_tcp_flags("SA")
    assert flags["syn"] == 1 and flags["ack"] == 1 and flags["fin"] == 0


def test_psh_ack():
    flags = decode_tcp_flags("PA")
    assert flags["psh"] == 1 and flags["ack"] == 1 and flags["syn"] == 0


def test_fin_ack():
    flags = decode_tcp_flags("FA")
    assert flags["fin"] == 1 and flags["ack"] == 1


def test_rst():
    assert decode_tcp_flags("R")["rst"] == 1


def test_urg():
    assert decode_tcp_flags("U")["urg"] == 1


def test_missing_flags_are_all_zero():
    for empty in (None, float("nan"), ""):
        assert sum(decode_tcp_flags(empty).values()) == 0


def test_unknown_letters_are_ignored():
    flags = decode_tcp_flags("SX")
    assert flags["syn"] == 1 and sum(flags.values()) == 1


def test_identify_tcp():
    assert identify_protocol("TCP", 5000, 443) == "TCP"


def test_identify_udp():
    assert identify_protocol("UDP", 5000, 443) == "UDP"


def test_identify_icmp():
    assert identify_protocol("ICMP", None, None) == "ICMP"


def test_identify_other():
    assert identify_protocol("OTHER") == "OTHER"


def test_identify_dns_by_port():
    assert identify_protocol("UDP", 61787, 53) == "DNS"


def test_identify_dns_by_query_name():
    assert identify_protocol("UDP", 5000, 6000, "example.com") == "DNS"


def test_dns_over_tcp_is_not_labelled_dns():
    assert identify_protocol("TCP", 5000, 53) == "TCP"