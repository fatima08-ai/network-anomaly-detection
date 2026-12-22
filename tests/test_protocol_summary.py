import pandas as pd

from traffic_analysis.flow_extractor import build_flows
from traffic_analysis.protocol_summary import protocol_summary


def pkt(t, s, d, sp, dp, flags=None, proto="TCP", length=100, dns_query=None):
    return dict(timestamp=t, src_ip=s, dst_ip=d, protocol=proto, length=length,
                src_port=sp, dst_port=dp, tcp_flags=flags, dns_query=dns_query,
                dns_is_response=None)


ROWS = [
    pkt(0.0, "A", "B", 5000, 443, "S", length=100),
    pkt(0.1, "B", "A", 443, 5000, "SA", length=100),
    pkt(0.2, "A", "B", 5000, 443, "A", length=50),
    pkt(0.3, "A", "C", 6000, 53, None, "UDP", length=80, dns_query="example.com"),
    pkt(0.4, "C", "A", 53, 6000, None, "UDP", length=120, dns_query="example.com"),
    pkt(0.5, "A", "B", None, None, None, "ICMP", length=60),
    pkt(0.6, None, None, None, None, None, "OTHER", length=42),
]


def test_empty_capture_gives_empty_tables_and_warning():
    s = protocol_summary(pd.DataFrame())
    assert s["total_packets"] == 0
    assert len(s["protocol_counts"]) == 0
    assert any("Empty" in w for w in s["warnings"])


def test_protocol_counts():
    s = protocol_summary(pd.DataFrame(ROWS))
    counts = dict(zip(s["protocol_counts"]["protocol"], s["protocol_counts"]["packets"]))
    assert counts == {"TCP": 3, "DNS": 2, "ICMP": 1, "OTHER": 1}


def test_top_talkers_ranked_by_packets_sent():
    s = protocol_summary(pd.DataFrame(ROWS))
    t = s["top_talkers"]
    assert t.iloc[0]["ip"] == "A" and t.iloc[0]["packets_sent"] == 4
    assert t.iloc[0]["bytes_sent"] == 100 + 50 + 80 + 60


def test_packets_without_ip_are_reported_not_counted():
    s = protocol_summary(pd.DataFrame(ROWS))
    assert "A" in set(s["top_talkers"]["ip"])
    assert any("without an IP" in w for w in s["warnings"])


def test_top_ports_from_flows_use_service_port():
    df = pd.DataFrame(ROWS)
    s = protocol_summary(df, flows_df=build_flows(df))
    ports = s["top_ports"]
    assert set(ports["port"]) == {443, 53}
    assert 5000 not in set(ports["port"])