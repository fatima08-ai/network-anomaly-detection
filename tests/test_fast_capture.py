import pandas as pd
import pytest
from scapy.all import Ether, IP, TCP, wrpcap

from ml.fast_capture import _find_tshark, parse_raw_packet, read_capture_flows
from traffic_analysis.flow_extractor import build_flows, compute_features


def test_raw_parser_extracts_tcp_flow_identity_and_flags():
    raw = bytes(
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags="SA")
    )

    packet = parse_raw_packet(raw, linktype=1, timestamp=123.5)

    assert packet == {
        "timestamp": 123.5,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 12345,
        "dst_port": 443,
        "protocol": "TCP",
        "tcp_flags": "SA",
    }


def test_streaming_capture_flows_match_existing_flow_features(tmp_path, capsys):
    packets = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags="S"),
        Ether() / IP(src="10.0.0.2", dst="10.0.0.1")
        / TCP(sport=443, dport=12345, flags="SA"),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=12345, dport=443, flags="A"),
    ]
    for timestamp, packet in zip((10.0, 10.1, 10.5), packets):
        packet.time = timestamp
    capture = tmp_path / "small.pcap"
    wrpcap(str(capture), packets)

    streaming = read_capture_flows(
        capture, progress_interval=2, use_tshark=False
    )
    output = capsys.readouterr().out
    existing = compute_features(
        build_flows(pd.DataFrame([
            {
                "timestamp": packet.time,
                "src_ip": packet[IP].src,
                "dst_ip": packet[IP].dst,
                "src_port": packet[TCP].sport,
                "dst_port": packet[TCP].dport,
                "protocol": "TCP",
                "tcp_flags": str(packet[TCP].flags),
            }
            for packet in packets
        ]))
    ).iloc[0]

    assert "Processed 2 packets" in output
    assert len(streaming) == 1
    for feature in (
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Flow IAT Mean",
        "Flow IAT Std",
        "Flow IAT Max",
        "Flow IAT Min",
        "Fwd IAT Mean",
        "Bwd IAT Mean",
        "Down/Up Ratio",
    ):
        assert streaming.iloc[0][feature] == pytest.approx(existing[feature])


def test_raw_capture_parser_honors_packet_limit(tmp_path):
    capture = tmp_path / "limited.pcap"
    wrpcap(
        str(capture),
        [
            Ether() / IP() / TCP(sport=port, dport=80)
            for port in (1000, 1001, 1002)
        ],
    )

    flows = read_capture_flows(
        capture, max_packets=2, progress_interval=0, use_tshark=False
    )

    assert flows["Total Fwd Packets"].sum() == 2


@pytest.mark.skipif(_find_tshark() is None, reason="tshark is not installed")
def test_tshark_backend_extracts_and_aggregates_fields(tmp_path):
    capture = tmp_path / "tshark.pcap"
    packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(
        sport=12345, dport=443, flags="S"
    )
    packet.time = 10.0
    wrpcap(str(capture), [packet])

    flows = read_capture_flows(
        capture, max_packets=1, progress_interval=0, use_tshark=True
    )

    assert len(flows) == 1
    assert flows.iloc[0]["src_ip"] == "10.0.0.1"
    assert flows.iloc[0]["src_port"] == 12345
    assert flows.iloc[0]["Total Fwd Packets"] == 1
