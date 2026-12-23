import pandas as pd
import pytest

from ml.validate_extractor import (
    ValidationInputError,
    _restrict_dataset_to_capture_time,
    normalize_dataset_for_matching,
    validate_flows,
)
from traffic_analysis.flow_extractor import build_flows, compute_features


def packet(timestamp, src_ip="10.0.0.1", dst_ip="10.0.0.2",
           src_port=5000, dst_port=80, protocol="TCP", flags="A"):
    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "length": 60,
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_flags": flags,
        "dns_query": None,
        "dns_is_response": None,
    }


def test_normalizer_requires_identity_columns():
    with pytest.raises(ValidationInputError, match="missing identity columns"):
        normalize_dataset_for_matching(pd.DataFrame({"Destination Port": [80]}))


def test_time_window_filter_uses_capture_bounds_and_tolerance():
    dataset = pd.DataFrame({
        "Source IP": ["10.0.0.1"] * 4,
        "Destination IP": ["10.0.0.2"] * 4,
        "Source Port": [5000] * 4,
        "Destination Port": [80] * 4,
        "Protocol": [6] * 4,
        "Timestamp": [39.0, 40.0, 260.0, 261.0],
    })
    packet_flows = pd.DataFrame({"start_time": [100.0, 200.0]})

    filtered = _restrict_dataset_to_capture_time(
        dataset, packet_flows, timestamp_tolerance_s=60.0
    )

    assert filtered.index.tolist() == [1, 2]


def test_same_flow_features_match_for_synthetic_identity_bearing_csv():
    packets = pd.DataFrame([
        packet(100.0, flags="S"),
        packet(100.1, src_ip="10.0.0.2", dst_ip="10.0.0.1",
               src_port=80, dst_port=5000, flags="SA"),
        packet(100.5, flags="A"),
    ])
    flows = compute_features(build_flows(packets))
    flow = flows.iloc[0]

    dataset = pd.DataFrame([{
        "Source IP": "10.0.0.1",
        "Destination IP": "10.0.0.2",
        "Source Port": 5000,
        "Destination Port": 80,
        "Protocol": "TCP",
        "Timestamp": 100.0,
        "Flow Duration": flow["Flow Duration"],
        "Total Fwd Packets": flow["Total Fwd Packets"],
        "Total Backward Packets": flow["Total Backward Packets"],
        "Flow Packets/s": flow["Flow Packets/s"],
        "Fwd Packets/s": flow["Fwd Packets/s"],
        "Bwd Packets/s": flow["Bwd Packets/s"],
        "Flow IAT Mean": flow["Flow IAT Mean"],
        "Flow IAT Std": flow["Flow IAT Std"],
        "Flow IAT Max": flow["Flow IAT Max"],
        "Flow IAT Min": flow["Flow IAT Min"],
        "Fwd IAT Mean": flow["Fwd IAT Mean"],
        "Bwd IAT Mean": flow["Bwd IAT Mean"],
        "Down/Up Ratio": flow["Down/Up Ratio"],
    }])

    result = validate_flows(flows, dataset)
    assert result["status"] == "completed"
    assert result["matched_flows"] == 1
    assert all(
        item["status"] == "match"
        for item in result["comparisons"][0]["feature_comparison"].values()
    )


def test_same_flow_features_mark_differences():
    packets = pd.DataFrame([packet(100.0, flags="S")])
    flows = compute_features(build_flows(packets))

    dataset = pd.DataFrame([{
        "Source IP": "10.0.0.1",
        "Destination IP": "10.0.0.2",
        "Source Port": 5000,
        "Destination Port": 80,
        "Protocol": "TCP",
        "Timestamp": 100.0,
        "Flow Duration": 999_999,
    }])

    result = validate_flows(flows, dataset)
    duration = result["comparisons"][0]["feature_comparison"]["Flow Duration"]
    assert duration["status"] == "differs"
