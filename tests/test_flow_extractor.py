import pandas as pd

from traffic_analysis.flow_extractor import build_flows, compute_features


def pkt(t, s, d, sp, dp, flags=None, proto="TCP", dns_query=None, dns_is_response=None):
    return dict(timestamp=t, src_ip=s, dst_ip=d, protocol=proto, length=60,
                src_port=sp, dst_port=dp, tcp_flags=flags,
                dns_query=dns_query, dns_is_response=dns_is_response)


def flows_from(rows, **kwargs):
    return build_flows(pd.DataFrame(rows), **kwargs)


# A hand-checked TCP conversation: 6 packets, 1.0 second, A->B 4 packets, B->A 2 packets
TCP_CONVERSATION = [
    pkt(0.0, "A", "B", 5000, 80, "S"),
    pkt(0.1, "B", "A", 80, 5000, "SA"),
    pkt(0.2, "A", "B", 5000, 80, "A"),
    pkt(0.5, "A", "B", 5000, 80, "PA"),
    pkt(0.6, "B", "A", 80, 5000, "PA"),
    pkt(1.0, "A", "B", 5000, 80, "FA"),
]


def test_empty_input_gives_empty_table():
    assert len(build_flows(pd.DataFrame())) == 0
    assert len(build_flows(None)) == 0


def test_tcp_conversation_is_one_flow():
    f = flows_from(TCP_CONVERSATION)
    assert len(f) == 1


def test_forward_is_first_packet_direction():
    f = flows_from(TCP_CONVERSATION).iloc[0]
    assert f["src_ip"] == "A" and f["src_port"] == 5000
    assert f["fwd_packets"] == 4 and f["bwd_packets"] == 2


def test_forward_follows_first_packet_even_if_server_speaks_first():
    rows = [pkt(0, "B", "A", 80, 5000, "SA"), pkt(0.1, "A", "B", 5000, 80, "A")]
    f = flows_from(rows).iloc[0]
    assert f["src_ip"] == "B" and f["fwd_packets"] == 1 and f["bwd_packets"] == 1


def test_unsorted_input_is_sorted_by_time():
    f = flows_from(list(reversed(TCP_CONVERSATION))).iloc[0]
    assert f["src_ip"] == "A" and f["fwd_packets"] == 4


def test_tcp_flag_counts():
    f = flows_from(TCP_CONVERSATION).iloc[0]
    assert (f["syn_count"], f["ack_count"], f["fin_count"], f["rst_count"], f["psh_count"]) == (2, 5, 1, 0, 2)


def test_duration_in_microseconds():
    f = flows_from(TCP_CONVERSATION).iloc[0]
    assert f["duration_us"] == 1_000_000


def test_udp_flow():
    rows = [pkt(0, "A", "B", 5000, 6000, None, "UDP"), pkt(0.5, "B", "A", 6000, 5000, None, "UDP")]
    f = flows_from(rows).iloc[0]
    assert f["protocol"] == "UDP" and f["fwd_packets"] == 1 and f["bwd_packets"] == 1
    assert f["syn_count"] == 0 and f["ack_count"] == 0


def test_icmp_flow_has_no_ports():
    rows = [pkt(0, "A", "B", None, None, None, "ICMP"), pkt(1, "B", "A", None, None, None, "ICMP")]
    f = flows_from(rows).iloc[0]
    assert f["protocol"] == "ICMP" and f["fwd_packets"] == 1 and f["bwd_packets"] == 1


def test_dns_query_and_response_form_one_flow():
    rows = [pkt(0, "A", "B", 5000, 53, None, "UDP", "example.com", False),
            pkt(0.05, "B", "A", 53, 5000, None, "UDP", "example.com", True)]
    f = flows_from(rows).iloc[0]
    assert len(flows_from(rows)) == 1
    assert f["fwd_packets"] == 1 and f["bwd_packets"] == 1


def test_other_protocol_is_skipped():
    rows = [pkt(0, None, None, None, None, None, "OTHER")]
    assert len(flows_from(rows)) == 0


def test_one_packet_flow():
    f = compute_features(flows_from([pkt(0, "A", "B", 5000, 80, "S")])).iloc[0]
    assert f["Total Fwd Packets"] == 1 and f["Total Backward Packets"] == 0
    assert f["Flow Duration"] == 0
    assert f["Flow Packets/s"] == 0.0 and f["Down/Up Ratio"] == 0
    assert f["Flow IAT Mean"] == 0.0 and f["Flow IAT Std"] == 0.0


def test_zero_duration_flow_has_no_division_error():
    rows = [pkt(5, "A", "B", 5000, 80, "S"), pkt(5, "B", "A", 80, 5000, "SA")]
    f = compute_features(flows_from(rows)).iloc[0]
    assert f["Flow Duration"] == 0 and f["Flow Packets/s"] == 0.0


def test_fin_from_both_sides_ends_flow():
    f = flows_from(TCP_CONVERSATION + [pkt(1.1, "B", "A", 80, 5000, "FA")]).iloc[0]
    assert f["end_reason"] == "fin"


def test_final_ack_stays_in_the_same_flow():
    rows = TCP_CONVERSATION + [pkt(1.1, "B", "A", 80, 5000, "FA"), pkt(1.2, "A", "B", 5000, 80, "A")]
    f = flows_from(rows)
    assert len(f) == 1 and f.iloc[0]["fwd_packets"] + f.iloc[0]["bwd_packets"] == 8


def test_rst_ends_flow():
    rows = [pkt(0, "A", "B", 5000, 80, "S"), pkt(0.1, "B", "A", 80, 5000, "RA")]
    assert flows_from(rows).iloc[0]["end_reason"] == "rst"


def test_rst_starts_a_new_flow_for_the_same_key_afterwards():
    rows = [pkt(0, "A", "B", 5000, 80, "S"), pkt(0.1, "B", "A", 80, 5000, "RA"),
            pkt(1, "A", "B", 5000, 80, "S")]
    f = flows_from(rows)
    assert len(f) == 2 and list(f["end_reason"]) == ["rst", "end_of_capture"]


def test_incomplete_flow_is_marked_not_dropped():
    f = flows_from(TCP_CONVERSATION[:3])
    assert len(f) == 1 and f.iloc[0]["end_reason"] == "end_of_capture"


def test_idle_timeout_splits_flow():
    rows = [pkt(t, "A", "B", 5000, 80, "A") for t in [0, 1, 2, 90, 91]]
    f = flows_from(rows)
    assert len(f) == 2
    assert list(f["end_reason"]) == ["idle_timeout", "end_of_capture"]
    assert list(f["fwd_packets"]) == [3, 2]


def test_active_timeout_splits_long_flow():
    rows = [pkt(t, "A", "B", 5000, 80, "A") for t in [0, 50, 100, 130]]
    f = flows_from(rows, idle_timeout_s=60, active_timeout_s=120)
    assert len(f) == 2 and f.iloc[0]["end_reason"] == "active_timeout"


def test_rate_features_match_hand_calculation():
    f = compute_features(flows_from(TCP_CONVERSATION)).iloc[0]
    assert f["Flow Packets/s"] == 6.0
    assert f["Fwd Packets/s"] == 4.0
    assert f["Bwd Packets/s"] == 2.0
    assert f["Down/Up Ratio"] == 0  # dataset uses floor(bwd/fwd): floor(2/4) = 0


def test_iat_features_match_hand_calculation():
    f = compute_features(flows_from(TCP_CONVERSATION)).iloc[0]
    assert round(f["Flow IAT Mean"], 2) == 200000.0
    assert round(f["Flow IAT Std"], 2) == 141421.36
    assert round(f["Flow IAT Max"], 2) == 400000.0
    assert round(f["Flow IAT Min"], 2) == 100000.0
    assert round(f["Fwd IAT Mean"], 2) == 333333.33
    assert round(f["Bwd IAT Mean"], 2) == 500000.0


def test_down_up_ratio_is_floor_division_like_the_dataset():
    rows = [pkt(0.0, "A", "B", 5000, 80, "A"), pkt(0.1, "B", "A", 80, 5000, "A"),
            pkt(0.2, "B", "A", 80, 5000, "A"), pkt(0.3, "B", "A", 80, 5000, "A")]
    f = compute_features(flows_from(rows)).iloc[0]
    assert f["Total Fwd Packets"] == 1 and f["Total Backward Packets"] == 3
    assert f["Down/Up Ratio"] == 3