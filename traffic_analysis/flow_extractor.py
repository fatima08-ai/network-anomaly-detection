import numpy as np
import pandas as pd

from traffic_analysis.flow_key import make_flow_key
from traffic_analysis.packet_parser import decode_tcp_flags

# Settings (proposal, to be confirmed with the team and the dataset)
IDLE_TIMEOUT_S = 60
ACTIVE_TIMEOUT_S = 120


def _new_flow(r):
    """Start a flow from its first packet. Its direction becomes 'forward'."""
    return {
        "src_ip": r.src_ip,
        "src_port": r.src_port,
        "dst_ip": r.dst_ip,
        "dst_port": r.dst_port,
        "protocol": r.protocol,
        "start_time": r.timestamp,
        "end_time": r.timestamp,
        "fwd_packets": 0,
        "bwd_packets": 0,
        "syn_count": 0,
        "ack_count": 0,
        "fin_count": 0,
        "rst_count": 0,
        "psh_count": 0,
        "urg_count": 0,
        "times_all": [],
        "times_fwd": [],
        "times_bwd": [],
        "fin_fwd": False,
        "fin_bwd": False,
        "fin_done": False,
        "end_reason": None,
    }


def _add_packet(f, r):
    """Add one packet to a flow and update its counters."""
    is_forward = (r.src_ip == f["src_ip"]) and (
        (pd.isna(r.src_port) and pd.isna(f["src_port"])) or r.src_port == f["src_port"]
    )
    f["fwd_packets" if is_forward else "bwd_packets"] += 1
    f["times_all"].append(r.timestamp)
    f["times_fwd" if is_forward else "times_bwd"].append(r.timestamp)

    flags = decode_tcp_flags(r.tcp_flags)
    for name, value in flags.items():
        f[name + "_count"] += value

    if flags["fin"]:
        f["fin_fwd" if is_forward else "fin_bwd"] = True
    f["end_time"] = r.timestamp
    return flags


def build_flows(packets_df, idle_timeout_s=IDLE_TIMEOUT_S, active_timeout_s=ACTIVE_TIMEOUT_S):
    """Group packets into flows and record why each flow ended."""
    if packets_df is None or len(packets_df) == 0:
        return pd.DataFrame()

    df = packets_df[packets_df["protocol"].isin(["TCP", "UDP", "ICMP"])]
    df = df.sort_values("timestamp", kind="stable")

    open_flows = {}
    finished = []

    for r in df.itertuples():
        key = make_flow_key(r.src_ip, r.src_port, r.dst_ip, r.dst_port, r.protocol)
        f = open_flows.get(key)

        if f is not None and f["fin_done"]:
            # Both sides sent FIN. Only a final plain ACK or a RST still belongs to this flow.
            flags = decode_tcp_flags(r.tcp_flags)
            is_final_ack = flags["ack"] and not (flags["syn"] or flags["fin"] or flags["rst"])
            if is_final_ack or flags["rst"]:
                _add_packet(f, r)
                f["end_reason"] = "rst" if flags["rst"] else "fin"
                finished.append(open_flows.pop(key))
                continue
            f["end_reason"] = "fin"
            finished.append(open_flows.pop(key))
            f = None

        if f is not None:
            if r.timestamp - f["end_time"] > idle_timeout_s:
                f["end_reason"] = "idle_timeout"
                finished.append(open_flows.pop(key))
                f = None
            elif r.timestamp - f["start_time"] > active_timeout_s:
                f["end_reason"] = "active_timeout"
                finished.append(open_flows.pop(key))
                f = None

        if f is None:
            f = _new_flow(r)
            open_flows[key] = f

        flags = _add_packet(f, r)

        if flags["rst"]:
            f["end_reason"] = "rst"
            finished.append(open_flows.pop(key))
        elif f["fin_fwd"] and f["fin_bwd"]:
            f["fin_done"] = True

    for f in open_flows.values():
        f["end_reason"] = "fin" if f["fin_done"] else "end_of_capture"
        finished.append(f)

    if not finished:
        return pd.DataFrame()

    out = pd.DataFrame(finished)
    out = out.drop(columns=["fin_fwd", "fin_bwd", "fin_done"])
    out = out.sort_values("start_time", kind="stable").reset_index(drop=True)
    out.insert(0, "flow_id", range(1, len(out) + 1))
    out["duration_us"] = (out["end_time"] - out["start_time"]) * 1_000_000
    return out


def _gaps_us(times):
    """Time gaps between consecutive packets, in microseconds."""
    if len(times) < 2:
        return np.array([])
    return np.diff(np.array(times)) * 1_000_000


def _mean(gaps):
    return float(gaps.mean()) if len(gaps) > 0 else 0.0


def _std(gaps):
    # Sample standard deviation (n-1). To be verified against the dataset.
    return float(gaps.std(ddof=1)) if len(gaps) > 1 else 0.0


def _safe_rate(count, duration_us):
    """Per-second rate. Zero duration gives 0.0 (documented decision, not a real rate)."""
    if duration_us <= 0:
        return 0.0
    return count / (duration_us / 1_000_000)


def compute_features(flows):
    """Add the agreed features (dataset-style names) to a flow table."""
    if flows is None or len(flows) == 0:
        return flows
    out = flows.copy()
    total = out["fwd_packets"] + out["bwd_packets"]

    out["Flow Duration"] = out["duration_us"]
    out["Total Fwd Packets"] = out["fwd_packets"]
    out["Total Backward Packets"] = out["bwd_packets"]
    out["Flow Packets/s"] = [_safe_rate(c, d) for c, d in zip(total, out["duration_us"])]
    out["Fwd Packets/s"] = [_safe_rate(c, d) for c, d in zip(out["fwd_packets"], out["duration_us"])]
    out["Bwd Packets/s"] = [_safe_rate(c, d) for c, d in zip(out["bwd_packets"], out["duration_us"])]
    out["Down/Up Ratio"] = [b // f if f > 0 else 0 for f, b in zip(out["fwd_packets"], out["bwd_packets"])]

    all_gaps = [_gaps_us(t) for t in out["times_all"]]
    fwd_gaps = [_gaps_us(t) for t in out["times_fwd"]]
    bwd_gaps = [_gaps_us(t) for t in out["times_bwd"]]
    out["Flow IAT Mean"] = [_mean(g) for g in all_gaps]
    out["Flow IAT Std"] = [_std(g) for g in all_gaps]
    out["Flow IAT Max"] = [float(g.max()) if len(g) > 0 else 0.0 for g in all_gaps]
    out["Flow IAT Min"] = [float(g.min()) if len(g) > 0 else 0.0 for g in all_gaps]
    out["Fwd IAT Mean"] = [_mean(g) for g in fwd_gaps]
    out["Bwd IAT Mean"] = [_mean(g) for g in bwd_gaps]

    out["SYN Flag Count"] = out["syn_count"]
    out["ACK Flag Count"] = out["ack_count"]
    out["FIN Flag Count"] = out["fin_count"]
    out["RST Flag Count"] = out["rst_count"]
    out["PSH Flag Count"] = out["psh_count"]
    out = out.drop(columns=["times_all", "times_fwd", "times_bwd"])
    return out