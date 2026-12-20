import pandas as pd

from traffic_analysis.packet_parser import identify_protocol


def protocol_summary(packets_df, flows_df=None, top_n=5):
    """Protocol counts, top talkers and top ports from a packet table.

    - protocol_counts: packets per protocol label (TCP, UDP, DNS, ICMP, OTHER)
    - top_talkers: source IPs ranked by packets sent (bytes = frame length incl. Ethernet header)
    - top_ports: if flows_df is given, the server-side (forward destination) port of each
      flow, ranked by number of flows. Without flows_df it falls back to packet destination
      ports, which also include random client ports of reply packets.
    """
    empty = {
        "total_packets": 0,
        "protocol_counts": pd.DataFrame(columns=["protocol", "packets"]),
        "top_talkers": pd.DataFrame(columns=["ip", "packets_sent", "bytes_sent"]),
        "top_ports": pd.DataFrame(columns=["port", "protocol", "flows", "packets"]),
        "warnings": [],
    }
    if packets_df is None or len(packets_df) == 0:
        empty["warnings"].append("Empty capture: no packets to summarise.")
        return empty

    df = packets_df.copy()
    df["label"] = [
        identify_protocol(p, sp, dp, q)
        for p, sp, dp, q in zip(df["protocol"], df["src_port"], df["dst_port"], df["dns_query"])
    ]

    counts = df["label"].value_counts().rename_axis("protocol").reset_index(name="packets")

    with_ip = df[df["src_ip"].notna()]
    talkers = (
        with_ip.groupby("src_ip")
        .agg(packets_sent=("src_ip", "size"), bytes_sent=("length", "sum"))
        .sort_values(["packets_sent", "bytes_sent"], ascending=False)
        .head(top_n)
        .reset_index()
        .rename(columns={"src_ip": "ip"})
    )

    if flows_df is not None and len(flows_df) > 0:
        fl = flows_df[flows_df["dst_port"].notna()].copy()
        fl["port"] = fl["dst_port"].astype(int)
        fl["total_packets"] = fl["fwd_packets"] + fl["bwd_packets"]
        ports = (
            fl.groupby(["port", "protocol"])
            .agg(flows=("port", "size"), packets=("total_packets", "sum"))
            .reset_index()
            .sort_values(["flows", "packets"], ascending=False)
            .head(top_n)
            .reset_index(drop=True)
        )
        port_note = None
    else:
        with_port = df[df["dst_port"].notna() & df["protocol"].isin(["TCP", "UDP"])].copy()
        with_port["port"] = with_port["dst_port"].astype(int)
        ports = (
            with_port.groupby(["port", "protocol"])
            .size()
            .reset_index(name="packets")
            .sort_values("packets", ascending=False)
            .head(top_n)
            .reset_index(drop=True)
        )
        port_note = "Top ports use packet destination ports (random client ports can appear). Pass flows_df for service ports."

    warnings = []
    no_ip = int(df["src_ip"].isna().sum())
    if no_ip:
        warnings.append(f"{no_ip} packet(s) without an IP layer were not counted as talkers.")

    if port_note:
        warnings.append(port_note)

    return {
        "total_packets": int(len(df)),
        "protocol_counts": counts,
        "top_talkers": talkers,
        "top_ports": ports,
        "warnings": warnings,
    }