import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd
import plotly.express as px
import streamlit as st

from traffic_analysis.flow_extractor import build_flows, compute_features
from traffic_analysis.packet_parser import identify_protocol
from traffic_analysis.protocol_summary import protocol_summary
from traffic_analysis.schema import load_feature_names

st.set_page_config(page_title="Network Traffic Analysis", layout="wide")

SAMPLE_PATH = ROOT / "data" / "sample_packets.csv"
REQUIRED_COLUMNS = ["timestamp", "src_ip", "dst_ip", "protocol", "length",
                    "src_port", "dst_port", "tcp_flags", "dns_query", "dns_is_response"]
FLOW_IDENTITY = ["flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
                 "start_time", "end_time", "end_reason"]
MAX_ROWS = 500

END_REASON_TEXT = {
    "fin": "Both sides sent FIN: the connection was closed normally.",
    "rst": "A RST packet ended the connection abruptly.",
    "idle_timeout": "No packet arrived for longer than the idle timeout (60 s, provisional).",
    "active_timeout": "The flow lasted longer than the active timeout (120 s, provisional) and was cut.",
    "end_of_capture": "The capture stopped while this flow was still open. Not an error.",
}


def parse_port(text):
    """Return (port or None, error message or None)."""
    text = text.strip()
    if not text:
        return None, None
    if text.isdigit() and 0 <= int(text) <= 65535:
        return int(text), None
    return None, "Port must be a whole number between 0 and 65535."


def feature_info():
    with open(ROOT / "feature_schema.json", encoding="utf-8") as f:
        items = sorted(json.load(f)["features"], key=lambda x: x["position"])
    return {i["name"]: i for i in items}


@st.cache_data
def load_packets(source):
    return pd.read_csv(source)


@st.cache_data
def make_flows(packets):
    return compute_features(build_flows(packets))


# ---------- Sidebar: choose data ----------
st.sidebar.header("Data source")
uploaded = st.sidebar.file_uploader("Packet CSV (Role 1 format)", type="csv")
try:
    if uploaded is not None:
        packets = load_packets(uploaded)
        source_name, is_sample = uploaded.name, False
    else:
        packets = load_packets(SAMPLE_PATH)
        source_name, is_sample = SAMPLE_PATH.name, True
except (FileNotFoundError, pd.errors.EmptyDataError):
    st.title("Network Traffic Analysis")
    st.error(
        "No packet data to show. The file is missing or empty. Put Role 1's sample at "
        "`data/sample_packets.csv`, or upload a packet CSV in the sidebar."
    )
    st.stop()

# ---------- Title and source badge ----------
st.title("Network Traffic Analysis")
badge = "SAMPLE DATA" if is_sample else "UPLOADED DATA"
st.info(
    f"**Data source: Packet CSV ({badge})** - `{source_name}`. "
    "Not a live capture. No model predictions are loaded yet."
)

# ---------- Safety checks ----------
missing = [c for c in REQUIRED_COLUMNS if c not in packets.columns]
if missing:
    st.error(f"The file is missing required column(s): {missing}")
    st.stop()
if len(packets) == 0:
    st.warning("Empty capture: there are no packets to show.")
    st.stop()

flows = make_flows(packets)
stats = protocol_summary(packets, flows_df=flows)
for w in stats["warnings"]:
    st.caption(f"Note: {w}")

tab_overview, tab_packets, tab_flows = st.tabs(["Overview", "Packets", "Flows"])

# ---------- Overview ----------
with tab_overview:
    c1, c2, c3 = st.columns(3)
    c1.metric("Packets", f"{stats['total_packets']:,}")
    c2.metric("Flows", f"{len(flows):,}")
    c3.metric("Capture length (s)", f"{packets['timestamp'].max() - packets['timestamp'].min():.1f}")

    left, right = st.columns(2)
    with left:
        st.subheader("Protocol distribution")
        fig = px.bar(stats["protocol_counts"], x="protocol", y="packets")
        st.plotly_chart(fig, width="stretch")
    with right:
        st.subheader("Top talkers (source IP)")
        st.dataframe(stats["top_talkers"], width="stretch", hide_index=True)
        st.subheader("Top ports (by flows)")
        st.dataframe(stats["top_ports"], width="stretch", hide_index=True)

    st.subheader("Traffic over time (packets per second)")
    timeline = packets.copy()
    timeline["label"] = [identify_protocol(p, sp, dp, q) for p, sp, dp, q in
                         zip(timeline["protocol"], timeline["src_port"], timeline["dst_port"], timeline["dns_query"])]
    timeline["second"] = (timeline["timestamp"] - timeline["timestamp"].min()).astype(int)
    per_second = timeline.groupby(["second", "label"]).size().reset_index(name="packets")
    fig2 = px.bar(per_second, x="second", y="packets", color="label",
                  labels={"second": "Seconds since capture start", "label": "Protocol"})
    st.plotly_chart(fig2, width="stretch")

    with st.expander("How to read this dashboard"):
        st.markdown(
            "- **Packet** = one captured frame. **Flow** = a conversation: all packets between the same two "
            "(IP, port) endpoints with the same protocol.\n"
            "- **Forward** direction = the direction of the first packet seen in the flow.\n"
            "- **end_reason** tells why a flow was closed (see the Flows tab).\n"
            "- Time columns (Flow Duration, IAT) are in **microseconds**.\n"
            "- A value of **0.0** in a rate or IAT column can mean *too few packets or zero duration*; "
            "it is a placeholder, not a measurement.\n"
            "- Packet bytes are the whole frame length (including the Ethernet header), not the payload.\n"
            "- This page shows analysis of captured data only. Nothing here proves an attack."
        )

# ---------- Packets ----------
with tab_packets:
    protos = sorted(packets["protocol"].dropna().unique())
    chosen = st.multiselect("Protocol", protos, default=protos, key="pk_proto")
    ip_text = st.text_input("IP contains", key="pk_ip")
    port, port_err = parse_port(st.text_input("Port (source or destination)", key="pk_port"))
    if port_err:
        st.warning(port_err)
    view = packets[packets["protocol"].isin(chosen)]
    if port is not None:
        view = view[(view["src_port"] == port) | (view["dst_port"] == port)]
    if ip_text:
        view = view[view["src_ip"].fillna("").str.contains(ip_text, regex=False)
                    | view["dst_ip"].fillna("").str.contains(ip_text, regex=False)]
    st.caption(f"{len(view):,} packets match. Showing the first {MAX_ROWS}.")
    st.dataframe(view.head(MAX_ROWS), width="stretch", hide_index=True)

# ---------- Flows ----------
with tab_flows:
    protos = sorted(flows["protocol"].dropna().unique())
    chosen = st.multiselect("Protocol", protos, default=protos, key="fl_proto")
    reasons = sorted(flows["end_reason"].dropna().unique())
    chosen_reasons = st.multiselect("End reason", reasons, default=reasons, key="fl_reason")
    ip_text = st.text_input("IP contains", key="fl_ip")
    port, port_err = parse_port(st.text_input("Port (source or destination)", key="fl_port"))
    if port_err:
        st.warning(port_err)
    view = flows[flows["protocol"].isin(chosen) & flows["end_reason"].isin(chosen_reasons)]
    if port is not None:
        view = view[(view["src_port"] == port) | (view["dst_port"] == port)]
    if ip_text:
        view = view[view["src_ip"].fillna("").str.contains(ip_text, regex=False)
                    | view["dst_ip"].fillna("").str.contains(ip_text, regex=False)]
    table = view[FLOW_IDENTITY + load_feature_names()].copy()
    table["src_port"] = table["src_port"].astype("Int64")
    table["dst_port"] = table["dst_port"].astype("Int64")
    st.caption(f"{len(table):,} flows match. Showing the first {MAX_ROWS}. "
               "Time columns are microseconds. 0.0 in rates/IAT can mean 'not enough packets', not a measurement.")
    st.dataframe(table.head(MAX_ROWS), width="stretch", hide_index=True)

    st.divider()
    st.subheader("Flow detail")
    if len(table) == 0:
        st.info("No flow matches the current filters.")
    else:
        flow_id = st.selectbox("Choose a flow_id", table["flow_id"].head(MAX_ROWS).tolist(), key="fl_pick")
        row = flows[flows["flow_id"] == flow_id].iloc[0]
        sport = "-" if pd.isna(row["src_port"]) else int(row["src_port"])
        dport = "-" if pd.isna(row["dst_port"]) else int(row["dst_port"])
        start = pd.to_datetime(row["start_time"], unit="s")
        st.markdown(
            f"**Forward direction (first packet):** `{row['src_ip']}` port `{sport}` -> "
            f"`{row['dst_ip']}` port `{dport}`  \n"
            f"**Protocol:** {row['protocol']}  |  **Start (UTC):** {start}  |  "
            f"**Packets:** {int(row['fwd_packets'])} forward, {int(row['bwd_packets'])} backward  \n"
            f"**End reason:** `{row['end_reason']}`: {END_REASON_TEXT.get(row['end_reason'], '')}"
        )
        info = feature_info()
        detail = pd.DataFrame({
            "feature": list(info.keys()),
            "value": [row[n] for n in info],
            "unit": [info[n]["unit"] for n in info],
            "formula": [info[n]["formula"] for n in info],
        })
        detail["value"] = detail["value"].astype(float).round(3)
        st.dataframe(detail, width="stretch", hide_index=True)
