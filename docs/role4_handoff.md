# Role 2 -> Role 4 handoff (v0.1)

All numbers below come from `sample_packets.csv` (Role 1's real capture, 1,500 packets). Label it **sample data** on the dashboard.

## What to call
```python
from traffic_analysis.flow_extractor import build_flows, compute_features
from traffic_analysis.protocol_summary import protocol_summary

flows = compute_features(build_flows(packets_df))      # flow table
stats = protocol_summary(packets_df, flows_df=flows)   # protocol stats
```
- `build_flows(packets_df)` returns an empty DataFrame for an empty capture (no crash). Show your own "empty capture" message.
- `protocol_summary` returns a dict: `total_packets`, `protocol_counts`, `top_talkers`, `top_ports` (three DataFrames) and `warnings` (list of strings). Show the warnings.

## `sample_flows.csv` (105 flows, 27 columns)
Identity: `flow_id, src_ip, src_port, dst_ip, dst_port, protocol, start_time, end_time, end_reason`
Features (18, in this order): `Flow Duration, Total Fwd Packets, Total Backward Packets, Flow Packets/s, Fwd Packets/s, Bwd Packets/s, Flow IAT Mean, Flow IAT Std, Flow IAT Max, Flow IAT Min, Fwd IAT Mean, Bwd IAT Mean, SYN Flag Count, ACK Flag Count, FIN Flag Count, RST Flag Count, PSH Flag Count, Down/Up Ratio`

## Things to know when displaying
- `src_ip` / `dst_ip` of the **first row's direction** are the flow's forward direction (client -> server when the flow starts with SYN).
- ICMP flows have **blank ports** (1 such flow in the sample). Show "-" or blank.
- `start_time`, `end_time`: epoch seconds. `Flow Duration` and all IAT columns: **microseconds**. Convert before showing "seconds".
- `end_reason` values: `fin`, `rst`, `idle_timeout`, `active_timeout`, `end_of_capture`. In the sample: end_of_capture 92, fin 12, rst 1. `end_of_capture` means "capture stopped while the flow was open", not an error.
- Rates and IAT values are `0.0` for flows with zero duration or too few packets. That is a placeholder, not a measurement.
- Flag count columns are packet counts per flow (our definition). The training dataset stores 0/1, so do not describe them as the dataset's values.
- `bytes` are not available: the packet record has only the whole frame length, no payload length. Do not show "bytes per second" as a flow feature.
- IPv4 and IPv6 both appear; keep IPs as strings.

## Expected numbers for `protocol_summary` on the sample
- total_packets 1500; protocol_counts: TCP 822, UDP 576, DNS 100, ICMP 2
- top talker: `2407:d000:11:78f0:8450:54f7:617e:a20`, 427 packets
- top ports (by flows): 53 UDP 50 flows, 443 TCP 20, 443 UDP 14, 53 TCP 12, 8009 TCP 3

## Wording
A flow is a conversation summary. Features describe behaviour; this module does not decide anything is an attack. The model's flag is Role 3's output, not Role 2's.

## Still pending (will change nothing about the columns above unless announced)
Size features need `payload_length` from Role 1; flag counts may change meaning after validation against a PCAP. Any change to this table will be announced to the team.