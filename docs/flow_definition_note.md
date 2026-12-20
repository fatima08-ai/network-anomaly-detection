# Flow definition note (Role 2) - v0.1 DRAFT

## 1. What is a flow here?
A flow is one conversation: all packets between the same two endpoints (IP + port) with the same protocol, until the flow ends. Role 1 gives one row per packet; Role 2 groups rows into flows and computes features.

## 2. Flow key
`(endpoint A, endpoint B, protocol)` where an endpoint is `(IP, port)`. The two endpoints are **sorted**, so A->B and B->A give the same key (bidirectional flow). Missing ports (ICMP) are treated as 0 inside the key only. IPs stay strings (IPv4 and IPv6).

## 3. Direction rule
**Forward = the direction of the first packet seen in the flow.** Packets are sorted by timestamp first. The flow record stores the forward source and destination. The direction never changes mid-flow.

## 4. How a flow ends (`end_reason`)
| end_reason | Rule |
|---|---|
| `rst` | A packet with RST ends the flow immediately (the RST packet is included). |
| `fin` | FIN seen in **both** directions. Then only one more plain ACK (or a RST) still joins the flow; anything else starts a new flow. |
| `idle_timeout` | Gap since the previous packet is greater than 60 s (provisional). |
| `active_timeout` | Flow older than 120 s (provisional). |
| `end_of_capture` | Capture ended while the flow was still open. Marked, never dropped. |

Packets with protocol OTHER (for example ARP) are skipped. Empty input gives an empty table.

## 5. Timeouts
- Active timeout 120 s: consistent with the dataset (longest flow 119,999,998 us, none longer).
- Idle timeout 60 s: **no evidence yet**; it is a proposal.
- Both are settings in `flow_extractor.py`, easy to change.

## 6. Units
Time in the output is in **microseconds** (matches the dataset). Input timestamps from Role 1 are epoch seconds.

## 7. Features (18 implemented, Group A)
| # | Feature | Formula | Unit | Edge case |
|---|---|---|---|---|
| 1 | Flow Duration | last time - first time | us | 1-packet flow = 0 |
| 2 | Total Fwd Packets | forward packets | packets | |
| 3 | Total Backward Packets | backward packets | packets | 0 if no reply |
| 4 | Flow Packets/s | (fwd+bwd) / (duration/1e6) | packets/s | duration 0 -> 0.0 |
| 5 | Fwd Packets/s | fwd / (duration/1e6) | packets/s | duration 0 -> 0.0 |
| 6 | Bwd Packets/s | bwd / (duration/1e6) | packets/s | duration 0 -> 0.0 |
| 7 | Flow IAT Mean | mean gap between consecutive packets | us | <2 packets -> 0.0 |
| 8 | Flow IAT Std | sample std (n-1) of those gaps | us | <2 gaps -> 0.0 |
| 9 | Flow IAT Max | largest gap | us | <2 packets -> 0.0 |
| 10 | Flow IAT Min | smallest gap | us | <2 packets -> 0.0 |
| 11 | Fwd IAT Mean | mean gap between forward packets | us | <2 fwd -> 0.0 |
| 12 | Bwd IAT Mean | mean gap between backward packets | us | <2 bwd -> 0.0 |
| 13-17 | SYN, ACK, FIN, RST, PSH Flag Count | packets (both directions) with the flag | packets | **differs from dataset (0/1)** |
| 18 | Down/Up Ratio | floor(bwd / fwd) | whole number | fwd 0 -> 0 |

`0.0` for zero-duration and short flows is a documented placeholder, not a real measurement. The dataset uses Infinity/NaN there.

## 8. Not implemented
Size features (Total Length Fwd/Bwd, Fwd/Bwd Packet Length Mean, Packet Length Mean/Std, Flow Bytes/s) need `payload_length`, which the packet record does not have. Using frame length minus a fixed header size would be wrong (padding, TCP options). They are not model features.

## 9. Known differences from CICFlowMeter / the dataset
- Flag counts: dataset is 0/1 per flow; ours counts packets.
- Dataset has no flow with fewer than 2 packets; ours can.
- Dataset has negative durations/IATs (115 and 2,891 rows); ours never does.
- FIN handling is our own design; CICFlowMeter may split flows differently.
- Row-level comparison on the same flows is NOT done yet (the CSV has no source IP/port/timestamp).

## 10. Viva questions, short answers
1. **How do you decide the forward direction?** The first packet seen in the flow, after sorting by time.
2. **What if a flow has one packet?** It is kept; duration is 0, rates and IAT features are 0.0 (placeholder).
3. **Why timeouts?** Without them one key could stay open forever and a reused port would merge two conversations. Values: idle 60 s, active 120 s (provisional).
4. **Why a canonical key?** So A->B and B->A packets land in the same flow.
5. **What is the three-way handshake?** SYN, then SYN-ACK, then ACK. In the sample, flow port 59206 starts with S, SA, A.
6. **Why not use `length - 54` as payload?** Padding and TCP options break it; ACK-only packets in the sample have lengths 54, 60, 66, 74, 86.
7. **How do you know your features match the dataset?** Partly: units and formulas agree with the dataset's own numbers (marked Match*). Same-flow comparison is still to do.
8. **What can't your module do?** Size features, and exact CICFlowMeter flag semantics.
