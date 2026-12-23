# Extractor-versus-CICFlowMeter validation

- Status: `completed`
- Scope: bounded packet smoke test (`--max-packets 50000`)
- Parser backend: `tshark`
- Selected packets processed: 49019
- Capture processing time: 1.68 seconds
- Dataset rows available: 191033
- Dataset rows in capture time window: 3268
- Dataset rows checked: 3268
- Matched flows: 21
- Unmatched flows: 3247
- Timestamp tolerance: 60.0 seconds

## Feature comparison

| Feature | Match | Differs | Not available |
|---|---:|---:|---:|
| Flow Duration | 3 | 18 | 0 |
| Total Fwd Packets | 12 | 9 | 0 |
| Total Backward Packets | 16 | 5 | 0 |
| Flow Packets/s | 2 | 19 | 0 |
| Fwd Packets/s | 3 | 18 | 0 |
| Bwd Packets/s | 7 | 14 | 0 |
| Flow IAT Mean | 2 | 19 | 0 |
| Flow IAT Std | 6 | 15 | 0 |
| Flow IAT Max | 3 | 18 | 0 |
| Flow IAT Min | 11 | 10 | 0 |
| Fwd IAT Mean | 8 | 13 | 0 |
| Bwd IAT Mean | 13 | 8 | 0 |
| Down/Up Ratio | 21 | 0 | 0 |

## Interpretation

- `completed` means the requested capture scope was processed and same-flow rows matched.
- `no_same_flows_matched` means no row-by-row extractor claim can be made.
- A bounded run validates only its packet-limited subset, not the complete capture.
- Runtime depends on capture size, packet count, storage, and hardware; no three-minute guarantee is made.
- This report never converts formula-only checks into same-flow proof.
