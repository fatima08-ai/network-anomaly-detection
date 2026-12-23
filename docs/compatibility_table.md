# CICIDS2017 compatibility table (Role 2) - DRAFT v0.1

Source checked: `MachineLearningCSV.zip` (8 CSV files, 2,830,743 rows, 79 columns each).

## How to read the status column

This check used **only the CSV itself**. It tests whether the dataset's numbers follow the formula and unit we use. It does **not** compare our extractor with CICFlowMeter on the *same flows*, because this CSV version has no Source IP, Source Port or Timestamp columns (identity columns present: `Destination Port` only).

- **Match\*** = the dataset's own numbers agree with our formula and unit. Still to be confirmed on the same flows from a PCAP.
- **Differs** = the dataset behaves differently from our implementation (details in notes).
- **Not reproducible** = we cannot produce it yet, or its formula is unknown.

## Table

| # | Dataset Column | Extractor Feature | Unit | Match Status | Notes |
|---|---|---|---|---|---|
| 1 | `Flow Duration` | Flow Duration | microseconds | Match\* | Max value 119,999,998 (about 120 s, so a 120 s flow cap). 115 rows are negative (CICFlowMeter quirk). 2,867 rows are zero. |
| 2 | `Total Fwd Packets` | Total Fwd Packets | packets | Match\* | Never 0 in the dataset. But the dataset has **no flow with fewer than 2 packets** (minimum is 2); our extractor can create 1-packet flows. |
| 3 | `Total Backward Packets` | Total Backward Packets | packets | Match\* | 453,519 rows (16%) have 0 backward packets. |
| 4 | `Flow Packets/s` | Flow Packets/s | packets/second | Differs (edge case only) | Formula (fwd+bwd) / (duration/1e6) holds in 100% of 2,827,761 rows with duration > 0. Zero duration: dataset gives Infinity (2,867 rows), ours gives 0.0. |
| 5 | `Fwd Packets/s` | Fwd Packets/s | packets/second | Differs (edge case only) | Same as row 4; formula holds in 100% of rows with duration > 0. |
| 6 | `Bwd Packets/s` | Bwd Packets/s | packets/second | Differs (edge case only) | Same as row 4. |
| 7 | `Flow IAT Mean` | Flow IAT Mean | microseconds | Match\* | Equals duration / (packets - 1) in 99.20% of rows. |
| 8 | `Flow IAT Std` | Flow IAT Std | microseconds | Match\* | Sample standard deviation (n-1). On 3-packet flows (two gaps) it matches n-1 in 99.02% of rows vs 1.83% for population std. For 2-packet flows the dataset value is always 0. |
| 9 | `Flow IAT Max` | Flow IAT Max | microseconds | Match\* | Largest value 120,000,000. 115 rows negative. |
| 10 | `Flow IAT Min` | Flow IAT Min | microseconds | Match\* | 2,891 rows are negative (quirk); we never produce negatives. |
| 11 | `Fwd IAT Mean` | Fwd IAT Mean | microseconds | Match\* | Dataset gives 0 when there is 1 forward packet, same as ours (0.0). |
| 12 | `Bwd IAT Mean` | Bwd IAT Mean | microseconds | Match\* | Dataset gives 0 when there are 0 or 1 backward packets, same as ours. |
| 13 | ` SYN Flag Count` | SYN Flag Count | flag (0/1) in dataset | Differs | Dataset values are only 0 or 1. Ours counts packets. Meaning unclear (see note A). |
| 14 | ` ACK Flag Count` | ACK Flag Count | flag (0/1) in dataset | Differs | Same. ACK is 0 in 72.6% of port-443 flows and 49.6% of port-80 flows, so it is not simply "any packet has ACK". |
| 15 | `FIN Flag Count` | FIN Flag Count | flag (0/1) in dataset | Differs | Same as row 13. |
| 16 | ` RST Flag Count` | RST Flag Count | flag (0/1) in dataset | Differs | Same as row 13. Only 686 rows have RST = 1. |
| 17 | ` PSH Flag Count` | PSH Flag Count | flag (0/1) in dataset | Differs | Same as row 13. |
| 18 | ` Down/Up Ratio` | Down/Up Ratio | whole number | Match\* (after fix) | Dataset equals floor(bwd / fwd) in 100% of 2,830,743 rows and is always an integer. Extractor changed from float to integer division. |
| 19 | `Total Length of Fwd Packets` | (needs payload_length) | bytes | Not reproducible (yet) | Dataset is payload based: 15.9% of flows with forward packets have 0 forward bytes. Needs `payload_length` from Role 1. |
| 20 | ` Total Length of Bwd Packets` | (needs payload_length) | bytes | Not reproducible (yet) | 25.0% of flows have 0 backward bytes. Same requirement. |
| 21 | ` Fwd Packet Length Mean` | (needs payload_length) | bytes | Not reproducible (yet) | Equals total fwd length / fwd packets in 100% of rows. |
| 22 | ` Bwd Packet Length Mean` | (needs payload_length) | bytes | Not reproducible (yet) | Equals total bwd length / bwd packets in 100% of rows with bwd packets. Rows with 0 bwd packets not checked. |
| 23 | ` Packet Length Mean` | (needs payload_length) | bytes | Not reproducible | NOT equal to total length / packets (only 25.29% of rows). total / (packets+1) fits only 43.85%. Formula unknown. |
| 24 | ` Packet Length Std` | (needs payload_length) | bytes | Not reproducible | Depends on the Packet Length definition (row 23), which is unresolved. Not checked. |
| 25 | `Flow Bytes/s` | (needs payload_length) | bytes/second | Not reproducible (yet) | (total fwd + total bwd length) / (duration/1e6) holds in 99.33% of rows. 1,358 NaN and 1,509 Infinity values. |

## Notes

**A. Flag counts.** The five flag columns are 0/1 in every row, even in flows with up to 219,759 packets. Our extractor counts packets. Candidate fix: clip our count to 0/1. This is **unproven**: the ACK numbers above show the dataset's flag does not mean "at least one packet had ACK". Resolve with a CIC-IDS2017 PCAP slice before these 5 features go to the model.

**B. Flow construction.**
- Active timeout: consistent with 120 s (no flow longer than 120 s; maximum 119,999,998 us). Our setting of 120 s agrees.
- Idle timeout: no evidence in the CSV. Our 60 s is still a proposal.
- Dataset has no flows with fewer than 2 packets; ours can.
- Negative durations and negative IAT values exist in the dataset; ours never do.

**C. Data hygiene (for Role 3).** Column names have leading spaces. Column ` Fwd Header Length.1` duplicates `Fwd Header Length`. Label text for web attacks contains a broken character. NaN in `Flow Bytes/s`; Infinity in `Flow Packets/s` and `Flow Bytes/s`.

**D. What this table cannot prove.** The formula checks above use `MachineLearningCSV.zip`, whose files lack source IP, source port, and timestamp. Separately, `GeneratedLabelledFlows.zip` and `Friday-WorkingHours.pcap` were supplied for a bounded comparison. That smoke test does not establish full-capture equivalence.

**E. Same-flow validation implementation.** `python -m ml.validate_extractor`
supports the required identity-bearing comparison. A 50,000-packet smoke test
using the Friday morning CSV selected 49,019 packets in 1.68 seconds and
checked 3,268 rows in the observed capture-time window. It found 21 candidate
matches at a 60-second tolerance. Down/Up Ratio matched 21/21; Flow Duration
matched 3/21, and most other feature values differed. Minute-rounded timestamps
can make matches ambiguous, so this is preliminary sample evidence; the full
capture was not processed. The CSV-only values above remain formula checks,
not full same-flow CICFlowMeter proof.

**F. Role 3's local inputs.** The locally available training files are
`Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` and
`Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`. Both have 79 columns
and neither contains Source IP, Source Port, or Timestamp. The separately
supplied `GeneratedLabelledFlows.zip` has identity-bearing Friday CSVs, and
`Friday-WorkingHours.pcap` was used for the bounded comparison above. The
local `data/my_capture.pcapng` remains unverified and was not used.
