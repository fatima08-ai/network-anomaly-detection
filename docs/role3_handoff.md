# Role 3 response and handoff

## Response to Role 2

### (a) Matching PCAP or identity-bearing flow CSV

No matching CIC-IDS2017 PCAP slice or flow CSV with Source IP, Source Port,
and Timestamp is available in the repository. The local
`data/my_capture.pcapng` has not been verified as the matching CIC-IDS2017
capture and is not used to claim same-flow equivalence.

The two available CIC-IDS2017 CSVs do not include Source IP, Source Port, or
Timestamp. Same-flow comparison therefore remains blocked until Role 2 or the
team provides a matching PCAP and identity-bearing flow records.

### (b) Feature schema review

Reviewed `feature_schema.json` v0.1. The default model uses the 13 agreed core
features in the schema's listed order:

1. Flow Duration
2. Total Fwd Packets
3. Total Backward Packets
4. Flow Packets/s
5. Fwd Packets/s
6. Bwd Packets/s
7. Flow IAT Mean
8. Flow IAT Std
9. Flow IAT Max
10. Flow IAT Min
11. Fwd IAT Mean
12. Bwd IAT Mean
13. Down/Up Ratio

The five TCP flag fields and seven size/rate fields remain excluded from
training and inference until their extractor semantics are validated. The
schema remains a draft pending Role 2's co-review.

Destination Port is excluded from the default model. While observable, it may
encode dataset-specific service/attack patterns; its usefulness should be
tested separately with cross-day or cross-network evaluation before inclusion.

### (c) Dataset files used

The local training run reads all CSVs in `data/raw/`. At present these are:

- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`

These are Friday-afternoon DDoS and PortScan flows. The currently available
repository data does not provide same-flow packet identities.

## Current validation status

The extractor-validation command and tests are implemented. Synthetic
identity-bearing data verifies the comparison mechanics, but this is not
CICFlowMeter validation. Real same-flow validation is pending the matching
capture and corresponding flow identifiers.
