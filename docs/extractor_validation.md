# Extractor-versus-CICFlowMeter validation

## Status

`blocked_missing_identity_bearing_data`

The repository does not contain a CIC-IDS2017 PCAP or an identity-bearing,
timestamped matching-flow CSV. Therefore, this run cannot claim row-by-row
same-flow agreement with CICFlowMeter.

## Required inputs

- A matching `.pcap` or `.pcapng` capture
- An enriched matching-flow CSV with:
  - Source IP
  - Destination IP
  - Source Port
  - Destination Port
  - Protocol
  - Timestamp
  - CIC-IDS2017 feature values

## Run

```bash
python -m ml.validate_extractor \
  --pcap data/matching_capture.pcapng \
  --dataset data/matching_flows.csv
```

The command writes `docs/extractor_validation.json` and replaces this
machine-readable report when matching data is supplied. It fails clearly for
missing identities or absent matches and never treats formula-only checks as
same-flow proof.
