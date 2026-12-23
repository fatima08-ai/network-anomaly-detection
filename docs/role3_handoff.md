# Role 3 Work Summary

## Scope

Role 3 covers CIC-IDS2017 preprocessing, the agreed core-feature model,
evaluation, prediction, and a bounded comparison of extracted flows with
identity-bearing CICFlowMeter rows.

## Implementation

- Preprocesses the Friday-afternoon DDoS and PortScan CIC-IDS2017 CSVs.
- Trains and evaluates a Random Forest using the 13 agreed core features.
- Provides schema-validated prediction with threshold and anomaly-score output.
- Saves the trained model, metrics, and evaluation report.
- Includes a streaming validation command that prefers TShark and falls back
  to raw packet parsing; packet records are not retained in memory.

The five TCP flag fields and packet-size features are excluded from model input.
Destination Port is also excluded from the default model.

## Data Used

Training and evaluation use:

- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`

For bounded flow comparison, `Friday-WorkingHours.pcap` was paired with the
Friday morning CSV from `GeneratedLabelledFlows.zip`.

## Validation

The latest bounded run processed the first 50,000 capture packets. TShark
selected 49,019 packets in 1.68 seconds. The validator narrowed the CSV to
3,268 rows in the observed capture-time window and found 21 candidate matches.
Down/Up Ratio matched in 21/21 candidates; Flow Duration matched in 3/21, and
most other feature values differed.

The CSV timestamps are rounded to the minute, so the 60-second matching
tolerance can produce ambiguous candidates. This result is a short-sample
diagnostic, not full-capture equivalence proof. The 8.4 GB capture was not
processed in full because that would add substantial runtime without being
necessary for the bounded Role 3 deliverable.

## Completion

The preprocessing, training, evaluation, prediction, documentation, and
bounded validation workflow are implemented. All 90 tests pass. Full-capture
feature equivalence and cross-day generalization are not claimed.
