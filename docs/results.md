# Role 3 Results

## Scope

The Role 3 baseline trains a Random Forest classifier on selected CIC-IDS2017
flow CSV data. The default feature set contains 13 reproducible core features.
The task is binary classification:

- `0` = `BENIGN`
- `1` = `ATTACK`

## Dataset

The available local raw data contains these two CIC-IDS2017 CSVs:

- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`

These are the files used for the current model. They contain flow features and
labels, but no Source IP, Source Port, or Timestamp columns. The local
`data/my_capture.pcapng` has not been identified as the matching CIC-IDS2017
capture and cannot be used to establish same-flow correspondence.

After preprocessing, the binary class counts are:

| Class | Rows | Share |
|---|---:|---:|
| BENIGN | 154,032 | 54.28% |
| ATTACK | 129,733 | 45.72% |

The attack rows comprise 127,993 DDoS and 1,740 PortScan records.

The preprocessing pipeline:

- strips whitespace from column names;
- converts infinity values to `NaN`;
- removes negative flow durations and negative feature values;
- removes duplicate rows;
- splits the data into five stratified grouped folds, using one fold as the
  20% test set with seed `42`; identical feature vectors are kept in the same
  partition;
- fits median imputation only on training rows.

The Random Forest uses `class_weight="balanced"` so that the approximately
54/46 class distribution does not cause the larger BENIGN class to dominate
the training objective.

## Default Core Model

The core model uses 13 features and is stored at `models/rf_core.joblib`.

| Metric | Result |
|---|---:|
| Test rows | 56,754 |
| Training rows | 227,011 |
| Accuracy | 99.70% |
| Benign precision | 99.72% |
| Benign recall | 99.73% |
| Attack precision | 99.68% |
| Attack recall | 99.67% |
| ROC AUC | 99.98% |
| Benign false-positive rate | 0.2694% |
| DDoS detection rate | 99.8164% |
| PortScan detection rate | 89.0805% |

The confusion matrix:

| | Predicted BENIGN | Predicted ATTACK |
|---|---:|---:|
| **True BENIGN** | 30,724 | 83 |
| **True ATTACK** | 85 | 25,862 |

See [the detailed model report](model_report_core.md).

## Interpretation

The model score is a Random Forest class probability: the proportion of
decision trees voting for the predicted class. It is not a calibrated risk
percentage or proof of malicious activity.

The model's performance is a measure of separation within this dataset. It
should not be interpreted as production-ready detection performance.

## Role 2 Schema Review and Handoff

- Reviewed the v0.1 draft schema and use its 13 core model features in the
  specified order.
- TCP flag counts remain excluded until their meaning is confirmed against
  matching PCAP flows.
- Payload-size features remain excluded because matching extractor values are
  not available.
- Destination Port is not part of the default model.
- Destination Port is excluded because its relationship to attack labels may
  be dataset-specific; cross-day or cross-network validation is needed before
  considering it.
- No matching CIC-IDS2017 PCAP slice or identity-bearing flow CSV is available
  locally, so same-flow comparison cannot currently be completed.

## Limitations

- The test traffic comes from the same CIC-IDS2017 capture days as the training
  data.
- Group splitting prevents identical feature vectors from crossing train/test;
  near-identical records and cross-day generalization have not been fully
  evaluated.
- Only DDoS and PortScan attacks are represented.
- The dataset is from 2017 laboratory traffic and may not represent arbitrary
  production networks.
- The flag-count feature meanings have not been validated against matching
  CICFlowMeter flows.
- Payload-length features are not included until Role 1 and Role 2 provide
  verified payload statistics.
- Domain shift and differences in flow construction can change model behavior.