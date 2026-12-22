# Role 3 Results

## Scope

The Role 3 baseline trains a Random Forest classifier on selected CIC-IDS2017
flow CSV data. The default feature set contains 13 reproducible core features.
The task is binary classification:

- `0` = `BENIGN`
- `1` = `ATTACK`

## Dataset

The available raw dataset contains two CIC-IDS2017 working-hour CSV files:
DDoS and PortScan.

The preprocessing pipeline:

- strips whitespace from column names;
- converts infinity values to `NaN`;
- removes negative flow durations and negative feature values;
- removes duplicate rows;
- splits the data into an 80/20 stratified train/test split using seed `42`;
- fits median imputation only on training rows.

## Default Core Model

The core model uses 13 features and is stored at `models/rf_core.joblib`.

| Metric | Result |
|---|---:|
| Test rows | 56,753 |
| Training rows | 227,012 |
| Accuracy | 99.66% |
| Benign precision | 99.65% |
| Benign recall | 99.72% |
| Attack precision | 99.66% |
| Attack recall | 99.58% |
| ROC AUC | 99.99% |
| Benign false-positive rate | 0.2824% |
| DDoS detection rate | 99.7930% |
| PortScan detection rate | 84.1954% |

The confusion matrix:

| | Predicted BENIGN | Predicted ATTACK |
|---|---:|---:|
| **True BENIGN** | 30,719 | 87 |
| **True ATTACK** | 108 | 25,839 |

See [the detailed model report](model_report_core.md).

## Interpretation

The model score is a Random Forest class probability: the proportion of
decision trees voting for the predicted class. It is not a calibrated risk
percentage or proof of malicious activity.

The model's performance is a measure of separation within this dataset. It
should not be interpreted as production-ready detection performance.

## Limitations

- The test traffic comes from the same CIC-IDS2017 capture days as the training
  data.
- Only DDoS and PortScan attacks are represented.
- The dataset is from 2017 laboratory traffic and may not represent arbitrary
  production networks.
- The flag-count feature meanings have not been validated against matching
  CICFlowMeter flows.
- Payload-length features are not included until Role 1 and Role 2 provide
  verified payload statistics.
- Domain shift and differences in flow construction can change model behavior.