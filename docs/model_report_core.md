# Model report: Random Forest, feature set `core`

- Features (13): `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`, `Flow IAT Mean`, `Flow IAT Std`, `Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Mean`, `Bwd IAT Mean`, `Down/Up Ratio`
- Training rows: 227,011   Test rows: 56,754
- Split: StratifiedGroupKFold; identical feature vectors grouped   Class weight: balanced
- Trained: 2026-12-22T19:43:30+00:00   scikit-learn 1.9.1

## Precision / recall / F1 (test set)
```
              precision    recall  f1-score   support

      BENIGN     0.9972    0.9973    0.9973     30807
      ATTACK     0.9968    0.9967    0.9968     25947

    accuracy                         0.9970     56754
   macro avg     0.9970    0.9970    0.9970     56754
weighted avg     0.9970    0.9970    0.9970     56754
```

## Confusion matrix (rows = true, columns = predicted)

| | pred BENIGN | pred ATTACK |
|---|---|---|
| **true BENIGN** | 30,724 | 83 |
| **true ATTACK** | 85 | 25,862 |

ROC AUC: 0.9998

## Per original label

| Label | Test rows | Metric | Value |
|---|---|---|---|
| BENIGN | 30,807 | false-positive rate | 0.2694% |
| DDoS | 25,599 | detection rate | 99.8164% |
| PortScan | 348 | detection rate | 89.0805% |

## Feature importances (impurity based)

| Feature | Importance |
|---|---|
| Total Fwd Packets | 0.1991 |
| Fwd IAT Mean | 0.1605 |
| Total Backward Packets | 0.1416 |
| Bwd IAT Mean | 0.1205 |
| Bwd Packets/s | 0.0974 |
| Flow IAT Std | 0.0603 |
| Flow IAT Max | 0.0507 |
| Down/Up Ratio | 0.0415 |
| Flow Duration | 0.0373 |
| Fwd Packets/s | 0.0259 |
| Flow IAT Min | 0.0242 |
| Flow IAT Mean | 0.0239 |
| Flow Packets/s | 0.0171 |

## Limitations

- Test rows come from the same CIC-IDS2017 capture days as the training rows, so these scores show how well the model separates this dataset, not how it will behave on other networks.
- Identical feature vectors are grouped into one split partition. Near-identical vectors are not guaranteed to be grouped, and cross-day generalization has not been measured.
- Only two attack types (DDoS, PortScan) are present; other attacks are untested.
- Live flows come from our own extractor, whose numbers are not identical to CICFlowMeter's (see Role 2's compatibility table).
