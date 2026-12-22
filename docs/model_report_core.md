# Model report: Random Forest, feature set `core`

- Features (13): `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`, `Flow IAT Mean`, `Flow IAT Std`, `Flow IAT Max`, `Flow IAT Min`, `Fwd IAT Mean`, `Bwd IAT Mean`, `Down/Up Ratio`
- Training rows: 227,012   Test rows: 56,753
- Trained: 2026-12-22T18:37:24+00:00   scikit-learn 1.9.1

## Precision / recall / F1 (test set)
```
              precision    recall  f1-score   support

      BENIGN     0.9965    0.9972    0.9968     30806
      ATTACK     0.9966    0.9958    0.9962     25947

    accuracy                         0.9966     56753
   macro avg     0.9966    0.9965    0.9965     56753
weighted avg     0.9966    0.9966    0.9966     56753
```

## Confusion matrix (rows = true, columns = predicted)

| | pred BENIGN | pred ATTACK |
|---|---|---|
| **true BENIGN** | 30,719 | 87 |
| **true ATTACK** | 108 | 25,839 |

ROC AUC: 0.9999

## Per original label

| Label | Test rows | Metric | Value |
|---|---|---|---|
| BENIGN | 30,806 | false-positive rate | 0.2824% |
| DDoS | 25,599 | detection rate | 99.7930% |
| PortScan | 348 | detection rate | 84.1954% |

## Feature importances (impurity based)

| Feature | Importance |
|---|---|
| Total Fwd Packets | 0.1851 |
| Fwd IAT Mean | 0.1610 |
| Total Backward Packets | 0.1480 |
| Bwd IAT Mean | 0.1270 |
| Bwd Packets/s | 0.1059 |
| Flow IAT Std | 0.0559 |
| Flow IAT Max | 0.0504 |
| Flow Duration | 0.0437 |
| Down/Up Ratio | 0.0331 |
| Flow IAT Mean | 0.0257 |
| Fwd Packets/s | 0.0222 |
| Flow IAT Min | 0.0219 |
| Flow Packets/s | 0.0201 |

## Limitations

- Test rows come from the same CIC-IDS2017 capture days as the training rows, so these scores show how well the model separates this dataset, not how it will behave on other networks.
- Only two attack types (DDoS, PortScan) are present; other attacks are untested.
- Live flows come from our own extractor, whose numbers are not identical to CICFlowMeter's (see Role 2's compatibility table).
