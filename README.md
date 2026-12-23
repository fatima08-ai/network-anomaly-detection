# Network Anomaly Detection Using Machine Learning

A Python implementation of an academic network-security project that combines
packet capture parsing, bidirectional flow analysis, CIC-IDS2017 preprocessing,
Random Forest classification, and a Streamlit dashboard.

The system distinguishes two classes:

- `BENIGN`: normal traffic
- `ATTACK`: anomalous or malicious traffic in the CIC-IDS2017 binary model

The supplied training subset represents DDoS and PortScan traffic.

> A model prediction is evidence of an unusual traffic pattern, not proof that
> a host or flow is malicious. This project is an academic monitoring system,
> not a production intrusion detection or prevention system.

## Team Roles and Current Status

| Area | Status |
|---|---|
| Packet capture and packet parsing | Implemented |
| Protocol analysis and bidirectional flows | Implemented |
| Flow statistics and protocol summaries | Implemented |
| CIC-IDS2017 dataset inspection | Implemented |
| Data cleaning and train/test splitting | Implemented |
| Random Forest training | Implemented |
| Model evaluation and metrics | Implemented |
| Schema-validated prediction interface | Implemented |
| Streamlit dashboard | Implemented |
| Live capture orchestration | Optional / not yet implemented |
| Same-flow extractor-versus-CICFlowMeter validation | Bounded 50,000-packet smoke test run; full capture not validated |

## How the Project Works

```text
Packet capture or CSV data
          |
          v
Packet parsing / packet records
          |
          v
Protocol analysis and bidirectional flows
          |
          v
Feature schema validation
          |
          v
Random Forest prediction
          |
          v
Streamlit packet, flow, statistics, and alert views
```

The dashboard supports packet-capture and CSV workflows. It clearly labels the
data source and does not invent packet, flow, or model values.

## Documentation

- [Feature schema](feature_schema.json)
- [Compatibility table](docs/compatibility_table.md)
- [Flow-definition note](docs/flow_definition_note.md)
- [Detailed core model report](docs/model_report_core.md)
- [Same-flow validation status](docs/extractor_validation.md)
- [Role 3 results summary](docs/results.md)
- [Role 3 response to Role 2](docs/role3_handoff.md)
- [Machine-readable metrics](docs/metrics.json)
- [Role 4 handoff](docs/role4_handoff.md)
- [Demo script](docs/demo_script.md)
- [CIC-IDS2017 column inventory](docs/cicids2017_columns.txt)

## Repository Structure

```text
network-anomaly-detection/
├── dashboard/
│   └── app.py                  # Streamlit dashboard
├── data/
│   ├── raw/                    # CIC-IDS2017 CSV input, excluded from Git
│   └── sample_packets.csv      # Bundled sample packet records
├── docs/
│   ├── compatibility_table.md
│   ├── flow_definition_note.md
│   ├── model_report_core.md
│   ├── metrics.json
│   ├── results.md
│   └── demo_script.md
├── ml/
│   ├── inspect_data.py         # Dataset profiling
│   ├── preprocess.py           # Cleaning and train/test splitting
│   ├── train.py                # Random Forest pipeline training
│   ├── evaluate.py             # Metrics and report generation
│   └── predict.py              # Schema-validated inference
├── models/
│   └── rf_core.joblib          # Saved core Random Forest model
├── packet_capture/
│   ├── capture.py
│   └── packet_reader.py
├── traffic_analysis/
│   ├── packet_parser.py
│   ├── flow_key.py
│   ├── flow_extractor.py
│   ├── protocol_summary.py
│   └── schema.py
├── tests/
├── feature_schema.json
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.11 or newer
- Scapy
- Pandas
- NumPy
- scikit-learn
- Streamlit
- Plotly
- Joblib
- Pytest

Install the full dependency set:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Setup

### Windows PowerShell

```powershell
cd "C:\Users\Fatima Jawad\Desktop\network-anomaly-detection"

py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Linux or macOS

```bash
cd network-anomaly-detection

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run the Dashboard

From the project root:

```bash
python -m streamlit run dashboard/app.py
```

The dashboard opens at `http://localhost:8501`. It uses the bundled sample
packet data initially and allows uploading another packet CSV with the
documented packet-record format. The current dashboard displays packet and flow
analysis; model predictions are available through the CLI below but are not yet
connected to the dashboard.

Displayed packet and flow values come from the loaded data. Source metadata and
empty states are displayed explicitly.

## Dataset Setup

Place CIC-IDS2017 CSV files in `data/raw/`. The preprocessing module loads every
`.csv` file in that directory and combines them. The current local set is
`Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` and
`Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`.

The raw data requires columns including `Label`, `Flow Duration`, and the
selected feature names. Exact model features are defined in
[feature_schema.json](feature_schema.json) and
[ml/preprocess.py](ml/preprocess.py).

Capture files and raw CIC-IDS2017 CSV files are excluded from Git. Capture only
traffic you own or are authorized to inspect.

## Inspect and Preprocess Data

```bash
python -m ml.inspect_data
python -m ml.preprocess
```

Inspection reports row counts, label distributions, missing values, infinities,
duplicates, constant columns, and negative values. It writes the detected
feature inventory to `docs/cicids2017_columns.txt`.

The preprocessing pipeline:

1. Removes whitespace from CSV column names
2. Converts infinite values to `NaN`
3. Removes negative flow durations
4. Removes negative selected-feature values
5. Removes duplicate rows
6. Maps `BENIGN` to class `0` and attacks to class `1`
7. Uses a stratified grouped 80/20 split with seed `42`, grouping identical
   feature vectors so they cannot cross between train and test

Infinite values are converted to `NaN` before preprocessing. Median imputation
is learned from training rows only and stored inside the scikit-learn pipeline;
the same saved imputer handles missing values during prediction.

## Read a Packet Capture

```bash
python -m packet_capture.packet_reader my_capture.pcapng --out data/sample_packets.csv
```

Limit parsing during testing:

```bash
python -m packet_capture.packet_reader my_capture.pcapng --max-packets 100
```

The packet reader streams `.pcap` and `.pcapng` files, extracts observable
headers and DNS metadata, handles IPv4/IPv6, TCP/UDP/ICMP, and non-IP packets,
and does not crash on malformed packets.

## Flow Analysis

Use the Role 2 flow modules directly:

```python
import pandas as pd
from traffic_analysis.flow_extractor import build_flows, compute_features
from traffic_analysis.protocol_summary import protocol_summary

packets = pd.read_csv("data/sample_packets.csv")
flows = compute_features(build_flows(packets))
statistics = protocol_summary(packets, flows_df=flows)
```

The flow implementation supports:

- Canonical bidirectional flow keys
- Forward direction based on the first packet
- Idle and active timeout behavior
- FIN, RST, and capture-end reasons
- Packet counts, byte counts, duration, IAT, and TCP flag statistics
- Protocol, talker, port, and time-based summaries

The exact behavior is documented in
[the flow-definition note](docs/flow_definition_note.md).

## Train a Model

The default model uses 13 core features:

```bash
python -m ml.train
```

The only supported model feature set is `core`, containing the 13 features
specified in `feature_schema.json`. Experimental flags, packet-size features,
and destination port are deliberately excluded pending compatibility
verification.

The fitted imputer and Random Forest pipeline are saved together in
`models/rf_core.joblib`.
The classifier uses `class_weight="balanced"` to account for class-count
imbalance. The split protects against identical feature-vector leakage; it does
not guarantee removal of near-identical records or measure cross-day
generalization.

## Evaluate a Model

```bash
python -m ml.evaluate
```

Evaluation outputs precision, recall, F1, confusion matrix, ROC AUC,
per-label detection rates, feature importances, a Markdown report, and
machine-readable metrics.

## Included Core Model Results

The included model was evaluated on 56,754 held-out rows:

| Metric | Result |
|---|---:|
| Accuracy | 99.70% |
| BENIGN precision | 99.72% |
| BENIGN recall | 99.73% |
| ATTACK precision | 99.68% |
| ATTACK recall | 99.67% |
| ROC AUC | 99.98% |
| Benign false-positive rate | 0.2694% |
| DDoS detection rate | 99.82% |
| PortScan detection rate | 89.08% |

See [the detailed model report](docs/model_report_core.md). These metrics apply
to the supplied CIC-IDS2017 data and are not a guarantee of performance on
another network.

## Predict from Flow Data

Create a CSV containing exactly the feature columns required by the selected
model. Feature order must match the saved model. An optional `flow_id` column is
preserved in the output:

```bash
python -m ml.predict --input data/flows.csv --output data/predictions.csv
```

Change the cutoff from the default `0.5`:

```bash
python -m ml.predict --input data/flows.csv --threshold 0.5
```

The output includes `predicted_label`, `model_score`, `anomaly_score`,
`is_flagged`, `threshold`, model metadata, top feature details, and status.
`model_score` is a share of Random Forest trees voting for the ATTACK class,
not a calibrated risk percentage.

Prediction rejects missing, extra, duplicated, non-numeric, incorrectly ordered,
or empty flow inputs.

## Feature Compatibility

CIC-IDS2017 flow CSV files were generated by CICFlowMeter, while custom Role 2
flows use independently implemented definitions. A model may receive comparable
names but materially different values if formulas or units differ.

[The compatibility table](docs/compatibility_table.md) records:

- Dataset and extractor features
- Units
- Match, differs, and not-reproducible statuses
- Data-hygiene observations
- Remaining verification work

The compatibility table records formula-level checks on the training CSVs.
The separate same-flow report covers only the first 50,000 packets of the
supplied capture; it is not full-capture equivalence evidence.

### Same-flow validation command

Use an identity-bearing CSV that includes source/destination IP, source/destination
port, protocol, timestamp, and flow features:

```bash
python -m ml.validate_extractor --pcap data/my_capture.pcapng --dataset data/matching_flows.csv
```

The command writes `docs/extractor_validation.json` and
`docs/extractor_validation.md`. It rejects CSVs missing identity columns or
timestamps and reports `no_same_flows_matched` when no flows can be joined. It
does not infer identity or report a successful match from formula-only checks.

Large captures are streamed without retaining individual packets in memory.
The validator uses `tshark` when available (including the standard Windows
Wireshark installation path), applying a display filter and extracting only
flow identity, timestamps, and TCP flags. If `tshark` is unavailable, it falls
back to Scapy's raw capture reader and parses packet headers directly. Progress
is printed every 500,000 selected packets. Use `--max-packets N` only for a
bounded smoke test; such a report is not validation of the complete capture.
The validator scopes the CSV rows to the observed capture time range (plus the
timestamp tolerance), so a packet-limited run does not count unrelated
full-day rows as unmatched.
Runtime depends on capture size, packet count, storage, and hardware; no
three-minute completion guarantee is made.

## Run Tests

```bash
python -m pytest
```

Focused tests:

```bash
python -m pytest tests/test_packet_reader.py
python -m pytest tests/test_preprocess.py
python -m pytest tests/test_model.py
python -m pytest tests/test_flow_extractor.py
python -m pytest tests/test_protocol_summary.py
python -m pytest tests/test_schema.py
```

## Limitations

- Only DDoS and PortScan attack data are included
- Dataset scores do not represent a real-world deployment baseline
- The model has not been validated on arbitrary captures
- Custom flow definitions may differ from CICFlowMeter
- Live capture is optional and may require elevated privileges
- Captures may contain private or sensitive network information
- A prediction does not prove malicious activity

## Responsible Use

Capture only traffic you own or are authorized to inspect. Do not inspect
encrypted HTTPS application content. This project demonstrates observable
packet metadata, flow behavior, and machine-learning classification in an
academic context.

## License

No license is currently specified. A license should be added before reuse or
distribution outside the project team.
