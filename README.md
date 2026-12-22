# Network Anomaly Detection - traffic analysis and dashboard (Role 2 and Role 4 parts)

Python project for a Computer Networks course. This part turns packet records into flows, computes flow features, and shows packets, flows and protocol statistics in a Streamlit dashboard.

**Status:** packets, flows and statistics work. Model predictions (Role 3) are **not connected yet**, so the dashboard shows none. Nothing on screen is invented: every number comes from the loaded packet file.

## Setup
Python 3.11 or newer.
```
pip install -r requirements.txt
```

## Run the tests
```
python -m pytest -q
```
Expected: all tests pass (48 at the time of writing).

## Run the dashboard
From the project root:
```
python -m streamlit run dashboard/app.py
```
It opens at http://localhost:8501 with the bundled **sample data** (`sample_packets.csv`, 1,500 real packets). Use the sidebar to upload another packet CSV in the same format (see `docs/packet_record_spec.md` from Role 1).

Expected on the sample: Packets 1,500; Flows 105; Capture length 10.7 s.

## Use the flow extractor in code
```python
import pandas as pd
from traffic_analysis.flow_extractor import build_flows, compute_features
from traffic_analysis.protocol_summary import protocol_summary

packets = pd.read_csv("sample_packets.csv")
flows = compute_features(build_flows(packets))
stats = protocol_summary(packets, flows_df=flows)
```

## Project layout
```
traffic_analysis/   packet_parser.py, flow_key.py, flow_extractor.py, protocol_summary.py, schema.py
dashboard/          app.py
tests/              parser, flow extractor, protocol summary, schema tests
docs/               flow_definition_note.md, compatibility_table.md, demo_script.md
feature_schema.json ordered feature names, units, formulas (draft v0.1)
sample_packets.csv  sample data from Role 1 (real capture, labelled sample)
```

## Important limits
- Sample data only. This is not a live capture.
- Flows use our own definition (see `docs/flow_definition_note.md`). Features were checked against CICIDS2017's CSV for units and formulas, but **not yet on the same flows**, so equality with CICFlowMeter is not claimed (see `docs/compatibility_table.md`).
- Size features need `payload_length`, which the packet record does not have yet. They are not implemented.
- A model flag (when added) is evidence of unusual traffic, not proof of an attack. Encrypted (HTTPS) content is not inspected.
- Only capture traffic on networks you own or are authorised to inspect.
