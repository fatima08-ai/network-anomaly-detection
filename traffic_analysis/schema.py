import json
from pathlib import Path

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "feature_schema.json"


def load_feature_names(schema_path=DEFAULT_SCHEMA_PATH):
    """Ordered list of feature names from feature_schema.json."""
    with open(schema_path, encoding="utf-8") as f:
        schema = json.load(f)
    features = sorted(schema["features"], key=lambda x: x["position"])
    return [item["name"] for item in features]


def select_model_features(flows_df, schema_path=DEFAULT_SCHEMA_PATH):
    """Return only the schema features, in schema order. Raise a clear error if any is missing."""
    names = load_feature_names(schema_path)
    missing = [n for n in names if n not in flows_df.columns]
    if missing:
        raise ValueError(f"Flow table is missing schema feature column(s): {missing}")
    return flows_df[names].copy()