import json
from pathlib import Path

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "feature_schema.json"


def _load(schema_path):
    with open(schema_path, encoding="utf-8") as f:
        return json.load(f)


def load_feature_names(schema_path=DEFAULT_SCHEMA_PATH):
    """All extractor feature names, in schema order (includes features not used by the model)."""
    features = sorted(_load(schema_path)["features"], key=lambda x: x["position"])
    return [item["name"] for item in features]


def load_model_feature_names(schema_path=DEFAULT_SCHEMA_PATH):
    """The features the model is trained on (model_input.features), in extractor schema order."""
    schema = _load(schema_path)
    wanted = set(schema["model_input"]["features"])
    return [name for name in load_feature_names(schema_path) if name in wanted]


def select_model_features(flows_df, schema_path=DEFAULT_SCHEMA_PATH):
    """Return only the model features, in schema order. Raise a clear error if any is missing."""
    names = load_model_feature_names(schema_path)
    missing = [n for n in names if n not in flows_df.columns]
    if missing:
        raise ValueError(f"Flow table is missing schema feature column(s): {missing}")
    return flows_df[names].copy()
