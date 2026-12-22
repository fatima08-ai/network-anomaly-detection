"""Run schema-validated inference on flow records (Role 3).

The result is one prediction row per input flow. Predictions are evidence of
unusual traffic patterns, not proof that a flow is malicious.

Run from the repo root:
    python -m ml.predict --input data/flows.csv
    python -m ml.predict --input data/flows.csv --output data/predictions.csv
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Iterable

import joblib
import numpy as np
import pandas as pd

from ml.preprocess import FEATURE_SETS
from ml.train import MODEL_DIR, model_path

SCHEMA_PATH = Path("feature_schema.json")
DEFAULT_THRESHOLD = 0.5


class PredictionSchemaError(ValueError):
    """Raised when an input flow table does not match the model schema."""


def load_feature_schema(path: str | Path = SCHEMA_PATH) -> list[str]:
    """Load the ordered core feature names from feature_schema.json."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(
            f"Feature schema not found: {path}. Train after restoring feature_schema.json."
        )

    data = json.loads(path.read_text(encoding="utf-8"))
    names = [item["name"] for item in data["features"]]

    positions = [item["position"] for item in data["features"]]
    if positions != list(range(1, len(positions) + 1)):
        raise PredictionSchemaError(
            f"{path} has invalid feature positions: {positions}"
        )

    if names != list(dict.fromkeys(names)):
        raise PredictionSchemaError(f"{path} contains duplicate feature names")
    return names


def load_model_features(path: str | Path = SCHEMA_PATH) -> list[str]:
    """Load model input names from the shared schema and verify schema order."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    model_input = data.get("model_input")
    if not isinstance(model_input, dict):
        raise PredictionSchemaError(f"{path} does not define model_input")
    names = model_input.get("features")
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise PredictionSchemaError(f"{path} has an invalid model_input.features list")

    schema_features = load_feature_schema(path)
    ordered_subset = [name for name in schema_features if name in names]
    if names != ordered_subset:
        raise PredictionSchemaError(
            f"{path} model input features are not in extractor schema order"
        )
    return names


def validate_schema(
    flows: pd.DataFrame,
    expected_features: Iterable[str],
    allow_flow_id: bool = False,
) -> list[str]:
    """Validate exact names and order, never silently reorder or infer."""
    expected = list(expected_features)

    duplicate_columns = flows.columns[flows.columns.duplicated()].tolist()
    if duplicate_columns:
        raise PredictionSchemaError(
            f"duplicate columns: {list(dict.fromkeys(duplicate_columns))}"
        )

    missing = [name for name in expected if name not in flows.columns]
    extra = [
        name
        for name in flows.columns
        if name not in expected and not (allow_flow_id and name == "flow_id")
    ]

    if missing or extra:
        details = []
        if missing:
            details.append(f"missing columns: {missing}")
        if extra:
            details.append(f"unexpected/extra columns: {extra}")
        raise PredictionSchemaError("; ".join(details))

    actual = [
        name
        for name in flows.columns
        if not (allow_flow_id and name == "flow_id")
    ]
    if actual != expected:
        raise PredictionSchemaError(
            f"incorrect column order: expected {expected}, got {actual}"
        )

    non_numeric = [
        name
        for name in expected
        if not pd.api.types.is_numeric_dtype(flows[name])
    ]
    if non_numeric:
        raise PredictionSchemaError(
            f"non-numeric feature columns: {non_numeric}"
        )
    return expected


def predict(
    flows: pd.DataFrame,
    feature_set: str = "core",
    model_path_value: str | Path | None = None,
    threshold: float = DEFAULT_THRESHOLD,
) -> pd.DataFrame:
    """Predict one row per flow and return the prediction contract."""
    if not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be between 0.0 and 1.0")
    if flows.empty:
        raise PredictionSchemaError("cannot predict an empty flow table")
    if feature_set not in FEATURE_SETS:
        raise ValueError(
            f"Unknown feature set {feature_set!r}; choose from {list(FEATURE_SETS)}"
        )

    path = Path(model_path_value) if model_path_value else model_path(feature_set, MODEL_DIR)
    if not path.is_file():
        raise FileNotFoundError(
            f"{path} not found. Train first: python -m ml.train --feature-set {feature_set}"
        )

    bundle = joblib.load(path)
    pipeline = bundle["pipeline"]
    model_features = list(bundle["features"])

    schema_model_features = load_model_features()
    if model_features != list(FEATURE_SETS[feature_set]):
        raise PredictionSchemaError(
            "saved model feature list does not match FEATURE_SETS "
            f"for {feature_set!r}: {model_features}"
        )
    if feature_set != "core" or model_features != schema_model_features:
        raise PredictionSchemaError(
            "saved model features do not match feature_schema.json model_input"
        )

    validate_schema(flows, model_features, allow_flow_id=True)
    X = flows.loc[:, model_features].replace([np.inf, -np.inf], np.nan)

    attack_probability = pipeline.predict_proba(X)[:, 1]
    class_names = bundle.get("class_names", {0: "BENIGN", 1: "ATTACK"})
    flagged = attack_probability >= threshold
    predicted_indices = flagged.astype(int)

    forest = pipeline.named_steps["forest"]
    importances = pd.Series(
        forest.feature_importances_,
        index=model_features,
    ).sort_values(ascending=False)

    top_feature_names = list(importances.head(3).index)
    top_features = []
    for _, row in X.loc[:, top_feature_names].iterrows():
        top_features.append([
            {
                "feature": name,
                "value": None if pd.isna(row[name]) else float(row[name]),
                "importance": float(importances[name]),
            }
            for name in top_feature_names
        ])

    result = pd.DataFrame({
        "predicted_label": [
            class_names.get(int(index), str(index)) for index in predicted_indices
        ],
        "model_score": [float(score) for score in attack_probability],
        "anomaly_score": [None] * len(X),
        "is_flagged": flagged.astype(bool),
        "threshold": [threshold] * len(X),
        "model_name": [bundle.get("model_name", "RandomForestClassifier")] * len(X),
        "model_version": [bundle["trained_at"]] * len(X),
        "top_features": top_features,
        "status": ["ok"] * len(X),
    })
    if "flow_id" in flows.columns:
        result.insert(0, "flow_id", flows["flow_id"].tolist())
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Predict anomalies for flow records.")
    parser.add_argument("--input", required=True, help="input CSV containing model feature columns")
    parser.add_argument("--output", default="data/predictions.csv", help="output CSV path")
    parser.add_argument("--feature-set", default="core", choices=list(FEATURE_SETS))
    parser.add_argument("--model", default=None, help="optional path to a saved Joblib model")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    args = parser.parse_args()

    input_path = Path(args.input)
    if not input_path.is_file():
        raise FileNotFoundError(f"Input flow file not found: {input_path}")

    flows = pd.read_csv(input_path)
    predictions = predict(
        flows,
        feature_set=args.feature_set,
        model_path_value=args.model,
        threshold=args.threshold,
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    predictions.to_csv(output_path, index=False)
    print(f"Predicted {len(predictions)} flow(s)")
    print(f"Saved predictions to {output_path}")


if __name__ == "__main__":
    main()