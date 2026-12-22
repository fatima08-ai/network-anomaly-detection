"""Tests for ml/train.py and ml/evaluate.py on small, learnable MOCK data
(synthetic rows, not real traffic)."""

import joblib
import json
import numpy as np
import pandas as pd
import pytest

from ml.evaluate import evaluate
from ml.preprocess import FEATURES, FLAG_FEATURES, SIZE_FEATURES
from ml.train import train
from ml.predict import PredictionSchemaError, load_model_features, predict


def _make_learnable_csv(path, n=600, seed=0):
    """Attacks have short flows and high packet rates; benign the opposite."""
    rng = np.random.default_rng(seed)
    label = rng.choice(["BENIGN", "DDoS", "PortScan"], n, p=[0.5, 0.25, 0.25])
    attack = label != "BENIGN"

    cols = FEATURES + FLAG_FEATURES + SIZE_FEATURES
    data = {c: rng.random(n) * 100 for c in cols}
    data["Flow Duration"] = np.where(attack, rng.random(n) * 10, 5000 + rng.random(n) * 5000)
    data["Flow Packets/s"] = np.where(attack, 1000 + rng.random(n) * 500, rng.random(n) * 50)
    data["Destination Port"] = rng.integers(1, 65535, n)
    data["Label"] = label
    df = pd.DataFrame(data)
    df.loc[0, "Flow Packets/s"] = np.inf          # zero-duration artefact
    df.loc[1, "Flow Packets/s"] = np.nan
    df = df.rename(columns={"Label": " Label", "Flow Duration": " Flow Duration"})
    df.to_csv(path, index=False)


@pytest.fixture()
def mock_dirs(tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    _make_learnable_csv(raw / "a.csv")
    return raw, tmp_path / "models", tmp_path / "docs"


def test_train_saves_bundle_with_expected_metadata(mock_dirs):
    raw, models, _ = mock_dirs
    path = train("core", raw_dir=raw, model_dir=models)

    assert path.is_file()
    bundle = joblib.load(path)
    assert bundle["features"] == FEATURES
    assert bundle["feature_set"] == "core"
    assert bundle["class_names"] == {0: "BENIGN", 1: "ATTACK"}
    assert bundle["n_train"] > 0
    assert bundle["class_weight"] == "balanced"
    assert "identical feature vectors grouped" in bundle["split_strategy"]
    assert {"pipeline", "sklearn_version", "trained_at"} <= set(bundle)


def test_saved_pipeline_predicts_and_fills_nan(mock_dirs):
    raw, models, _ = mock_dirs
    bundle = joblib.load(train("core", raw_dir=raw, model_dir=models))

    new_flows = pd.DataFrame([{f: 1.0 for f in bundle["features"]}] * 3)
    new_flows.loc[0, "Flow Packets/s"] = np.nan   # imputer must handle this
    preds = bundle["pipeline"].predict(new_flows[bundle["features"]])
    assert len(preds) == 3
    assert set(preds) <= {0, 1}


def test_model_learns_the_mock_pattern_and_report_is_written(mock_dirs):
    raw, models, docs = mock_dirs
    train("core", raw_dir=raw, model_dir=models)
    result = evaluate("core", raw_dir=raw, model_dir=models, report_dir=docs)

    assert result["report"]["accuracy"] > 0.95
    assert result["auc"] > 0.95
    assert result["confusion_matrix"].shape == (2, 2)
    assert set(result["per_type"]["type"]) == {"BENIGN", "DDoS", "PortScan"}
    assert result["report_path"].is_file()
    assert "Limitations" in result["report_path"].read_text(encoding="utf-8")
    metrics_path = docs / "metrics.json"
    assert metrics_path.is_file()
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    assert metrics["model_name"] == "RandomForestClassifier"
    assert metrics["feature_set"] == "core"
    assert len(metrics["confusion_matrix"]) == 2


def test_unvalidated_feature_sets_are_rejected(mock_dirs):
    raw, models, _ = mock_dirs
    for name in ("core_flags", "core_port"):
        with pytest.raises(ValueError, match="Unknown feature set"):
            train(name, raw_dir=raw, model_dir=models)


def test_unknown_feature_set_raises(mock_dirs):
    raw, models, _ = mock_dirs
    with pytest.raises(ValueError):
        train("nonsense", raw_dir=raw, model_dir=models)


def test_evaluate_without_trained_model_raises(mock_dirs):
    raw, models, docs = mock_dirs
    with pytest.raises(FileNotFoundError):
        evaluate("core", raw_dir=raw, model_dir=models, report_dir=docs)


def test_predict_returns_contract_and_schema_validation(mock_dirs):
    raw, models, _ = mock_dirs
    train("core", raw_dir=raw, model_dir=models)

    flows = pd.DataFrame([{feature: 1.0 for feature in FEATURES}] * 2)
    predictions = predict(
        flows,
        feature_set="core",
        model_path_value=models / "rf_core.joblib",
    )

    assert len(predictions) == 2
    assert set(predictions["predicted_label"]) <= {"BENIGN", "ATTACK"}
    assert predictions["model_score"].between(0.0, 1.0).all()
    assert predictions["anomaly_score"].isna().all()
    assert predictions["threshold"].eq(0.5).all()
    assert predictions["status"].eq("ok").all()
    assert all(len(items) == 3 for items in predictions["top_features"])
    assert load_model_features() == FEATURES

    flows_with_infinity = flows.copy()
    flows_with_infinity.loc[0, FEATURES[3]] = np.inf
    infinity_predictions = predict(
        flows_with_infinity,
        feature_set="core",
        model_path_value=models / "rf_core.joblib",
    )
    assert len(infinity_predictions) == 2

    custom_threshold = predict(
        flows,
        feature_set="core",
        model_path_value=models / "rf_core.joblib",
        threshold=0.0,
    )
    assert custom_threshold["is_flagged"].all()
    assert custom_threshold["predicted_label"].eq("ATTACK").all()

    identified_flows = flows.assign(flow_id=["flow-a", "flow-b"])
    identified_predictions = predict(
        identified_flows,
        feature_set="core",
        model_path_value=models / "rf_core.joblib",
    )
    assert identified_predictions["flow_id"].tolist() == ["flow-a", "flow-b"]

    with pytest.raises(PredictionSchemaError, match="missing columns"):
        predict(
            flows.drop(columns=[FEATURES[0]]),
            feature_set="core",
            model_path_value=models / "rf_core.joblib",
        )

    extra = flows.assign(extra_column=1)
    with pytest.raises(PredictionSchemaError, match="unexpected/extra columns"):
        predict(
            extra,
            feature_set="core",
            model_path_value=models / "rf_core.joblib",
        )

    reversed_flows = flows.loc[:, list(reversed(FEATURES))]
    with pytest.raises(PredictionSchemaError, match="incorrect column order"):
        predict(
            reversed_flows,
            feature_set="core",
            model_path_value=models / "rf_core.joblib",
        )

    with pytest.raises(PredictionSchemaError, match="non-numeric feature columns"):
        predict(
            flows.assign(**{FEATURES[0]: ["bad"] * len(flows)}),
            feature_set="core",
            model_path_value=models / "rf_core.joblib",
        )