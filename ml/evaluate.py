"""Evaluate a trained model on the held-out test rows (Role 3).

Run from the repo root:
    python -m ml.evaluate                       # evaluates models/rf_core.joblib

Prints and saves (docs/model_report_<feature-set>.md):
    - precision / recall / F1 per class
    - confusion matrix
    - detection rate per attack type and false-positive rate on benign traffic
    - top feature importances
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_auc_score,
)

from ml.preprocess import RAW_DIR, prepare_dataset, split_data
from ml.train import MODEL_DIR, model_path

DOCS_DIR = Path("docs")


def evaluate(
    feature_set: str = "core",
    raw_dir: str | Path = RAW_DIR,
    model_dir: str | Path = MODEL_DIR,
    report_dir: str | Path = DOCS_DIR,
) -> dict:
    """Score the saved model on the test split; write a Markdown report."""
    path = model_path(feature_set, model_dir)
    if not path.is_file():
        raise FileNotFoundError(f"{path} not found. Train first: python -m ml.train --feature-set {feature_set}")

    bundle = joblib.load(path)
    pipeline, features = bundle["pipeline"], bundle["features"]

    X, y, attack_type = prepare_dataset(raw_dir, features=features)
    _, X_test, _, y_test, _, type_test = split_data(
        X, y, attack_type,
        test_size=bundle["test_size"], random_state=bundle["split_seed"],
    )

    pred = pipeline.predict(X_test)
    proba = pipeline.predict_proba(X_test)[:, 1]

    report = classification_report(
        y_test, pred, target_names=["BENIGN", "ATTACK"], digits=4, output_dict=True,
    )
    report_text = classification_report(
        y_test, pred, target_names=["BENIGN", "ATTACK"], digits=4,
    )
    cm = confusion_matrix(y_test, pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    auc = roc_auc_score(y_test, proba)

    # Per original label: attacks -> detection rate (recall); benign -> false-positive rate
    rows = []
    for t in sorted(type_test.unique()):
        mask = (type_test == t).to_numpy()
        flagged = float(np.mean(pred[mask] == 1))
        rows.append({
            "type": t,
            "test_rows": int(mask.sum()),
            "metric": "false-positive rate" if t == "BENIGN" else "detection rate",
            "value": flagged,
        })
    per_type = pd.DataFrame(rows)

    forest = pipeline.named_steps["forest"]
    importances = (
        pd.Series(forest.feature_importances_, index=features)
        .sort_values(ascending=False)
    )

    # ---- print ----
    print(f"\nModel: {path}   (feature set: {feature_set}, {len(features)} features)")
    print(f"Test rows: {len(X_test):,}\n")
    print(report_text)
    print("Confusion matrix (rows = true, columns = predicted):")
    print(pd.DataFrame(cm, index=["true BENIGN", "true ATTACK"],
                       columns=["pred BENIGN", "pred ATTACK"]).to_string())
    print(f"\nROC AUC: {auc:.4f}")
    print("\nPer original label:")
    print(per_type.assign(value=per_type["value"].map("{:.4%}".format)).to_string(index=False))
    print("\nFeature importances (top 10):")
    print(importances.head(10).round(4).to_string())

    # ---- markdown report ----
    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    md = report_dir / f"model_report_{feature_set}.md"
    lines = [
        f"# Model report: Random Forest, feature set `{feature_set}`",
        "",
        f"- Features ({len(features)}): " + ", ".join(f"`{f}`" for f in features),
        f"- Training rows: {bundle['n_train']:,}   Test rows: {len(X_test):,}",
        f"- Split: {bundle['split_strategy']}   Class weight: {bundle['class_weight']}",
        f"- Trained: {bundle['trained_at']}   scikit-learn {bundle['sklearn_version']}",
        "",
        "## Precision / recall / F1 (test set)",
        "```",
        report_text.rstrip(),
        "```",
        "",
        "## Confusion matrix (rows = true, columns = predicted)",
        "",
        "| | pred BENIGN | pred ATTACK |",
        "|---|---|---|",
        f"| **true BENIGN** | {tn:,} | {fp:,} |",
        f"| **true ATTACK** | {fn:,} | {tp:,} |",
        "",
        f"ROC AUC: {auc:.4f}",
        "",
        "## Per original label",
        "",
        "| Label | Test rows | Metric | Value |",
        "|---|---|---|---|",
        *[f"| {r.type} | {r.test_rows:,} | {r.metric} | {r.value:.4%} |"
          for r in per_type.itertuples()],
        "",
        "## Feature importances (impurity based)",
        "",
        "| Feature | Importance |",
        "|---|---|",
        *[f"| {n} | {v:.4f} |" for n, v in importances.items()],
        "",
        "## Limitations",
        "",
        "- Test rows come from the same CIC-IDS2017 capture days as the training rows, "
        "so these scores show how well the model separates this dataset, not how it "
        "will behave on other networks.",
        "- Identical feature vectors are grouped into one split partition. Near-identical "
        "vectors are not guaranteed to be grouped, and cross-day generalization has not "
        "been measured.",
        "- Only two attack types (DDoS, PortScan) are present; other attacks are untested.",
        "- Live flows come from our own extractor, whose numbers are not identical to "
        "CICFlowMeter's (see Role 2's compatibility table).",
        "",
    ]
    md.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nReport saved to {md}")

    metrics_path = report_dir / "metrics.json"
    metrics = {
        "model_name": "RandomForestClassifier",
        "model_version": bundle["trained_at"],
        "feature_set": feature_set,
        "features": features,
        "n_train": bundle["n_train"],
        "n_test": int(len(X_test)),
        "test_size": bundle["test_size"],
        "split_strategy": bundle["split_strategy"],
        "split_seed": bundle["split_seed"],
        "class_weight": bundle["class_weight"],
        "classes": ["BENIGN", "ATTACK"],
        "classification_report": report,
        "confusion_matrix": cm.tolist(),
        "roc_auc": float(auc),
        "threshold": 0.5,
        "per_original_label": per_type.to_dict(orient="records"),
        "feature_importances": {
            name: float(value) for name, value in importances.items()
        },
        "sklearn_version": bundle["sklearn_version"],
        "trained_at": bundle["trained_at"],
    }
    metrics_path.write_text(
        json.dumps(metrics, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Metrics saved to {metrics_path}")

    return {
        "report": report, "confusion_matrix": cm, "auc": auc,
        "per_type": per_type, "importances": importances, "report_path": md,
    }


def main() -> None:
    logging.basicConfig(level=logging.WARNING)
    parser = argparse.ArgumentParser(description="Evaluate a trained model.")
    parser.add_argument("--feature-set", default="core")
    parser.add_argument("--raw-dir", default=str(RAW_DIR))
    parser.add_argument("--model-dir", default=str(MODEL_DIR))
    args = parser.parse_args()
    evaluate(args.feature_set, args.raw_dir, args.model_dir)


if __name__ == "__main__":
    main()