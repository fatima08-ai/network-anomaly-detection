"""Train the Random Forest (Role 3).

Run from the repo root:
    python -m ml.train                         # default: the 13 "core" features

What it does:
    1. preprocess the CSVs in data/raw (ml/preprocess.py)
    2. stratified grouped 80/20 split (identical feature vectors stay together)
    3. fit a Pipeline = [median imputer -> Random Forest] on the TRAIN rows only
    4. save pipeline + metadata to models/rf_<feature-set>.joblib

The imputer fills NaN (e.g. Flow Packets/s of a zero-duration flow) with the
median of the TRAINING rows. Because it is inside the pipeline, the same fill
is applied automatically when predict.py scores new flows.
"""

from __future__ import annotations

import argparse
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from ml.preprocess import (
    FEATURE_SETS,
    RAW_DIR,
    SPLIT_SEED,
    TEST_SIZE,
    prepare_dataset,
    split_data,
)

logger = logging.getLogger(__name__)

MODEL_DIR = Path("models")
CLASS_NAMES = {0: "BENIGN", 1: "ATTACK"}


def build_pipeline(random_state: int = SPLIT_SEED) -> Pipeline:
    """Median imputer followed by a Random Forest."""
    return Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median").set_output(transform="pandas")),
            (
                "forest",
                RandomForestClassifier(
                    n_estimators=100,
                    min_samples_leaf=5,      # keeps trees (and the saved file) small
                    class_weight="balanced",
                    n_jobs=-1,
                    random_state=random_state,
                ),
            ),
        ]
    )


def model_path(feature_set: str, model_dir: str | Path = MODEL_DIR) -> Path:
    return Path(model_dir) / f"rf_{feature_set}.joblib"


def train(
    feature_set: str = "core",
    raw_dir: str | Path = RAW_DIR,
    model_dir: str | Path = MODEL_DIR,
) -> Path:
    """Train on the train split and save the bundle. Returns the saved path."""
    if feature_set not in FEATURE_SETS:
        raise ValueError(f"Unknown feature set {feature_set!r}; choose from {list(FEATURE_SETS)}")
    features = FEATURE_SETS[feature_set]

    X, y, attack_type = prepare_dataset(raw_dir, features=features)
    X_train, X_test, y_train, _, _, _ = split_data(X, y, attack_type)
    logger.info("train rows: %d   test rows: %d   features: %d",
                len(X_train), len(X_test), len(features))

    pipeline = build_pipeline()
    start = time.time()
    pipeline.fit(X_train, y_train)
    logger.info("trained in %.1f s", time.time() - start)

    bundle = {
        "pipeline": pipeline,
        "features": list(features),            # exact names AND order used for training
        "feature_set": feature_set,
        "model_name": "RandomForestClassifier",
        "class_names": CLASS_NAMES,
        "n_train": int(len(X_train)),
        "test_size": TEST_SIZE,
        "split_strategy": "StratifiedGroupKFold; identical feature vectors grouped",
        "split_seed": SPLIT_SEED,
        "class_weight": "balanced",
        "sklearn_version": sklearn.__version__,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }

    out = model_path(feature_set, model_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out, compress=3)
    logger.info("saved %s (%.1f MB)", out, out.stat().st_size / 1e6)
    return out


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(description="Train the Random Forest on CIC-IDS2017.")
    parser.add_argument("--feature-set", default="core", choices=list(FEATURE_SETS))
    parser.add_argument("--raw-dir", default=str(RAW_DIR))
    parser.add_argument("--model-dir", default=str(MODEL_DIR))
    args = parser.parse_args()
    path = train(args.feature_set, args.raw_dir, args.model_dir)
    print(f"\nModel saved to {path}")
    print(f"Next: python -m ml.evaluate --feature-set {args.feature_set}")


if __name__ == "__main__":
    main()