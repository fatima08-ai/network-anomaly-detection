"""Preprocessing (Role 3).

Turns the raw CIC-IDS2017 CSVs in data/raw/ into a clean feature table (X),
a binary target (y) and the original attack type per row.

Cleaning steps (in this order):
    1. strip spaces from column names
    2. replace +/- infinity with NaN          (inf comes from division by zero)
    3. drop rows with a negative Flow Duration (impossible values)
    4. keep only the chosen features + Label, drop rows with a negative feature value
    5. drop duplicate rows (so identical rows cannot land in both train and test)

NaN values are NOT filled here. The fill value (median) must be learned from
the training rows only, so it lives inside the scikit-learn pipeline in
ml/train.py. That also makes the same fill apply automatically at prediction time.

Run a summary from the repo root:
    python -m ml.preprocess
"""

from __future__ import annotations

import logging
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

logger = logging.getLogger(__name__)

RAW_DIR = Path("data/raw")
LABEL_COL = "Label"
BENIGN_LABEL = "BENIGN"

# ---------------------------------------------------------------------------
# Feature sets (names are the exact CIC-IDS2017 column names, spaces stripped).
#
# CORE = features Role 2's extractor can compute AND whose unit/formula agree
# with the dataset (see Role 2's compatibility_table.md). Time unit: microseconds.
FEATURES: list[str] = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Packets/s",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "Down/Up Ratio",
]

# In the dataset these are 0/1 in every row; Role 2's extractor counts packets.
# Not comparable yet, so they are NOT in the default model (see compatibility
# table, note A). Kept here for the "with flags" experiment.
FLAG_FEATURES: list[str] = [
    "SYN Flag Count",
    "ACK Flag Count",
    "FIN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
]

# Need a payload_length field from Role 1 before Role 2 can compute them.
SIZE_FEATURES: list[str] = [
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Packet Length Mean",
    "Packet Length Std",
    "Flow Bytes/s",
]

FEATURE_SETS: dict[str, list[str]] = {"core": FEATURES}

# One fixed split so train.py and evaluate.py always see the same test rows.
TEST_SIZE = 0.2
SPLIT_SEED = 42


def _read_csv(path: Path) -> pd.DataFrame:
    """Some CIC-IDS2017 files are not valid UTF-8, so fall back to latin-1."""
    try:
        return pd.read_csv(path, low_memory=False)
    except UnicodeDecodeError:
        return pd.read_csv(path, encoding="latin-1", low_memory=False)


def load_raw(raw_dir: str | Path = RAW_DIR) -> pd.DataFrame:
    """Load and concatenate every .csv in raw_dir."""
    raw_dir = Path(raw_dir)
    files = sorted(raw_dir.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No .csv files found in {raw_dir.resolve()}")
    frames = []
    for f in files:
        df = _read_csv(f)
        df.columns = df.columns.str.strip()
        logger.info("loaded %s: %d rows", f.name, len(df))
        frames.append(df)
    return pd.concat(frames, ignore_index=True)


def clean(df: pd.DataFrame) -> pd.DataFrame:
    """Steps 1-3: tidy names, inf -> NaN, drop negative durations."""
    df = df.copy()
    df.columns = df.columns.str.strip()

    numeric_cols = df.select_dtypes(include="number").columns
    df[numeric_cols] = df[numeric_cols].replace([np.inf, -np.inf], np.nan)

    if "Flow Duration" in df.columns:
        df = df[~(df["Flow Duration"] < 0)]
    return df.reset_index(drop=True)


def prepare_dataset(
    raw_dir: str | Path = RAW_DIR,
    features: list[str] | None = None,
) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    """Run the full preprocessing.

    Returns:
        X            DataFrame of the chosen features (may still contain NaN)
        y            Series, 0 = BENIGN, 1 = ATTACK
        attack_type  Series with the original label (BENIGN, DDoS, PortScan, ...)
    """
    features = list(FEATURES if features is None else features)

    df = clean(load_raw(raw_dir))

    missing = [c for c in features + [LABEL_COL] if c not in df.columns]
    if missing:
        raise KeyError(f"Columns missing from the data: {missing}")

    df = df[features + [LABEL_COL]]

    # CICFlowMeter quirk: some flows have negative times. None of our features
    # can legitimately be negative, and Role 2's extractor never produces
    # negatives, so these rows are errors.
    negative = (df[features] < 0).any(axis=1)
    if negative.any():
        logger.info("dropped %d rows with a negative value in a feature", int(negative.sum()))
    df = df[~negative]

    before = len(df)
    df = df.drop_duplicates().reset_index(drop=True)
    logger.info("dropped %d duplicate rows (%d remain)", before - len(df), len(df))

    attack_type = df[LABEL_COL].astype(str).str.strip()
    y = (attack_type != BENIGN_LABEL).astype(int)
    X = df[features]
    return X, y, attack_type


def split_data(
    X: pd.DataFrame,
    y: pd.Series,
    attack_type: pd.Series,
    test_size: float = TEST_SIZE,
    random_state: int = SPLIT_SEED,
):
    """Stratified train/test split.

    Stratifying on attack_type keeps the share of every attack type the same
    in train and test. Returns:
        X_train, X_test, y_train, y_test, type_train, type_test
    """
    n_splits = round(1 / test_size)
    if n_splits < 2 or not np.isclose(1 / n_splits, test_size):
        raise ValueError("test_size must be the reciprocal of an integer for grouped splitting")

    # Keep identical feature vectors together, even if they carry conflicting
    # labels, so the same observation cannot appear in both partitions.
    groups = pd.util.hash_pandas_object(X, index=False).to_numpy()
    splitter = StratifiedGroupKFold(
        n_splits=n_splits,
        shuffle=True,
        random_state=random_state,
    )
    train_indices, test_indices = next(splitter.split(X, attack_type, groups))
    return (
        X.iloc[train_indices],
        X.iloc[test_indices],
        y.iloc[train_indices],
        y.iloc[test_indices],
        attack_type.iloc[train_indices],
        attack_type.iloc[test_indices],
    )


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    X, y, attack_type = prepare_dataset()

    print(f"\nX shape: {X.shape[0]:,} rows x {X.shape[1]} features")
    print("\nbinary target (0 = BENIGN, 1 = ATTACK):")
    print(y.value_counts().to_string())
    print("\nattack types:")
    print(attack_type.value_counts().to_string())

    nan_by_col = X.isna().sum()
    nan_by_col = nan_by_col[nan_by_col > 0]
    print("\nNaN per feature (filled later, inside the pipeline):")
    print(nan_by_col.to_string() if len(nan_by_col) else "none")


if __name__ == "__main__":
    main()