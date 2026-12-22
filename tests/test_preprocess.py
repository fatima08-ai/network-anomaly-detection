"""Tests for ml/preprocess.py using small mock CSVs shaped like CIC-IDS2017
(leading spaces in headers, inf values, negative durations, duplicate rows).
These are synthetic test rows, not real traffic."""

import numpy as np
import pandas as pd
import pytest

from ml.preprocess import (
    FEATURES,
    FLAG_FEATURES,
    SIZE_FEATURES,
    clean,
    load_raw,
    prepare_dataset,
    split_data,
)


def _make_mock_csv(path, n=200, seed=0, labels=("BENIGN", "DDoS")):
    rng = np.random.default_rng(seed)
    data = {f: rng.random(n) * 1000 for f in FEATURES + FLAG_FEATURES + SIZE_FEATURES}
    data["Destination Port"] = rng.integers(1, 65535, n)
    data["Init_Win_bytes_forward"] = rng.integers(-1, 5000, n)
    data["Label"] = rng.choice(labels, n)
    df = pd.DataFrame(data)

    df.loc[0, "Flow Packets/s"] = np.inf           # division-by-zero artefact
    df.loc[1, "Flow Duration"] = -5.0              # impossible value
    df = pd.concat([df, df.iloc[10:20]], ignore_index=True)  # 10 exact duplicates

    # mimic CIC-IDS2017: some headers start with a space
    df = df.rename(columns={"Label": " Label", "Flow Duration": " Flow Duration"})
    df.to_csv(path, index=False)
    return df


def test_clean_strips_names_inf_and_negative_duration(tmp_path):
    _make_mock_csv(tmp_path / "a.csv")
    cleaned = clean(load_raw(tmp_path))

    assert "Flow Duration" in cleaned.columns and " Flow Duration" not in cleaned.columns
    assert "Label" in cleaned.columns
    assert not np.isinf(cleaned.select_dtypes("number")).any().any()
    assert (cleaned["Flow Duration"] >= 0).all()
    assert cleaned["Flow Packets/s"].isna().sum() == 1     # the inf became NaN


def test_prepare_dataset_drops_duplicates_and_negative(tmp_path):
    _make_mock_csv(tmp_path / "a.csv", n=200)               # 210 rows written
    X, y, attack_type = prepare_dataset(tmp_path)

    # 210 rows - 1 negative-duration row - 10 duplicates = 199
    assert len(X) == len(y) == len(attack_type) == 199
    assert not X.assign(Label=attack_type).duplicated().any()


def test_features_only_and_no_destination_port_by_default(tmp_path):
    _make_mock_csv(tmp_path / "a.csv")
    X, _, _ = prepare_dataset(tmp_path)

    assert list(X.columns) == FEATURES
    assert "Destination Port" not in X.columns
    assert "Init_Win_bytes_forward" not in X.columns
    assert not set(FLAG_FEATURES) & set(X.columns)
    assert not set(SIZE_FEATURES) & set(X.columns)


def test_rows_with_negative_feature_value_are_dropped(tmp_path):
    df = _make_mock_csv(tmp_path / "a.csv", n=200)
    df.loc[50, "Flow IAT Min"] = -7.0                       # CICFlowMeter quirk
    df.to_csv(tmp_path / "a.csv", index=False)
    X, _, _ = prepare_dataset(tmp_path)

    assert len(X) == 198                                    # 199 - the new negative row
    assert (X.fillna(0) >= 0).all().all()                   # no negatives remain


def test_binary_target_mapping(tmp_path):
    _make_mock_csv(tmp_path / "a.csv", labels=("BENIGN", "DDoS", "PortScan"))
    _, y, attack_type = prepare_dataset(tmp_path)

    assert set(y.unique()) <= {0, 1}
    assert (y[attack_type == "BENIGN"] == 0).all()
    assert (y[attack_type != "BENIGN"] == 1).all()
    assert set(attack_type.unique()) == {"BENIGN", "DDoS", "PortScan"}


def test_multiple_files_are_combined(tmp_path):
    _make_mock_csv(tmp_path / "a.csv", seed=1)
    _make_mock_csv(tmp_path / "b.csv", seed=2, labels=("BENIGN", "PortScan"))
    X, _, attack_type = prepare_dataset(tmp_path)
    assert {"DDoS", "PortScan"} <= set(attack_type.unique())
    assert len(X) > 300


def test_missing_feature_raises_clear_error(tmp_path):
    df = _make_mock_csv(tmp_path / "a.csv")
    df.drop(columns=["Flow IAT Mean"]).to_csv(tmp_path / "a.csv", index=False)
    with pytest.raises(KeyError, match="Flow IAT Mean"):
        prepare_dataset(tmp_path)


def test_no_csv_files_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_raw(tmp_path)


def test_split_is_stratified_and_has_no_row_overlap(tmp_path):
    _make_mock_csv(tmp_path / "a.csv", n=500, labels=("BENIGN", "DDoS", "PortScan"))
    X, y, t = prepare_dataset(tmp_path)
    X_tr, X_te, _, _, t_tr, t_te = split_data(X, y, t, test_size=0.2)

    assert len(X_tr) + len(X_te) == len(X)
    # each attack type keeps roughly the same share in train and test
    share_tr = t_tr.value_counts(normalize=True)
    share_te = t_te.value_counts(normalize=True)
    assert (share_tr - share_te).abs().max() < 0.03
    # no identical (features + label) row appears in both sets
    tr = X_tr.assign(Label=t_tr.values)
    te = X_te.assign(Label=t_te.values)
    assert len(tr.merge(te, how="inner")) == 0


def test_identical_feature_vectors_stay_in_one_split(tmp_path):
    _make_mock_csv(tmp_path / "a.csv", n=200, labels=("BENIGN", "DDoS"))
    X, y, attack_type = prepare_dataset(tmp_path)
    X = pd.concat([X, X.iloc[[0]]], ignore_index=True)
    y = pd.concat([y, pd.Series([1 - int(y.iloc[0])])], ignore_index=True)
    attack_type = pd.concat(
        [attack_type, pd.Series(["DDoS" if attack_type.iloc[0] == "BENIGN" else "BENIGN"])],
        ignore_index=True,
    )

    X_train, X_test, _, _, _, _ = split_data(X, y, attack_type)
    train_groups = set(pd.util.hash_pandas_object(X_train, index=False))
    test_groups = set(pd.util.hash_pandas_object(X_test, index=False))
    assert train_groups.isdisjoint(test_groups)