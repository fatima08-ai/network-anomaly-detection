import json

import pandas as pd
import pytest

from traffic_analysis.flow_extractor import build_flows, compute_features
from traffic_analysis.schema import DEFAULT_SCHEMA_PATH, load_feature_names, select_model_features


def pkt(t, s, d, sp, dp, flags=None, proto="TCP"):
    return dict(timestamp=t, src_ip=s, dst_ip=d, protocol=proto, length=60,
                src_port=sp, dst_port=dp, tcp_flags=flags, dns_query=None, dns_is_response=None)


def make_features():
    rows = [pkt(0.0, "A", "B", 5000, 80, "S"), pkt(0.1, "B", "A", 80, 5000, "SA"),
            pkt(0.2, "A", "B", 5000, 80, "A")]
    return compute_features(build_flows(pd.DataFrame(rows)))


def test_schema_has_unique_names_and_positions_in_order():
    with open(DEFAULT_SCHEMA_PATH, encoding="utf-8") as f:
        features = json.load(f)["features"]
    assert [x["position"] for x in features] == list(range(1, len(features) + 1))
    names = [x["name"] for x in features]
    assert len(names) == len(set(names))


def test_every_feature_has_type_unit_and_formula():
    with open(DEFAULT_SCHEMA_PATH, encoding="utf-8") as f:
        for item in json.load(f)["features"]:
            assert item["type"] in ("int", "float")
            assert item["unit"] and item["formula"]


def test_extractor_output_matches_schema_names_and_order():
    selected = select_model_features(make_features())
    assert list(selected.columns) == load_feature_names()


def test_missing_feature_column_raises_clear_error():
    broken = make_features().drop(columns=["Flow IAT Std"])
    with pytest.raises(ValueError, match="Flow IAT Std"):
        select_model_features(broken)


def test_unsupported_features_are_not_in_schema():
    names = load_feature_names()
    assert "Flow Bytes/s" not in names and "Packet Length Mean" not in names