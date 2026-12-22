"""Validate Role 2 extractor features against identity-bearing same-flow data.

This module intentionally refuses to claim same-flow validation when the input
CSV has no packet identities or timestamps. It requires enough data to join an
enriched CIC-IDS2017 or CICFlowMeter row to an extracted flow.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from ml.preprocess import FEATURES
from packet_capture.packet_reader import read_pcap_df
from traffic_analysis.flow_extractor import build_flows, compute_features


class ValidationInputError(ValueError):
    """Raised when same-flow validation inputs are missing or ambiguous."""


def _first_column(df: pd.DataFrame, candidates: tuple[str, ...]) -> str | None:
    normalized = {str(column).strip().lower(): column for column in df.columns}
    for candidate in candidates:
        if candidate.lower() in normalized:
            return normalized[candidate.lower()]
    return None


def _timestamp_seconds(values: pd.Series) -> pd.Series:
    numeric = pd.to_numeric(values, errors="coerce")
    if numeric.notna().all():
        magnitudes = numeric.abs()
        result = numeric.astype("float64").copy()
        result.loc[magnitudes >= 1e17] = numeric.loc[magnitudes >= 1e17] / 1e9
        result.loc[(magnitudes >= 1e14) & (magnitudes < 1e17)] = (
            numeric.loc[(magnitudes >= 1e14) & (magnitudes < 1e17)] / 1e6
        )
        result.loc[(magnitudes >= 1e11) & (magnitudes < 1e14)] = (
            numeric.loc[(magnitudes >= 1e11) & (magnitudes < 1e14)] / 1e3
        )
        return result

    parsed = pd.to_datetime(values, errors="coerce", utc=True)
    seconds = parsed.map(lambda value: value.timestamp() if pd.notna(value) else np.nan)
    return pd.Series(seconds, index=values.index, dtype="float64")


def normalize_dataset_for_matching(dataset: pd.DataFrame) -> pd.DataFrame:
    """Validate and normalize identity-bearing columns needed for a join."""
    if dataset is None or dataset.empty:
        raise ValidationInputError("dataset table is empty")

    columns = {
        "source_ip": _first_column(dataset, ("Source IP", "Src IP", "src_ip")),
        "destination_ip": _first_column(dataset, ("Destination IP", "Dst IP", "dst_ip")),
        "source_port": _first_column(dataset, ("Source Port", "Src Port", "src_port")),
        "destination_port": _first_column(
            dataset, ("Destination Port", "Dst Port", "dst_port")
        ),
        "protocol": _first_column(dataset, ("Protocol", "protocol")),
        "timestamp": _first_column(
            dataset, ("Timestamp", "Flow Timestamp", "Start Time", "start_time")
        ),
    }

    missing = [name for name, column in columns.items() if column is None]
    if missing:
        raise ValidationInputError(
            "same-flow dataset is missing identity columns: " + ", ".join(missing)
        )

    clean = pd.DataFrame(index=dataset.index)
    clean["source_ip"] = dataset[columns["source_ip"]].astype(str).str.strip()
    clean["destination_ip"] = dataset[columns["destination_ip"]].astype(str).str.strip()
    clean["source_port"] = pd.to_numeric(
        dataset[columns["source_port"]], errors="coerce"
    )
    clean["destination_port"] = pd.to_numeric(
        dataset[columns["destination_port"]], errors="coerce"
    )
    clean["protocol"] = dataset[columns["protocol"]].astype(str).str.strip().str.upper()
    clean["timestamp"] = _timestamp_seconds(dataset[columns["timestamp"]])

    protocol_map = {
        "6": "TCP",
        "17": "UDP",
        "1": "ICMP",
        "TCP": "TCP",
        "UDP": "UDP",
        "ICMP": "ICMP",
    }
    clean["protocol"] = clean["protocol"].map(protocol_map).fillna(clean["protocol"])

    required_values = [
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "timestamp",
    ]
    invalid = clean[required_values].isna().any(axis=1)
    if invalid.any():
        raise ValidationInputError(
            f"same-flow dataset has {int(invalid.sum())} rows with missing identity values"
        )

    clean["source_port"] = clean["source_port"].astype(int)
    clean["destination_port"] = clean["destination_port"].astype(int)
    clean["dataset_index"] = dataset.index
    return clean


def _canonical_key(source_ip, source_port, destination_ip, destination_port, protocol):
    a = (str(source_ip), int(source_port))
    b = (str(destination_ip), int(destination_port))
    low, high = sorted((a, b))
    return (low, high, str(protocol).upper())


def validate_flows(
    packet_flows: pd.DataFrame,
    dataset: pd.DataFrame,
    timestamp_tolerance_s: float = 1.0,
    relative_tolerance: float = 0.01,
    absolute_tolerance: float = 1.0,
) -> dict:
    """Match identity-bearing dataset rows to extracted flows and compare features."""
    if packet_flows is None or packet_flows.empty:
        raise ValidationInputError("extractor produced no flows")

    normalized = normalize_dataset_for_matching(dataset)
    extracted = packet_flows.copy()
    if "Flow Duration" not in extracted.columns:
        extracted = compute_features(extracted)
    extracted["timestamp"] = pd.to_numeric(extracted["start_time"], errors="coerce")

    comparisons = []
    used_extracted = set()

    for _, row in normalized.iterrows():
        key = _canonical_key(
            row["source_ip"],
            row["source_port"],
            row["destination_ip"],
            row["destination_port"],
            row["protocol"],
        )
        candidates = []
        for index, flow in extracted.iterrows():
            if index in used_extracted:
                continue
            flow_key = _canonical_key(
                flow["src_ip"],
                flow["src_port"],
                flow["dst_ip"],
                flow["dst_port"],
                flow["protocol"],
            )
            if flow_key != key:
                continue
            time_difference = abs(float(flow["start_time"]) - float(row["timestamp"]))
            if time_difference <= timestamp_tolerance_s:
                candidates.append((time_difference, index, flow))

        if not candidates:
            comparisons.append({
                "dataset_index": int(row["dataset_index"]),
                "match_status": "unmatched",
                "feature_comparison": {},
            })
            continue

        _, index, flow = min(candidates, key=lambda candidate: candidate[0])
        used_extracted.add(index)
        feature_comparison = {}
        for feature in FEATURES:
            if feature not in dataset.columns:
                feature_comparison[feature] = {
                    "status": "not_available",
                    "dataset_value": None,
                    "extractor_value": None,
                }
                continue

            dataset_value = pd.to_numeric(
                dataset.loc[row["dataset_index"], feature], errors="coerce"
            )
            extractor_value = pd.to_numeric(
                flow[feature], errors="coerce"
            ) if feature in flow.index else np.nan

            if pd.isna(dataset_value) or pd.isna(extractor_value):
                status = "not_available"
            else:
                difference = abs(float(dataset_value) - float(extractor_value))
                scale = max(abs(float(dataset_value)), abs(float(extractor_value)), 1.0)
                status = (
                    "match"
                    if difference <= absolute_tolerance + relative_tolerance * scale
                    else "differs"
                )
            feature_comparison[feature] = {
                "status": status,
                "dataset_value": None if pd.isna(dataset_value) else float(dataset_value),
                "extractor_value": None if pd.isna(extractor_value) else float(extractor_value),
            }

        comparisons.append({
            "dataset_index": int(row["dataset_index"]),
            "extractor_flow_id": int(flow["flow_id"]),
            "match_status": "matched",
            "timestamp_difference_s": float(min(candidates, key=lambda candidate: candidate[0])[0]),
            "feature_comparison": feature_comparison,
        })

    matched = sum(item["match_status"] == "matched" for item in comparisons)
    unmatched = sum(item["match_status"] == "unmatched" for item in comparisons)
    all_statuses = [
        comparison["status"]
        for item in comparisons
        for comparison in item["feature_comparison"].values()
    ]
    feature_counts = {
        feature: {
            "match": sum(
                item["feature_comparison"].get(feature, {}).get("status") == "match"
                for item in comparisons
            ),
            "differs": sum(
                item["feature_comparison"].get(feature, {}).get("status") == "differs"
                for item in comparisons
            ),
            "not_available": sum(
                item["feature_comparison"].get(feature, {}).get("status") == "not_available"
                for item in comparisons
            ),
        }
        for feature in FEATURES
    }

    return {
        "status": "completed" if matched > 0 else "no_same_flows_matched",
        "dataset_rows_checked": len(comparisons),
        "matched_flows": matched,
        "unmatched_flows": unmatched,
        "feature_counts": feature_counts,
        "match_percentage": (
            100.0 * sum(status == "match" for status in all_statuses) / len(all_statuses)
            if all_statuses else 0.0
        ),
        "timestamp_tolerance_s": timestamp_tolerance_s,
        "relative_tolerance": relative_tolerance,
        "absolute_tolerance": absolute_tolerance,
        "comparisons": comparisons,
    }


def validate_from_files(
    pcap_path: str | Path,
    dataset_path: str | Path,
    timestamp_tolerance_s: float = 1.0,
    relative_tolerance: float = 0.01,
    absolute_tolerance: float = 1.0,
) -> dict:
    """Read a capture and identity-bearing dataset, then compare same flows."""
    packet_records = read_pcap_df(pcap_path)
    packet_flows = build_flows(packet_records)
    packet_flows = compute_features(packet_flows)

    dataset_path = Path(dataset_path)
    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")
    dataset = pd.read_csv(dataset_path, low_memory=False)
    dataset.columns = dataset.columns.str.strip()
    return validate_flows(
        packet_flows,
        dataset,
        timestamp_tolerance_s=timestamp_tolerance_s,
        relative_tolerance=relative_tolerance,
        absolute_tolerance=absolute_tolerance,
    )


def write_validation_report(result: dict, output_dir: str | Path = "docs") -> tuple[Path, Path]:
    """Write machine-readable JSON and Markdown reports."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "extractor_validation.json"
    md_path = output_dir / "extractor_validation.md"

    json_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# Extractor-versus-CICFlowMeter validation",
        "",
        f"- Status: `{result['status']}`",
        f"- Dataset rows checked: {result['dataset_rows_checked']}",
        f"- Matched flows: {result['matched_flows']}",
        f"- Unmatched flows: {result['unmatched_flows']}",
        f"- Timestamp tolerance: {result['timestamp_tolerance_s']} seconds",
        "",
        "## Feature comparison",
        "",
        "| Feature | Match | Differs | Not available |",
        "|---|---:|---:|---:|",
    ]
    for feature, counts in result["feature_counts"].items():
        lines.append(
            f"| {feature} | {counts['match']} | {counts['differs']} | "
            f"{counts['not_available']} |"
        )

    lines.extend([
        "",
        "## Interpretation",
        "",
        "- `completed` means identity-bearing same-flow rows were matched.",
        "- `no_same_flows_matched` means no row-by-row extractor claim can be made.",
        "- This report never converts formula-only checks into same-flow proof.",
        "",
    ])
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, md_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate extracted flows against identity-bearing CICFlowMeter rows."
    )
    parser.add_argument("--pcap", required=True, help="matching .pcap or .pcapng capture")
    parser.add_argument("--dataset", required=True, help="identity-bearing matching-flow CSV")
    parser.add_argument("--timestamp-tolerance", type=float, default=1.0)
    parser.add_argument("--relative-tolerance", type=float, default=0.01)
    parser.add_argument("--absolute-tolerance", type=float, default=1.0)
    parser.add_argument("--output-dir", default="docs")
    args = parser.parse_args()

    result = validate_from_files(
        args.pcap,
        args.dataset,
        timestamp_tolerance_s=args.timestamp_tolerance,
        relative_tolerance=args.relative_tolerance,
        absolute_tolerance=args.absolute_tolerance,
    )
    json_path, md_path = write_validation_report(result, args.output_dir)
    print(
        f"Validation status: {result['status']} "
        f"(matched {result['matched_flows']} of {result['dataset_rows_checked']} rows)"
    )
    print(f"JSON: {json_path}")
    print(f"Markdown: {md_path}")


if __name__ == "__main__":
    main()
