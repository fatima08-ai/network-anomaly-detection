"""Validate Role 2 extractor features against identity-bearing same-flow data.

This module intentionally refuses to claim same-flow validation when the input
CSV has no packet identities or timestamps. It requires enough data to join an
enriched CIC-IDS2017 or CICFlowMeter row to an extracted flow.
"""

from __future__ import annotations

import argparse
import json
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

from ml.fast_capture import read_capture_flows
from ml.preprocess import FEATURES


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


def _restrict_dataset_to_capture_time(
    dataset: pd.DataFrame,
    packet_flows: pd.DataFrame,
    timestamp_tolerance_s: float,
) -> pd.DataFrame:
    """Keep only dataset rows whose timestamps overlap the processed capture."""
    normalized = normalize_dataset_for_matching(dataset)
    capture_start = float(packet_flows["start_time"].min())
    capture_end = float(packet_flows["start_time"].max())
    in_window = normalized["timestamp"].between(
        capture_start - timestamp_tolerance_s,
        capture_end + timestamp_tolerance_s,
    )
    return dataset.loc[normalized.loc[in_window, "dataset_index"]].copy()


def _canonical_key(source_ip, source_port, destination_ip, destination_port, protocol):
    source_port = 0 if pd.isna(source_port) else int(source_port)
    destination_port = 0 if pd.isna(destination_port) else int(destination_port)
    a = (str(source_ip), source_port)
    b = (str(destination_ip), destination_port)
    low, high = sorted((a, b))
    return (low, high, str(protocol).upper())


def validate_flows(
    packet_flows: pd.DataFrame,
    dataset: pd.DataFrame,
    timestamp_tolerance_s: float = 1.0,
    relative_tolerance: float = 0.01,
    absolute_tolerance: float = 1.0,
    capture_packet_limit: int | None = None,
    include_comparisons: bool = True,
) -> dict:
    """Match identity-bearing dataset rows to extracted flows and compare features."""
    if packet_flows is None or packet_flows.empty:
        raise ValidationInputError("extractor produced no flows")

    normalized = normalize_dataset_for_matching(dataset)
    extracted = packet_flows
    missing_features = [feature for feature in FEATURES if feature not in extracted]
    if missing_features:
        raise ValidationInputError(
            "extractor output is missing features: " + ", ".join(missing_features)
        )
    extracted_positions = {
        column: index for index, column in enumerate(extracted.columns, start=1)
    }
    comparisons = []
    used_extracted = set()
    extracted_by_key = defaultdict(list)

    for flow_values in extracted.itertuples(index=True, name=None):
        index = flow_values[0]
        key = _canonical_key(
            flow_values[extracted_positions["src_ip"]],
            flow_values[extracted_positions["src_port"]],
            flow_values[extracted_positions["dst_ip"]],
            flow_values[extracted_positions["dst_port"]],
            flow_values[extracted_positions["protocol"]],
        )
        extracted_by_key[key].append(
            (float(flow_values[extracted_positions["start_time"]]), index, flow_values)
        )

    extracted_times = {}
    for key, candidates_by_time in extracted_by_key.items():
        candidates_by_time.sort(key=lambda candidate: candidate[0])
        extracted_times[key] = [candidate[0] for candidate in candidates_by_time]

    matched = 0
    unmatched = 0
    matched_feature_values = 0
    matching_feature_values = 0
    feature_counts = {
        feature: {"match": 0, "differs": 0, "not_available": 0}
        for feature in FEATURES
    }

    for row in normalized.itertuples(index=False, name=None):
        key = _canonical_key(
            row[0],
            row[2],
            row[1],
            row[3],
            row[4],
        )
        candidates_by_time = extracted_by_key.get(key, [])
        timestamps = extracted_times.get(key, [])
        target = float(row[5])
        position = bisect_left(timestamps, target - timestamp_tolerance_s)
        candidates = []
        for candidate in candidates_by_time[position:]:
            candidate_time, index, flow = candidate
            if candidate_time > target + timestamp_tolerance_s:
                break
            if index in used_extracted:
                continue
            time_difference = abs(candidate_time - target)
            candidates.append((time_difference, index, flow))

        if not candidates:
            unmatched += 1
            if include_comparisons:
                comparisons.append({
                    "dataset_index": int(row[6]),
                    "match_status": "unmatched",
                    "feature_comparison": {},
                })
            continue

        timestamp_difference, index, flow = min(candidates, key=lambda candidate: candidate[0])
        used_extracted.add(index)
        matched += 1
        feature_comparison = {}
        for feature in FEATURES:
            if feature not in dataset.columns:
                status = "not_available"
                dataset_value = extractor_value = None
                feature_counts[feature][status] += 1
                matching_feature_values += 1
                if include_comparisons:
                    feature_comparison[feature] = {
                        "status": status,
                        "dataset_value": dataset_value,
                        "extractor_value": extractor_value,
                    }
                continue

            dataset_value = pd.to_numeric(dataset.loc[row[6], feature], errors="coerce")
            extractor_value = pd.to_numeric(
                flow[extracted_positions[feature]], errors="coerce"
            )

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
            feature_counts[feature][status] += 1
            matching_feature_values += 1
            matched_feature_values += status == "match"
            if include_comparisons:
                feature_comparison[feature] = {
                    "status": status,
                    "dataset_value": None if pd.isna(dataset_value) else float(dataset_value),
                    "extractor_value": None if pd.isna(extractor_value) else float(extractor_value),
                }

        if include_comparisons:
            comparisons.append({
                "dataset_index": int(row[6]),
                "extractor_flow_id": int(flow[extracted_positions["flow_id"]]),
                "match_status": "matched",
                "timestamp_difference_s": float(timestamp_difference),
                "feature_comparison": feature_comparison,
            })

    return {
        "status": "completed" if matched > 0 else "no_same_flows_matched",
        "capture_packet_limit": capture_packet_limit,
        "dataset_rows_checked": len(normalized),
        "matched_flows": matched,
        "unmatched_flows": unmatched,
        "feature_counts": feature_counts,
        "match_percentage": (
            100.0 * matched_feature_values / matching_feature_values
            if matching_feature_values else 0.0
        ),
        "timestamp_tolerance_s": timestamp_tolerance_s,
        "relative_tolerance": relative_tolerance,
        "absolute_tolerance": absolute_tolerance,
        "comparisons": comparisons,
        "comparisons_included": include_comparisons,
    }


def validate_from_files(
    pcap_path: str | Path,
    dataset_path: str | Path,
    timestamp_tolerance_s: float = 1.0,
    relative_tolerance: float = 0.01,
    absolute_tolerance: float = 1.0,
    max_packets: int | None = None,
) -> dict:
    """Read a capture and identity-bearing dataset, then compare same flows."""
    packet_flows = read_capture_flows(pcap_path, max_packets=max_packets)

    dataset_path = Path(dataset_path)
    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")
    dataset = pd.read_csv(dataset_path, low_memory=False)
    dataset.columns = dataset.columns.str.strip()
    dataset_rows_available = len(dataset)
    dataset = _restrict_dataset_to_capture_time(
        dataset, packet_flows, timestamp_tolerance_s
    )
    if dataset.empty:
        raise ValidationInputError(
            "no dataset rows fall within the processed capture time window"
        )
    result = validate_flows(
        packet_flows,
        dataset,
        timestamp_tolerance_s=timestamp_tolerance_s,
        relative_tolerance=relative_tolerance,
        absolute_tolerance=absolute_tolerance,
        capture_packet_limit=max_packets,
        include_comparisons=False,
    )
    result["capture_backend"] = packet_flows.attrs.get("capture_backend", "unknown")
    result["capture_elapsed_seconds"] = packet_flows.attrs.get("elapsed_seconds")
    result["capture_packets_processed"] = packet_flows.attrs.get(
        "filtered_packets_processed"
    )
    result["dataset_rows_available"] = dataset_rows_available
    result["dataset_rows_in_capture_window"] = len(dataset)
    return result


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
        (
            "- Scope: bounded packet smoke test "
            f"(`--max-packets {result['capture_packet_limit']}`)"
            if result.get("capture_packet_limit") is not None
            else "- Scope: complete supplied capture"
        ),
        f"- Parser backend: `{result.get('capture_backend', 'unknown')}`",
        f"- Selected packets processed: {result.get('capture_packets_processed', 'unknown')}",
        (
            f"- Capture processing time: {result['capture_elapsed_seconds']:.2f} seconds"
            if result.get("capture_elapsed_seconds") is not None
            else "- Capture processing time: unavailable"
        ),
        f"- Dataset rows available: {result.get('dataset_rows_available', result['dataset_rows_checked'])}",
        f"- Dataset rows in capture time window: {result.get('dataset_rows_in_capture_window', result['dataset_rows_checked'])}",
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
        "- `completed` means the requested capture scope was processed and same-flow rows matched.",
        "- `no_same_flows_matched` means no row-by-row extractor claim can be made.",
        "- A bounded run validates only its packet-limited subset, not the complete capture.",
        "- Runtime depends on capture size, packet count, storage, and hardware; no three-minute guarantee is made.",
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
    parser.add_argument(
        "--max-packets",
        type=int,
        default=None,
        help="only read the first N packets (smoke testing only)",
    )
    parser.add_argument("--output-dir", default="docs")
    args = parser.parse_args()

    result = validate_from_files(
        args.pcap,
        args.dataset,
        timestamp_tolerance_s=args.timestamp_tolerance,
        relative_tolerance=args.relative_tolerance,
        absolute_tolerance=args.absolute_tolerance,
        max_packets=args.max_packets,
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
