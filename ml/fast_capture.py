"""Streaming raw capture parser for large extractor-validation captures."""

from __future__ import annotations

import csv
import heapq
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import pandas as pd
from scapy.utils import RawPcapReader

from traffic_analysis.flow_key import make_flow_key
from traffic_analysis.flow_extractor import ACTIVE_TIMEOUT_S, IDLE_TIMEOUT_S


_ETHERNET = 1
_LINUX_SLL = 113
_LINUX_SLL2 = 276
_RAW_IP = 101
_VLAN_TYPES = {0x8100, 0x88A8, 0x9100}
_IPV6_EXTENSIONS = {0, 43, 60, 135, 139, 140}
_TSHARK_FIELDS = (
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "tcp.srcport",
    "udp.srcport",
    "tcp.dstport",
    "udp.dstport",
    "tcp.flags",
    "ip.proto",
    "ipv6.nxt",
    "icmp.type",
    "icmpv6.type",
)


def _find_tshark() -> str | None:
    executable = shutil.which("tshark")
    if executable:
        return executable
    windows_path = Path(r"C:\Program Files\Wireshark\tshark.exe")
    return str(windows_path) if windows_path.is_file() else None


def _packet_timestamp(metadata) -> float:
    if hasattr(metadata, "tshigh"):
        ticks = (metadata.tshigh << 32) | metadata.tslow
        return ticks / metadata.tsresol
    return float(metadata.sec) + float(metadata.usec) / 1_000_000


def _parse_tshark_row(row: list[str]) -> dict | None:
    if len(row) != len(_TSHARK_FIELDS):
        return None
    (
        timestamp, ipv4_src, ipv6_src, ipv4_dst, ipv6_dst,
        tcp_src, udp_src, tcp_dst, udp_dst, tcp_flags, ipv4_protocol,
        ipv6_protocol, icmp_type, icmpv6_type,
    ) = row
    source_ip = ipv4_src or ipv6_src
    destination_ip = ipv4_dst or ipv6_dst
    if not timestamp or not source_ip or not destination_ip:
        return None
    if tcp_src or tcp_dst:
        protocol = "TCP"
        source_port = int(tcp_src)
        destination_port = int(tcp_dst)
        flag_value = int(tcp_flags, 0) if tcp_flags else 0
        flag_text = "".join(
            letter for bit, letter in (
                (0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"),
                (0x08, "P"), (0x20, "U"), (0x40, "E"), (0x80, "C"),
            ) if flag_value & bit
        )
    elif udp_src or udp_dst:
        protocol = "UDP"
        source_port = int(udp_src)
        destination_port = int(udp_dst)
        flag_text = None
    elif icmp_type or icmpv6_type or ipv4_protocol == "1" or ipv6_protocol == "58":
        protocol = "ICMP"
        source_port = destination_port = None
        flag_text = None
    else:
        return None
    return {
        "timestamp": float(timestamp),
        "src_ip": source_ip,
        "dst_ip": destination_ip,
        "src_port": source_port,
        "dst_port": destination_port,
        "protocol": protocol,
        "tcp_flags": flag_text,
    }


def _iter_tshark_packets(
    capture_path: Path, max_packets: int | None
):
    executable = _find_tshark()
    if executable is None:
        raise FileNotFoundError("tshark executable was not found")
    command = [
        executable, "-n", "-r", str(capture_path),
        "-Y", "tcp || udp || icmp || icmpv6",
        "-T", "fields", "-E", "separator=,", "-E", "quote=d",
        "-E", "occurrence=f",
    ]
    if max_packets is not None:
        command.extend(["-c", str(max_packets)])
    for field in _TSHARK_FIELDS:
        command.extend(["-e", field])

    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as stderr_file:
        with subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=stderr_file,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        ) as process:
            if process.stdout is None:
                raise RuntimeError("tshark stdout pipe was not created")
            for line in process.stdout:
                row = next(csv.reader([line]))
                packet = _parse_tshark_row(row)
                if packet is not None:
                    yield packet, len(line.encode("utf-8"))
            return_code = process.wait()
        if return_code:
            stderr_file.seek(0)
            raise RuntimeError(
                f"tshark failed with exit code {return_code}: "
                f"{stderr_file.read().strip()}"
            )


def _iter_raw_packets(capture_path: Path, max_packets: int | None):
    with RawPcapReader(str(capture_path)) as reader:
        for packet_count, (raw, metadata) in enumerate(reader, start=1):
            packet = parse_raw_packet(
                raw, metadata.linktype if hasattr(metadata, "linktype") else reader.linktype,
                _packet_timestamp(metadata),
            )
            if packet is not None:
                yield packet, len(raw)
            if max_packets is not None and packet_count >= max_packets:
                break


def parse_raw_packet(raw: bytes, linktype: int, timestamp: float) -> dict | None:
    """Extract only flow identity, timestamp, and TCP flags from raw bytes."""
    offset = 0
    if linktype == _ETHERNET:
        if len(raw) < 14:
            return None
        protocol = struct.unpack_from("!H", raw, 12)[0]
        offset = 14
        while protocol in _VLAN_TYPES:
            if len(raw) < offset + 4:
                return None
            protocol = struct.unpack_from("!H", raw, offset + 2)[0]
            offset += 4
        if protocol == 0x0800:
            ip_version = 4
        elif protocol == 0x86DD:
            ip_version = 6
        else:
            return None
    elif linktype in (_LINUX_SLL, _LINUX_SLL2):
        header_size = 20 if linktype == _LINUX_SLL2 else 16
        protocol_offset = 0 if linktype == _LINUX_SLL2 else 14
        if len(raw) < header_size:
            return None
        protocol = struct.unpack_from("!H", raw, protocol_offset)[0]
        offset = header_size
        if protocol == 0x0800:
            ip_version = 4
        elif protocol == 0x86DD:
            ip_version = 6
        else:
            return None
    elif linktype == _RAW_IP:
        if not raw:
            return None
        ip_version = raw[0] >> 4
    else:
        return None

    if ip_version == 4:
        if len(raw) < offset + 20 or raw[offset] >> 4 != 4:
            return None
        header_length = (raw[offset] & 0x0F) * 4
        if header_length < 20 or len(raw) < offset + header_length:
            return None
        fragment = struct.unpack_from("!H", raw, offset + 6)[0]
        if fragment & 0x1FFF:
            return None
        transport = raw[offset + 9]
        source_ip = socket.inet_ntop(socket.AF_INET, raw[offset + 12:offset + 16])
        destination_ip = socket.inet_ntop(socket.AF_INET, raw[offset + 16:offset + 20])
        offset += header_length
    elif ip_version == 6:
        if len(raw) < offset + 40 or raw[offset] >> 4 != 6:
            return None
        source_ip = socket.inet_ntop(socket.AF_INET6, raw[offset + 8:offset + 24])
        destination_ip = socket.inet_ntop(socket.AF_INET6, raw[offset + 24:offset + 40])
        transport = raw[offset + 6]
        offset += 40
        while transport in _IPV6_EXTENSIONS or transport == 44 or transport == 51:
            if len(raw) < offset + 2:
                return None
            next_header = raw[offset]
            if transport == 44:
                fragment = struct.unpack_from("!H", raw, offset + 2)[0]
                if fragment & 0xFFF8:
                    return None
                extension_length = 8
            elif transport == 51:
                extension_length = (raw[offset + 1] + 2) * 4
            else:
                extension_length = (raw[offset + 1] + 1) * 8
            if len(raw) < offset + extension_length:
                return None
            offset += extension_length
            transport = next_header
    else:
        return None

    if transport == 6:
        if len(raw) < offset + 20:
            return None
        source_port, destination_port = struct.unpack_from("!HH", raw, offset)
        flags = raw[offset + 13]
        flag_text = "".join(
            letter for bit, letter in (
                (0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"),
                (0x08, "P"), (0x20, "U"), (0x40, "E"), (0x80, "C"),
            ) if flags & bit
        )
        protocol_name = "TCP"
    elif transport == 17:
        if len(raw) < offset + 8:
            return None
        source_port, destination_port = struct.unpack_from("!HH", raw, offset)
        flag_text = None
        protocol_name = "UDP"
    elif transport in (1, 58):
        source_port = destination_port = None
        flag_text = None
        protocol_name = "ICMP"
    else:
        return None

    return {
        "timestamp": timestamp,
        "src_ip": source_ip,
        "dst_ip": destination_ip,
        "src_port": source_port,
        "dst_port": destination_port,
        "protocol": protocol_name,
        "tcp_flags": flag_text,
    }


class _Moments:
    __slots__ = ("count", "mean", "m2", "minimum", "maximum")

    def __init__(self) -> None:
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.minimum = float("inf")
        self.maximum = float("-inf")

    def add(self, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)
        self.minimum = min(self.minimum, value)
        self.maximum = max(self.maximum, value)

    def values(self) -> tuple[float, float, float, float]:
        if not self.count:
            return 0.0, 0.0, 0.0, 0.0
        std = (self.m2 / (self.count - 1)) ** 0.5 if self.count > 1 else 0.0
        return self.mean, std, self.maximum, self.minimum


def _new_flow(packet: dict, flow_id: int) -> dict:
    return {
        "flow_id": flow_id,
        "src_ip": packet["src_ip"],
        "src_port": packet["src_port"],
        "dst_ip": packet["dst_ip"],
        "dst_port": packet["dst_port"],
        "protocol": packet["protocol"],
        "start_time": packet["timestamp"],
        "end_time": packet["timestamp"],
        "fwd_packets": 0,
        "bwd_packets": 0,
        "fwd_previous": None,
        "bwd_previous": None,
        "all_previous": None,
        "all_iat": _Moments(),
        "fwd_iat": _Moments(),
        "bwd_iat": _Moments(),
        "fin_fwd": False,
        "fin_bwd": False,
        "fin_done": False,
        "end_reason": None,
        "generation": 0,
    }


def _flags(packet: dict) -> dict[str, bool]:
    value = packet["tcp_flags"] or ""
    return {
        "syn": "S" in value,
        "ack": "A" in value,
        "fin": "F" in value,
        "rst": "R" in value,
    }


def _add_packet(flow: dict, packet: dict) -> dict[str, bool]:
    is_forward = (
        packet["src_ip"] == flow["src_ip"]
        and packet["src_port"] == flow["src_port"]
    )
    direction = "fwd" if is_forward else "bwd"
    flow[f"{direction}_packets"] += 1
    for metric, previous in (
        ("all_iat", "all_previous"),
        (f"{direction}_iat", f"{direction}_previous"),
    ):
        last = flow[previous]
        if last is not None:
            flow[metric].add((packet["timestamp"] - last) * 1_000_000)
        flow[previous] = packet["timestamp"]
    flow["end_time"] = packet["timestamp"]
    flags = _flags(packet)
    if flags["fin"]:
        flow["fin_fwd" if is_forward else "fin_bwd"] = True
    if flow["fin_fwd"] and flow["fin_bwd"]:
        flow["fin_done"] = True
    return flags


def _feature_row(flow: dict) -> dict:
    duration_us = (flow["end_time"] - flow["start_time"]) * 1_000_000
    total_packets = flow["fwd_packets"] + flow["bwd_packets"]
    all_mean, all_std, all_max, all_min = flow["all_iat"].values()
    fwd_mean = flow["fwd_iat"].values()[0]
    bwd_mean = flow["bwd_iat"].values()[0]
    rate_divisor = duration_us / 1_000_000
    packet_rate = total_packets / rate_divisor if rate_divisor > 0 else 0.0
    fwd_rate = flow["fwd_packets"] / rate_divisor if rate_divisor > 0 else 0.0
    bwd_rate = flow["bwd_packets"] / rate_divisor if rate_divisor > 0 else 0.0
    return {
        **{key: flow[key] for key in (
            "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
            "start_time", "end_time", "fwd_packets", "bwd_packets", "end_reason",
        )},
        "duration_us": duration_us,
        "Flow Duration": duration_us,
        "Total Fwd Packets": flow["fwd_packets"],
        "Total Backward Packets": flow["bwd_packets"],
        "Flow Packets/s": packet_rate,
        "Fwd Packets/s": fwd_rate,
        "Bwd Packets/s": bwd_rate,
        "Flow IAT Mean": all_mean,
        "Flow IAT Std": all_std,
        "Flow IAT Max": all_max,
        "Flow IAT Min": all_min,
        "Fwd IAT Mean": fwd_mean,
        "Bwd IAT Mean": bwd_mean,
        "Down/Up Ratio": (
            flow["bwd_packets"] // flow["fwd_packets"]
            if flow["fwd_packets"] > 0 else 0
        ),
    }


def read_capture_flows(
    capture_path: str | Path,
    max_packets: int | None = None,
    progress_interval: int = 500_000,
    use_tshark: bool | None = None,
) -> pd.DataFrame:
    """Parse and aggregate flows online, retaining no packet list in memory.

    TShark is preferred when installed; the raw Scapy reader is the fallback.
    """
    active = {}
    expiry = []
    completed = []
    packet_count = 0
    bytes_processed = 0
    next_flow_id = 1
    started = time.monotonic()
    capture_path = Path(capture_path)
    if use_tshark is None:
        use_tshark = _find_tshark() is not None
    packet_source = (
        _iter_tshark_packets(capture_path, max_packets)
        if use_tshark else _iter_raw_packets(capture_path, max_packets)
    )

    for packet, decoded_bytes in packet_source:
        packet_count += 1
        bytes_processed += decoded_bytes
        timestamp = packet["timestamp"]
        while expiry and expiry[0][0] < timestamp:
            _, flow_id, generation, key = heapq.heappop(expiry)
            flow = active.get(key)
            if flow is None or flow["flow_id"] != flow_id:
                continue
            if flow["generation"] != generation:
                continue
            if (
                timestamp - flow["end_time"] > IDLE_TIMEOUT_S
                or timestamp - flow["start_time"] > ACTIVE_TIMEOUT_S
            ):
                flow["end_reason"] = "fin" if flow["fin_done"] else "timeout"
                completed.append(_feature_row(flow))
                del active[key]

        key = make_flow_key(
            packet["src_ip"], packet["src_port"],
            packet["dst_ip"], packet["dst_port"], packet["protocol"],
        )
        flow = active.get(key)
        if flow is not None and flow["fin_done"]:
            flags = _flags(packet)
            is_final_ack = (
                flags["ack"]
                and not (flags["syn"] or flags["fin"] or flags["rst"])
            )
            if is_final_ack or flags["rst"]:
                _add_packet(flow, packet)
                flow["end_reason"] = "rst" if flags["rst"] else "fin"
                completed.append(_feature_row(flow))
                del active[key]
                flow = None
            else:
                flow["end_reason"] = "fin"
                completed.append(_feature_row(flow))
                del active[key]
                flow = None

        if flow is not None and (
            timestamp - flow["end_time"] > IDLE_TIMEOUT_S
            or timestamp - flow["start_time"] > ACTIVE_TIMEOUT_S
        ):
            flow["end_reason"] = "fin" if flow["fin_done"] else "timeout"
            completed.append(_feature_row(flow))
            del active[key]
            flow = None

        if flow is None:
            flow = _new_flow(packet, next_flow_id)
            next_flow_id += 1
            active[key] = flow

        flags = _add_packet(flow, packet)
        if flags["rst"]:
            flow["end_reason"] = "rst"
            completed.append(_feature_row(flow))
            del active[key]
        else:
            flow["generation"] += 1
            deadline = min(
                flow["end_time"] + IDLE_TIMEOUT_S,
                flow["start_time"] + ACTIVE_TIMEOUT_S,
            )
            heapq.heappush(
                expiry,
                (deadline, flow["flow_id"], flow["generation"], key),
            )

        if progress_interval and packet_count % progress_interval == 0:
            elapsed = max(time.monotonic() - started, 1e-9)
            print(
                f"Processed {packet_count:,} packets "
                f"({packet_count / elapsed:,.0f} packets/s; "
                f"{bytes_processed / elapsed / 1_000_000:.1f} MB/s decoded)",
                flush=True,
            )

    for flow in active.values():
        flow["end_reason"] = "fin" if flow["fin_done"] else "end_of_capture"
        completed.append(_feature_row(flow))

    flows = pd.DataFrame(completed)
    flows.attrs["capture_backend"] = "tshark" if use_tshark else "raw_scapy"
    flows.attrs["elapsed_seconds"] = time.monotonic() - started
    flows.attrs["filtered_packets_processed"] = packet_count
    return flows
