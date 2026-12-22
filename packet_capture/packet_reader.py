"""Packet reader (Role 1).

Reads a .pcap / .pcapng file with Scapy and turns every packet into a flat
"packet record" (a plain dict) that Role 2 can group into flows.

Packet record fields (all keys are always present; "nullable" fields are None
when the packet does not carry that information):

    timestamp        float  capture time, seconds since the Unix epoch
    src_ip           str    nullable  (None for non-IP packets, e.g. ARP)
    dst_ip           str    nullable
    protocol         str    "TCP" | "UDP" | "ICMP" | "OTHER"
    length           int    size of the captured frame in bytes (see note below)
    payload_length   int    application payload bytes after the IP and transport headers
    src_port         int    nullable  (None for ICMP / non-TCP/UDP)
    dst_port         int    nullable
    tcp_flags        str    nullable  (Scapy letters, e.g. "S", "SA", "A", "FA")
    dns_query        str    nullable  (queried name, only if a DNS question exists)
    dns_is_response  bool   nullable  (False = query, True = response; DNS only)

Note on `length`: it is len(packet) as captured, i.e. it INCLUDES the link-layer
(Ethernet) header. If the team decides to use the IP total length instead,
change it here once and tell Role 2 and Role 3.
"""

from __future__ import annotations

import argparse
import logging
import struct
from pathlib import Path
from typing import Any, Optional

import pandas as pd
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, IPv6, PcapReader
from scapy.error import Scapy_Exception

logger = logging.getLogger(__name__)

PACKET_FIELDS: list[str] = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "length",
    "payload_length",
    "src_port",
    "dst_port",
    "tcp_flags",
    "dns_query",
    "dns_is_response",
]

PacketRecord = dict[str, Any]


def _payload_length(pkt) -> int:
    """Return transport/application payload bytes, excluding network headers."""
    if pkt.haslayer(ICMP):
        return len(bytes(pkt[ICMP].payload))
    if pkt.haslayer(TCP):
        return len(bytes(pkt[TCP].payload))
    if pkt.haslayer(UDP):
        return len(bytes(pkt[UDP].payload))
    if pkt.haslayer(IP):
        return len(bytes(pkt[IP].payload))
    if pkt.haslayer(IPv6):
        return len(bytes(pkt[IPv6].payload))
    return 0


def packet_to_record(pkt) -> PacketRecord:
    """Convert one Scapy packet into a packet record.

    Never assumes a layer exists: every layer is checked with haslayer()
    before its fields are read.
    """
    record: PacketRecord = {field: None for field in PACKET_FIELDS}
    record["timestamp"] = float(pkt.time)
    record["length"] = len(pkt)
    record["payload_length"] = _payload_length(pkt)
    record["protocol"] = "OTHER"

    # --- Network layer (IP addressing) -------------------------------------
    # pkt[IP] returns the FIRST (outermost) IP header, which is the one we want.
    if pkt.haslayer(IP):
        record["src_ip"] = pkt[IP].src
        record["dst_ip"] = pkt[IP].dst
    elif pkt.haslayer(IPv6):
        record["src_ip"] = pkt[IPv6].src
        record["dst_ip"] = pkt[IPv6].dst

    # --- Transport layer ---------------------------------------------------
    # ICMP is checked FIRST on purpose. ICMP error messages (e.g. "port
    # unreachable") quote the headers of the packet that caused the error, so
    # haslayer(TCP)/haslayer(UDP) would be True and we would wrongly report the
    # quoted packet's ports as this packet's ports.
    if pkt.haslayer(ICMP):
        record["protocol"] = "ICMP"
    elif pkt.haslayer(TCP):
        tcp = pkt[TCP]
        record["protocol"] = "TCP"
        record["src_port"] = int(tcp.sport)
        record["dst_port"] = int(tcp.dport)
        record["tcp_flags"] = str(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        record["protocol"] = "UDP"
        record["src_port"] = int(udp.sport)
        record["dst_port"] = int(udp.dport)

    # --- Application layer: DNS (only over UDP; DNS-over-TCP is not handled) --
    if record["protocol"] == "UDP" and pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname
        if isinstance(qname, bytes):
            qname = qname.decode("utf-8", errors="replace")
        record["dns_query"] = qname.rstrip(".")
        record["dns_is_response"] = bool(pkt[DNS].qr)

    return record


def read_pcap(path: str | Path, max_packets: Optional[int] = None) -> list[PacketRecord]:
    """Read a .pcap/.pcapng file and return a list of packet records.

    - Packets are streamed (PcapReader), so big files do not load into RAM at once.
    - A packet that cannot be converted is skipped and counted, not fatal.
    - If the file is cut off in the middle, the packets read so far are returned.

    Raises:
        FileNotFoundError: the path does not exist.
        ValueError: the file is not a readable capture file.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Capture file not found: {path}")

    records: list[PacketRecord] = []
    skipped = 0

    try:
        with PcapReader(str(path)) as reader:
            try:
                for pkt in reader:
                    try:
                        records.append(packet_to_record(pkt))
                    except Exception as exc:  # one bad packet must not kill the run
                        skipped += 1
                        logger.warning("Skipping unparseable packet: %s", exc)
                    if max_packets is not None and len(records) >= max_packets:
                        break
            except (Scapy_Exception, EOFError, struct.error) as exc:
                logger.warning(
                    "Capture ended early (file may be truncated): %s. "
                    "Returning %d packets read so far.", exc, len(records)
                )
    except Scapy_Exception as exc:
        raise ValueError(f"{path} is not a readable .pcap/.pcapng file: {exc}") from exc

    if skipped:
        logger.warning("%d packet(s) were skipped because they could not be parsed.", skipped)
    return records


def records_to_dataframe(records: list[PacketRecord]) -> pd.DataFrame:
    """Build a DataFrame with fixed column order and proper nullable dtypes."""
    df = pd.DataFrame(records, columns=PACKET_FIELDS)
    return df.astype(
        {
            "timestamp": "float64",
            "length": "int64",
            "payload_length": "int64",
            "src_port": "Int64",
            "dst_port": "Int64",
            "dns_is_response": "boolean",
        }
    )


def read_pcap_df(path: str | Path, max_packets: Optional[int] = None) -> pd.DataFrame:
    """Convenience wrapper: read_pcap() -> DataFrame."""
    return records_to_dataframe(read_pcap(path, max_packets=max_packets))


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert a .pcap/.pcapng into a packet-record CSV.")
    parser.add_argument("pcap", help="path to the capture file")
    parser.add_argument("--out", default="data/sample_packets.csv", help="output CSV path")
    parser.add_argument("--max-packets", type=int, default=None, help="stop after N packets")
    args = parser.parse_args()

    df = read_pcap_df(args.pcap, max_packets=args.max_packets)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)

    print(f"Read {len(df)} packets from {args.pcap}")
    if len(df):
        print("\nProtocol counts:")
        print(df["protocol"].value_counts().to_string())
        print(f"\nDNS packets: {df['dns_query'].notna().sum()}")
    print(f"\nSaved to {out}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    main()