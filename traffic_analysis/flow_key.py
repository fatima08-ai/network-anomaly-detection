import pandas as pd


def make_flow_key(src_ip, src_port, dst_ip, dst_port, protocol):
    """Same key for A->B and B->A. Missing ports (ICMP) become 0 in the key only."""
    a = (src_ip, 0 if pd.isna(src_port) else int(src_port))
    b = (dst_ip, 0 if pd.isna(dst_port) else int(dst_port))
    low, high = sorted([a, b])
    return (low, high, protocol)