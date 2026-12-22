FLAG_LETTERS = {
    "S": "syn",
    "A": "ack",
    "F": "fin",
    "R": "rst",
    "P": "psh",
    "U": "urg",
}


def decode_tcp_flags(flags):
    """Turn a flag string like 'PA' into counts: {'syn': 0, 'ack': 1, ...}"""
    result = {name: 0 for name in FLAG_LETTERS.values()}
    if not isinstance(flags, str):      # empty / NaN (UDP, ICMP)
        return result
    for letter in flags.upper():
        if letter in FLAG_LETTERS:
            result[FLAG_LETTERS[letter]] = 1
    return result

def identify_protocol(protocol, src_port=None, dst_port=None, dns_query=None):
    """Return TCP, UDP, ICMP, DNS or OTHER. DNS means DNS over UDP (DNS over TCP is not parsed)."""
    if protocol == "UDP":
        has_query = isinstance(dns_query, str) and dns_query != ""
        ports = (src_port, dst_port)
        if has_query or 53 in ports:
            return "DNS"
        return "UDP"
    if protocol in ("TCP", "ICMP"):
        return protocol
    return "OTHER"