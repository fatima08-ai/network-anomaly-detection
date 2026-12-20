# Demo script (about 5 minutes) - DRAFT

Start: `python -m streamlit run dashboard/app.py`. Data is the bundled sample (1,500 packets). Replace or reorder these steps so they cover the **five demonstration points in the project brief** (the brief was not available when this draft was written).

## 1. Say what you are looking at (30 s)
- Point to the blue badge: **"Packet CSV (SAMPLE DATA)"**. It is a saved capture, not live. No model predictions are loaded, so none are shown.

## 2. Overview: protocols and who talks (1 min)
- Numbers: 1,500 packets grouped into 105 flows over 10.7 s.
- Protocol chart: TCP 822, UDP 576, DNS 100, ICMP 2. DNS is UDP traffic to port 53.
- Top talker: the capturing PC, 427 packets. Top ports by flows: 53 (DNS) and 443 (HTTPS).
- Traffic over time: packets per second, coloured by protocol.

## 3. Packets: the TCP three-way handshake (1 min)
- Packets tab, Port `59206`: 117 packets. First three rows: `S` (SYN), `SA` (SYN-ACK), `A` (ACK).
- Explain: client asks to connect, server agrees, client confirms.

## 4. Packets: DNS query and response (45 s)
- Port `53`, protocol UDP: 100 packets = 50 queries + 50 responses. Show the `dns_query` and `dns_is_response` columns.

## 5. Flows: one conversation as numbers (1.5 min)
- Flows tab, Port `59206`, choose flow 12 in Flow detail.
- Forward direction = first packet (PC -> server port 443). 40 forward, 77 backward packets.
- End reason `end_of_capture`: the capture stopped while the flow was open.
- Read two features with their unit and formula (for example Flow Duration in microseconds, Flow Packets/s).
- Filters combine: IP and port together narrow the result (an empty result is correct when no packet matches both).

## 6. Be honest about limits (30 s)
- Features were checked against CICIDS2017 for units and formulas, not yet flow by flow.
- Size features and flag-count equivalence are pending.
- The system shows analysis; a model flag would be evidence, not proof.

## If asked
- Why microseconds? To match the dataset (its longest flow is about 120 s).
- Why timeouts? Without them one connection key could stay open forever or merge two conversations.
- What does 0.0 mean in a rate? Too few packets or zero duration; a placeholder, not a measurement.