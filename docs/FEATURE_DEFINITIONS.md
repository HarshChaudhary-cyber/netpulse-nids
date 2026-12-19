# NetPulse Feature Definitions

Traffic is aggregated by `(src_ip, time_window)` with configurable window duration (default: `10.0` seconds).

| Feature | Type | Definition | Statistical Role |
|---|---|---|---|
| `packet_count` | `int` | Total packets sent by `src_ip` inside the window | Upper-tail Z-score |
| `total_bytes` | `int` | Sum of frame lengths (`len(pkt)`) from `src_ip` in bytes | Upper-tail Z-score |
| `packets_per_sec` | `float` | `packet_count / window_seconds` | Upper-tail Z-score |
| `bytes_per_sec` | `float` | `total_bytes / window_seconds` | Upper-tail Z-score |
| `unique_dst_ips` | `int` | Count of distinct destination IP addresses contacted by `src_ip` | Upper-tail Z-score |
| `unique_dst_ports` | `int` | Count of distinct destination L4 ports contacted by `src_ip` | Upper-tail Z-score |
| `tcp_syn_count` | `int` | TCP packets with `SYN=1` and `ACK=0` sent by `src_ip` | Upper-tail Z-score |
| `tcp_syn_ack_count` | `int` | TCP packets with `SYN=1` and `ACK=1` sent by `src_ip` | Upper-tail Z-score |
| `tcp_rst_count` | `int` | TCP packets with `RST=1` sent by `src_ip` | Upper-tail Z-score |
| `tcp_conn_attempts` | `int` | Bidirectional TCP handshakes initiated by `src_ip` (`SYN` tracked by 4-tuple) | Upper-tail Z-score |
| `tcp_completed_handshakes` | `int` | Initiated connections that observed matching reverse `SYN-ACK` and client `ACK` | Connection health context |
| `tcp_incomplete_handshakes` | `int` | `tcp_conn_attempts - tcp_completed_handshakes` | Flood / scan context |
| `tcp_completion_ratio` | `float` | `tcp_completed_handshakes / tcp_conn_attempts` (1.0 if 0 attempts) | Flood / scan gate |
| `iat_mean` | `float` | Mean packet inter-arrival time (`np.diff(timestamps)`) within `(src_ip, window)` | Two-sided Z-score |
| `iat_std` | `float` | Population standard deviation (`ddof=0`) of inter-arrival times | Two-sided Z-score |

## Bidirectional Handshake Attribution

`TcpConnectionTracker` keys connections by the exact 4-tuple `(client_ip, client_port, server_ip, server_port)` and verifies:
1. Initial `SYN` (`SYN=1, ACK=0`) from `client -> server`.
2. Reverse `SYN-ACK` (`SYN=1, ACK=1`) from `server -> client` matching `(dst_ip, dst_port, src_ip, src_port)` and sequence/acknowledgment (`ack == seq + 1` when sequence numbers are non-zero).
3. Final `ACK` from `client -> server`.

This ensures stray or spoofed `SYN-ACK` packets from unrelated hosts/ports are never misattributed as completed connections.
