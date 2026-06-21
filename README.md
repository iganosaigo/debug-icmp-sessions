# ICMP Session Analyzer

Analyzes pcap files with ICMP traffic, identifies all ICMP echo sessions, and displays per-session statistics. Supports automatic PING vs MTR classification via TTL analysis, multi-ID session merging, and HTML/plain-text output.

## Requirements

- Python 3.6+
- `tcpdump` (must be installed and in `$PATH`)

## Quick start

```bash
# Capture ICMP traffic on a host
tcpdump -i any -n 'icmp' -v -s 0 -w icmp_traffic.pcap

# Analyze
python3 icmp_session_analyzer.py icmp_traffic.pcap
```

## Usage

```
python3 icmp_session_analyzer.py [options] <pcap_file>
```

### Options

| Short | Long           | Description                                      |
| ----- | -------------- | ------------------------------------------------ |
| `-H`  | `--host`       | Filter by destination host                       |
| `-o`  | `--out`        | Write output to file (`.html` → HTML, else text) |
| `-m`  | `--merge`      | Merge multi-ID sessions into groups              |
| `-s`  | `--size`       | Filter by packet size (e.g. `64`, `1400-1500`)   |
| `-S`  | `--session`    | Show detailed per-packet info for a specific ID  |
| `-t`  | `--type`       | Filter by session type (`ping` or `mtr`)         |
| `-d`  | `--directions` | Show flow directions (src→dst pairs)             |

### Examples

```bash
# Default view — session summary table
python3 icmp_session_analyzer.py icmp_traffic.pcap

# Filter by target host
python3 icmp_session_analyzer.py icmp_traffic.pcap --host 166.117.32.120

# Filter by session type and packet size
python3 icmp_session_analyzer.py icmp_traffic.pcap -t mtr -s 1180

# Show only PING sessions with large packets
python3 icmp_session_analyzer.py icmp_traffic.pcap -t ping -s 1400-1500

# Detailed view of a specific session
python3 icmp_session_analyzer.py icmp_traffic.pcap --session 40500

# Discover hosts in the pcap (find IPs for --host)
python3 icmp_session_analyzer.py icmp_traffic.pcap --directions

# Merge consecutive multi-ID sessions into groups
python3 icmp_session_analyzer.py icmp_traffic.pcap --merge

# HTML report
python3 icmp_session_analyzer.py icmp_traffic.pcap --out report.html

# Plain text report
python3 icmp_session_analyzer.py icmp_traffic.pcap --out report.txt

# HTML with combined filters
python3 icmp_session_analyzer.py icmp_traffic.pcap --host 76.223.117.31 -t mtr --out mtr_sessions.html

# Flow directions as HTML
python3 icmp_session_analyzer.py icmp_traffic.pcap --directions --out flows.html

# Session detail as HTML
python3 icmp_session_analyzer.py icmp_traffic.pcap --session 40500 --out detail.html
```

## Output

### Session summary (stdout)

```
══════════════════════════════════════════════════════════════════════════════════════════════════
  ICMP Session Monitor - Target: 166.117.32.120
══════════════════════════════════════════════════════════════════════════════════════════════════
  Time: 2026-06-21 15:38:55 | Packets: 35547 | Sessions: 18
──────────────────────────────────────────────────────────────────────────────────────────────────
Session ID     Type    Size     TTL       Requests   Replies   Loss%    Lost   Seq Range      Status
──────────────────────────────────────────────────────────────────────────────────────────────────
  3128           MTR     1448     8-12      5          1         80.0%   4      55-59          LOSS
  3176           MTR     1448     1-12      30         3         90.0%   27     30-59          LOSS
  3240           PING    1402     128       5          5         0.0%    0      0-4            OK
  40491          PING    808      64        80         80        0.0%    0      1-80           OK
  40500          MTR     1180     1-13      1441       121       91.6%   1320   33000-34440    LOSS
──────────────────────────────────────────────────────────────────────────────────────────────────
  TOTAL                                             1781      350      80.3%   1431             LOSS
```

### HTML reports

When `--out file.html` is used, the script generates a standalone HTML page with dark theme, styled tables, and color-coded loss percentages. Suitable for sharing or archival. All modes (summary, directions, session detail) support HTML output.

### Session detail (`--session <ID>`)

Per-packet view showing timestamp, direction, TTL, seq number, size, and status (OK/LOST/ORPHAN). At the bottom lists all lost seq numbers.

## How it works

1. **Parsing**: runs `tcpdump -r <file> -nn -v` and parses the two-line verbose output (header with TTL + ICMP echo line)
2. **Session building**: groups packets by `(client, server, icmp_id)`, tracks req/reply sets, length stats, and request TTLs
3. **Classification**: determines PING vs MTR by checking whether TTL values vary across requests (varying TTL → MTR, constant → PING)
4. **Filtering**: optional filters by host, packet size range, and session type are applied
5. **Merging**: `--merge` groups consecutive IDs with similar patterns into multi-ID session ranges
6. **Output**: ANSI-colored console display or file output (HTML with dark theme, or plain text)

## Notes

- The script relies on `tcpdump -v` to extract TTL values. Without verbose mode, PING/MTR classification defaults to PING for all sessions.
- For large pcap files, parsing may take some time. The 120-second timeout can be adjusted in `parse_pcap()` if needed.
- ICMP ID 0 is valid. The script treats it as a normal session.
- Reply-only packets (orphans) are flagged as `ORPHAN` in the detail view and do not affect loss calculation.
