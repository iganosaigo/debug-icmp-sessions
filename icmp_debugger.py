#!/usr/bin/env python3
"""
ICMP Session Analyzer

Analyzes pcap files with ICMP traffic, groups packets by session,
and displays statistics with colored output.
Just run `tcpdump -i any -n 'icmp' -v -s 0 -w icmp_traffic.pcap` on
target host and give this pcap file to script.

Dependencies: Python 3.6+, tcpdump
"""

import subprocess
import sys
import re
import argparse
from collections import defaultdict
from datetime import datetime
from typing import List, Tuple, Optional
from io import StringIO

# ─── ANSI colors ──────────────────────────────────────────────────────────────


class Color:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


# ─── Packet parsing ───────────────────────────────────────────────────────────

HEADER_RE = re.compile(
    r"(?P<time>\d+:\d+:\d+\.\d+)\s+\S+\s+(?P<dir>Out|In)\s+"
    r"IP\s+\(.*ttl\s+(?P<ttl>\d+)"
)
ICMP_RE = re.compile(
    r"\s*"
    r"(?:(?P<time>\d+:\d+:\d+\.\d+)\s+\S+\s+(?P<dir>Out|In)\s+)?"
    r"(?:IP\s+)?"
    r"(?P<src>\d+\.\d+\.\d+\.\d+)\s+>\s+(?P<dst>\d+\.\d+\.\d+\.\d+):\s+"
    r"ICMP\s+echo\s+(?P<type>request|reply),\s+id\s+(?P<icmp_id>\d+),"
    r"\s+seq\s+(?P<seq>\d+),\s+length\s+(?P<length>\d+)"
)


def parse_pcap(pcap_file: str, filter_host: Optional[str] = None) -> List[dict]:
    cmd = ["tcpdump", "-r", pcap_file, "-nn", "-v"]
    if filter_host:
        cmd.extend(["host", filter_host])

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        print(
            f"{Color.RED}Error: tcpdump not found. Please install it first.{Color.RESET}"
        )
        sys.exit(1)
    except subprocess.TimeoutExpired:
        print(f"{Color.RED}Error: tcpdump timed out (file too large?).{Color.RESET}")
        sys.exit(1)

    packets = []
    cur_ts = ""
    cur_ttl = 0
    cur_dir = ""
    for line in result.stdout.splitlines():
        hm = HEADER_RE.search(line)
        if hm:
            cur_ts = hm.group("time")
            cur_ttl = int(hm.group("ttl"))
            cur_dir = hm.group("dir")
            continue

        im = ICMP_RE.search(line)
        if im:
            packets.append(
                {
                    "time": im.group("time") if im.group("time") else cur_ts,
                    "dir": cur_dir,
                    "src": im.group("src"),
                    "dst": im.group("dst"),
                    "type": im.group("type"),
                    "icmp_id": int(im.group("icmp_id")),
                    "seq": int(im.group("seq")),
                    "length": int(im.group("length")),
                    "ttl": cur_ttl,
                }
            )
            cur_ts = ""
            cur_ttl = 0

    return packets


# ─── Session classification ───────────────────────────────────────────────────


def classify_session(req_ttls: List[int]) -> str:
    if len(req_ttls) < 2:
        return "PING"
    if len(set(req_ttls)) > 1:
        return "MTR"
    return "PING"


# ─── Session building ─────────────────────────────────────────────────────────


def build_sessions(packets: List[dict]) -> List[dict]:
    groups = defaultdict(
        lambda: {
            "requests": set(),
            "replies": set(),
            "src": "",
            "dst": "",
            "times": [],
            "lengths": [],
            "req_ttls": [],
        }
    )

    for p in packets:
        if p["type"] == "request":
            client, server = p["src"], p["dst"]
        else:
            client, server = p["dst"], p["src"]
        key = (client, server, p["icmp_id"])
        g = groups[key]
        g["src"] = client
        g["dst"] = server
        g["times"].append(p["time"])
        g["lengths"].append(p["length"])
        if p["type"] == "request":
            g["requests"].add(p["seq"])
            g["req_ttls"].append(p["ttl"])
        else:
            g["replies"].add(p["seq"])

    sessions = []
    for (src, dst, icmp_id), g in groups.items():
        req_count = len(g["requests"])
        rep_count = len(g["replies"])
        total = req_count + rep_count
        lost = max(0, req_count - rep_count)
        loss_pct = (lost / req_count * 100) if req_count > 0 else 0.0
        seqs = sorted(g["requests"] | g["replies"])

        lengths = g["lengths"]
        avg_len = sum(lengths) / len(lengths) if lengths else 0
        min_len = min(lengths) if lengths else 0
        max_len = max(lengths) if lengths else 0

        req_ttls = g["req_ttls"]
        ttl_min = min(req_ttls) if req_ttls else 0
        ttl_max = max(req_ttls) if req_ttls else 0

        session_type = classify_session(req_ttls)

        sessions.append(
            {
                "icmp_id": icmp_id,
                "src": src,
                "dst": dst,
                "type": session_type,
                "requests": req_count,
                "replies": rep_count,
                "lost": lost,
                "loss_pct": loss_pct,
                "seq_min": min(seqs) if seqs else 0,
                "seq_max": max(seqs) if seqs else 0,
                "total": total,
                "avg_len": avg_len,
                "min_len": min_len,
                "max_len": max_len,
                "ttl_min": ttl_min,
                "ttl_max": ttl_max,
                "ttl_varied": len(set(req_ttls)) > 1,
            }
        )

    sessions.sort(key=lambda s: s["icmp_id"])
    return sessions


def _seqs_overlap(a: dict, b: dict) -> bool:
    return not (a["seq_max"] < b["seq_min"] or b["seq_max"] < a["seq_min"])


def _seq_range_similar(a: dict, b: dict) -> bool:
    a_span = a["seq_max"] - a["seq_min"]
    b_span = b["seq_max"] - b["seq_min"]
    if a_span == 0 and b_span == 0:
        return True
    if a_span == 0 or b_span == 0:
        return False
    ratio = max(a_span, b_span) / min(a_span, b_span)
    return ratio < 2.0


def merge_multi_id_sessions(sessions: List[dict]) -> List[dict]:
    """Merge sessions that likely belong to the same ping/mtr process.

    A single ping process may cycle through multiple ICMP IDs.  We detect
    this by looking for consecutive ID ranges where sessions have similar
    packet counts, similar seq-range spans, and interleaved (overlapping)
    seq numbers — indicating they are concurrent channels of one process
    rather than sequential independent runs.
    """
    if not sessions:
        return []

    merged = []
    cluster = [sessions[0]]

    for s in sessions[1:]:
        prev = cluster[-1]
        same_host = s["src"] == cluster[0]["src"] and s["dst"] == cluster[0]["dst"]
        same_type = s["type"] == cluster[0]["type"]
        consecutive = abs(s["icmp_id"] - prev["icmp_id"]) < 100
        size_similar = abs(s["total"] - cluster[0]["total"]) < max(
            5, cluster[0]["total"] * 0.3
        )
        range_similar = _seq_range_similar(s, cluster[0])
        seqs_interleaved = _seqs_overlap(s, cluster[0])

        if (
            same_host
            and same_type
            and consecutive
            and size_similar
            and range_similar
            and seqs_interleaved
        ):
            cluster.append(s)
        else:
            if len(cluster) > 1:
                merged.append(_merge_cluster(cluster))
            else:
                merged.append(cluster[0])
            cluster = [s]

    if len(cluster) > 1:
        merged.append(_merge_cluster(cluster))
    else:
        merged.append(cluster[0])

    merged.sort(key=lambda s: int(str(s["icmp_id"]).split("-")[0]))
    return merged


def _merge_cluster(cluster: List[dict]) -> dict:
    all_lengths = [s["avg_len"] for s in cluster if s["avg_len"] > 0]
    return {
        "icmp_id": f"{cluster[0]['icmp_id']}-{cluster[-1]['icmp_id']}",
        "src": cluster[0]["src"],
        "dst": cluster[0]["dst"],
        "type": cluster[0]["type"],
        "requests": sum(s["requests"] for s in cluster),
        "replies": sum(s["replies"] for s in cluster),
        "lost": sum(s["lost"] for s in cluster),
        "loss_pct": 0.0,  # recalc below
        "seq_min": min(s["seq_min"] for s in cluster),
        "seq_max": max(s["seq_max"] for s in cluster),
        "total": sum(s["total"] for s in cluster),
        "avg_len": round(sum(all_lengths) / len(all_lengths)) if all_lengths else 0,
        "min_len": min(s["min_len"] for s in cluster),
        "max_len": max(s["max_len"] for s in cluster),
        "ttl_min": min(s["ttl_min"] for s in cluster),
        "ttl_max": max(s["ttl_max"] for s in cluster),
        "ttl_varied": any(s["ttl_varied"] for s in cluster),
        "merged": True,
    }


# ─── Display ──────────────────────────────────────────────────────────────────


def display_sessions(sessions: List[dict], total_packets: int):
    def status_text(loss_pct: float, lost: int) -> Tuple[str, str]:
        if lost == 0:
            return f"{Color.GREEN}OK{Color.RESET}", f"{Color.GREEN}0.0%{Color.RESET}"
        elif loss_pct < 5:
            return (
                f"{Color.YELLOW}LOSS{Color.RESET}",
                f"{Color.YELLOW}{loss_pct:.1f}%{Color.RESET}",
            )
        else:
            return (
                f"{Color.RED}LOSS{Color.RESET}",
                f"{Color.RED}{loss_pct:.1f}%{Color.RESET}",
            )

    target = sessions[0]["dst"] if sessions else "N/A"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    num_sessions = len(sessions)

    sep = "\u2550" * 98
    thin_sep = "\u2500" * 98

    print(f"\n{sep}")
    print(f"  ICMP Session Monitor - Target: {Color.CYAN}{target}{Color.RESET}")
    print(f"{sep}")
    print(
        f"  Time: {now} | Packets: {Color.BOLD}{total_packets}{Color.RESET} | Sessions: {Color.BOLD}{num_sessions}{Color.RESET}"
    )
    print(f"{thin_sep}")

    # Table header
    hdr = (
        f'{Color.DIM}{"Session ID":<14} {"Type":<7} {"Size":<8} {"TTL":<9} {"Requests":<10} '
        f'{"Replies":<9} {"Loss%":<8} {"Lost":<6} {"Seq Range":<14} Status{Color.RESET}'
    )
    print(hdr)
    print(f"{Color.DIM}{thin_sep}{Color.RESET}")

    total_req = 0
    total_rep = 0
    total_lost = 0

    for s in sessions:
        sid = str(s["icmp_id"])
        sid_display = f"{Color.DIM}{sid}{Color.RESET}" if s.get("merged") else sid

        status, loss_str = status_text(s["loss_pct"], s["lost"])
        seq_range = f'{s["seq_min"]}-{s["seq_max"]}'

        if s["min_len"] == s["max_len"]:
            size_str = str(s["min_len"])
        else:
            size_str = f'{s["min_len"]}-{s["max_len"]}'

        if s["ttl_min"] == s["ttl_max"]:
            ttl_str = str(s["ttl_min"])
        else:
            ttl_str = f'{s["ttl_min"]}-{s["ttl_max"]}'

        line = (
            f'  {sid_display:<14} {s["type"]:<7} {size_str:<8} {ttl_str:<9} '
            f'{s["requests"]:<10} {s["replies"]:<9} {loss_str:<8} '
            f'{s["lost"]:<6} {seq_range:<14} {status}'
        )
        print(line)

        total_req += s["requests"]
        total_rep += s["replies"]
        total_lost += s["lost"]

    print(f"{thin_sep}")

    total_loss_pct = (total_lost / total_req * 100) if total_req > 0 else 0.0
    overall_status = (
        f"{Color.GREEN}OK{Color.RESET}"
        if total_lost == 0
        else (
            f"{Color.YELLOW}LOSS{Color.RESET}"
            if total_loss_pct < 5
            else f"{Color.RED}LOSS{Color.RESET}"
        )
    )
    overall_loss = (
        f"{Color.GREEN}0.0%{Color.RESET}"
        if total_lost == 0
        else (
            f"{Color.YELLOW}{total_loss_pct:.1f}%{Color.RESET}"
            if total_loss_pct < 5
            else f"{Color.RED}{total_loss_pct:.1f}%{Color.RESET}"
        )
    )

    print(
        f'  {"TOTAL":<14} {"":<7} {"":<8} {"":<9} {Color.BOLD}{total_req:<10}{Color.RESET} '
        f"{Color.BOLD}{total_rep:<9}{Color.RESET} {overall_loss:<8} "
        f'{Color.BOLD}{total_lost:<6}{Color.RESET} {"":<14} {overall_status}'
    )
    print()


# ─── HTML rendering ────────────────────────────────────────────────────────────

CSS = """
body { font-family: 'SF Mono', Monaco, 'Cascadia Code', monospace; background:#0d1117; color:#c9d1d9; margin:24px; }
h1 { color:#58a6ff; font-weight:400; font-size:20px; }
h2 { color:#8b949e; font-weight:400; font-size:14px; margin:4px 0; }
table { border-collapse:collapse; width:100%; margin:12px 0; font-size:13px; }
th { background:#161b22; color:#8b949e; text-align:left; padding:6px 10px; border:1px solid #30363d; font-weight:500; }
td { padding:4px 10px; border:1px solid #21262d; white-space:nowrap; }
tr:nth-child(even) { background:#0d1117; }
tr:nth-child(odd) { background:#161b22; }
tr:hover { background:#1c2128; }
.green { color:#3fb950; }
.yellow { color:#d29922; }
.red { color:#f85149; }
.dim { color:#484f58; }
.cyan { color:#58a6ff; }
.total { background:#1c2128; font-weight:bold; }

"""


def _tag(name: str, content: str = "", cls: str = "", **attrs) -> str:
    cls_attr = f' class="{cls}"' if cls else ""
    extra = "".join(f' {k}="{v}"' for k, v in attrs.items())
    return f"<{name}{cls_attr}{extra}>{content}</{name}>"


def _cell(value, cls: str = "") -> str:
    return _tag("td", str(value), cls)


def _loss_cell(loss_pct: float, lost: int) -> str:
    if lost == 0:
        return _cell(f"{loss_pct:.1f}%", "green")
    if loss_pct < 5:
        return _cell(f"{loss_pct:.1f}%", "yellow")
    return _cell(f"{loss_pct:.1f}%", "red")


def _status_cell(lost: int) -> str:
    if lost == 0:
        return _cell("OK", "green")
    return _cell("LOSS", "red")


def _render_html_page(title: str, body_parts: List[str], extra: str = "") -> str:
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        _tag("title", title),
        _tag("style", CSS),
        "</head><body>",
        _tag("h1", title),
        extra,
        *body_parts,
        "</body></html>",
    ]
    return "\n".join(parts)


def render_sessions_html(sessions: List[dict], total_packets: int) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    target = sessions[0]["dst"] if sessions else "N/A"

    rows = []
    total_req = total_rep = total_lost = 0
    for s in sessions:
        sid = str(s["icmp_id"])
        sid_disp = _tag("span", sid, "dim") if s.get("merged") else sid

        size = str(s["min_len"]) if s["min_len"] == s["max_len"] else f'{s["min_len"]}-{s["max_len"]}'
        ttl = str(s["ttl_min"]) if s["ttl_min"] == s["ttl_max"] else f'{s["ttl_min"]}-{s["ttl_max"]}'
        seq_range = f'{s["seq_min"]}-{s["seq_max"]}'
        loss_str = _loss_cell(s["loss_pct"], s["lost"])
        status = _status_cell(s["lost"])

        rows.append(
            _tag("tr",
                _cell(sid_disp) + _cell(s["type"]) + _cell(size) + _cell(ttl) +
                _cell(str(s["requests"])) + _cell(str(s["replies"])) +
                loss_str + _cell(str(s["lost"])) + _cell(seq_range) + status
            )
        )
        total_req += s["requests"]
        total_rep += s["replies"]
        total_lost += s["lost"]

    total_loss_pct = (total_lost / total_req * 100) if total_req > 0 else 0.0
    rows.append(
        _tag("tr",
            _cell("TOTAL", "dim") + _cell("") + _cell("") + _cell("") +
            _cell(str(total_req)) + _cell(str(total_rep)) +
            _loss_cell(total_loss_pct, total_lost) + _cell(str(total_lost)) +
            _cell("") + _status_cell(total_lost),
            "total"
        )
    )

    thead = _tag("tr",
        _tag("th", "Session ID") + _tag("th", "Type") + _tag("th", "Size") +
        _tag("th", "TTL") + _tag("th", "Requests") + _tag("th", "Replies") +
        _tag("th", "Loss%") + _tag("th", "Lost") + _tag("th", "Seq Range") +
        _tag("th", "Status")
    )
    table = _tag("table", _tag("thead", thead) + _tag("tbody", "\n".join(rows)))
    info = _tag("h2", f"Target: {target} | Time: {now} | Packets: {total_packets} | Sessions: {len(sessions)}")
    return _render_html_page(f"ICMP Session Monitor - {target}", [info, table])


def render_directions_html(packets: List[dict]) -> str:
    flows = defaultdict(lambda: {"packets": 0, "sessions": set(), "requests": 0, "replies": 0})
    for p in packets:
        client, server = (p["src"], p["dst"]) if p["type"] == "request" else (p["dst"], p["src"])
        key = (client, server)
        f = flows[key]
        f["packets"] += 1
        f["sessions"].add(p["icmp_id"])
        if p["type"] == "request":
            f["requests"] += 1
        else:
            f["replies"] += 1

    rows = []
    for (src, dst), f in sorted(flows.items(), key=lambda x: -x[1]["packets"]):
        sessions_count = len(f["sessions"])
        dir_cls = "cyan" if f["requests"] > f["replies"] else "yellow"
        dir_label = "Out" if f["requests"] > f["replies"] else "In"
        rows.append(
            _tag("tr",
                _cell(src) + _cell(dst) + _cell(str(f["packets"])) +
                _cell(str(sessions_count)) + _cell(str(f["requests"])) +
                _cell(str(f["replies"])) + _cell(dir_label, dir_cls)
            )
        )

    thead = _tag("tr",
        _tag("th", "Source") + _tag("th", "Destination") + _tag("th", "Packets") +
        _tag("th", "Sessions") + _tag("th", "Requests") + _tag("th", "Replies") +
        _tag("th", "Direction")
    )
    table = _tag("table", _tag("thead", thead) + _tag("tbody", "\n".join(rows)))
    info = _tag("h2", f"Total flows: {len(flows)} | Total packets: {len(packets)}")
    note = _tag("p", "Use --host <IP> to filter by a specific host", "dim")
    return _render_html_page("ICMP Flow Directions", [info, table, note])


def render_session_detail_html(packets: List[dict], session_id: int) -> str:
    session_pkts = [p for p in packets if p["icmp_id"] == session_id]
    if not session_pkts:
        return _render_html_page("Session Not Found",
            [_tag("p", f"Session ID {session_id} not found.", "red")])

    reqs = {}
    replies = {}
    for p in session_pkts:
        if p["type"] == "request":
            reqs.setdefault(p["seq"], []).append(p)
        else:
            replies.setdefault(p["seq"], []).append(p)

    lost_seqs = sorted(set(reqs) - set(replies))
    all_seqs = sorted(set(reqs) | set(replies))
    client = session_pkts[0]["src"] if session_pkts[0]["type"] == "request" else session_pkts[0]["dst"]
    server = session_pkts[0]["dst"] if session_pkts[0]["type"] == "request" else session_pkts[0]["src"]

    rows = []
    for i, seq in enumerate(all_seqs, 1):
        req = reqs.get(seq, [None])[0]
        rep = replies.get(seq, [None])[0]

        if req and rep:
            ts = req["time"]
            direction = "Bidir"
            src = req["src"]
            dst = req["dst"]
            ttl_str = str(req["ttl"])
            size = f'{req["length"]}/{rep["length"]}'
            status = _tag("span", "OK", "green")
        elif req:
            ts = req["time"]
            direction = "Out"
            src = req["src"]
            dst = req["dst"]
            ttl_str = str(req["ttl"])
            size = str(req["length"])
            status = _tag("span", "LOST", "red")
        else:
            ts = rep["time"]
            direction = "In"
            src = rep["src"]
            dst = rep["dst"]
            ttl_str = "-"
            size = str(rep["length"])
            status = _tag("span", "ORPHAN", "yellow")

        rows.append(
            _tag("tr",
                _cell(str(i), "dim") + _cell(ts) + _cell(direction) +
                _cell(src) + _cell(dst) + _cell(ttl_str) +
                _cell(str(seq)) + _cell(size) + _tag("td", status)
            )
        )

    thead = _tag("tr",
        _tag("th", "#") + _tag("th", "Timestamp") + _tag("th", "Dir") +
        _tag("th", "Src") + _tag("th", "Dst") + _tag("th", "TTL") +
        _tag("th", "Seq") + _tag("th", "Size") + _tag("th", "Status")
    )
    table = _tag("table", _tag("thead", thead) + _tag("tbody", "\n".join(rows)))

    loss_info = _tag("p", f"Lost seq numbers: {', '.join(str(s) for s in lost_seqs)}", "red") if lost_seqs \
                else _tag("p", "No packet loss.", "green")

    info = _tag("h2",
        f"Source: {client} | Destination: {server} | "
        f"Requests: {len(reqs)} | Replies: {len(replies)} | "
        f"Lost: {len(lost_seqs)} | Loss%: {(len(lost_seqs) / len(reqs) * 100):.1f}%"
    )
    return _render_html_page(f"ICMP Session Detail - ID {session_id}",
        [info, table, loss_info])


ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def write_output(content_or_func, path: str, *args, **kwargs):
    """Write output to file or stdout.

    If path ends with .html, renders HTML and writes. Otherwise writes
    stdout content (ANSI-stripped) to text file. If path is None, prints
    to stdout (with ANSI).
    """
    is_html = path and path.lower().endswith(".html")

    if path is None:
        if callable(content_or_func):
            content_or_func(*args, **kwargs)
        else:
            print(content_or_func)
        return

    if is_html:
        html = content_or_func(*args, **kwargs) if callable(content_or_func) else content_or_func
        with open(path, "w") as f:
            f.write(html)
        print(f"{Color.GREEN}HTML report saved to: {path}{Color.RESET}")
        return

    # Plain text: capture print output, strip ANSI, write to file
    if callable(content_or_func):
        old_stdout = sys.stdout
        sys.stdout = buf = StringIO()
        try:
            content_or_func(*args, **kwargs)
        finally:
            sys.stdout = old_stdout
        text = ANSI_RE.sub("", buf.getvalue())
    else:
        text = ANSI_RE.sub("", content_or_func)

    with open(path, "w") as f:
        f.write(text)
    print(f"{Color.GREEN}Report saved to: {path}{Color.RESET}")


# ─── Size filter ──────────────────────────────────────────────────────────────


def parse_size_filter(size_arg: str):
    if "-" in size_arg:
        parts = size_arg.split("-", 1)
        lo = int(parts[0])
        hi = int(parts[1])
        return lo, hi
    else:
        v = int(size_arg)
        return v, v


def filter_sessions_by_size(sessions: List[dict], size_arg: str) -> List[dict]:
    lo, hi = parse_size_filter(size_arg)
    return [s for s in sessions if s["min_len"] >= lo and s["max_len"] <= hi]


# ─── Session detail display ───────────────────────────────────────────────────


def display_session_detail(packets: List[dict], session_id: int):
    session_pkts = [p for p in packets if p["icmp_id"] == session_id]
    if not session_pkts:
        print(f"{Color.YELLOW}Session ID {session_id} not found.{Color.RESET}")
        return

    reqs = {}
    replies = {}
    for p in session_pkts:
        if p["type"] == "request":
            reqs.setdefault(p["seq"], []).append(p)
        else:
            replies.setdefault(p["seq"], []).append(p)

    lost_seqs = sorted(set(reqs) - set(replies))
    all_seqs = sorted(set(reqs) | set(replies))

    sep = "\u2550" * 100
    thin_sep = "\u2500" * 100

    client = (
        session_pkts[0]["src"]
        if session_pkts[0]["type"] == "request"
        else session_pkts[0]["dst"]
    )
    server = (
        session_pkts[0]["dst"]
        if session_pkts[0]["type"] == "request"
        else session_pkts[0]["src"]
    )

    print(f"\n{sep}")
    print(f"  ICMP Session Detail - ID: {Color.CYAN}{session_id}{Color.RESET}")
    print(f"{sep}")
    print(
        f"  {Color.DIM}Source:{Color.RESET} {client}  {Color.DIM}Destination:{Color.RESET} {server}"
    )
    print(
        f"  {Color.DIM}Requests:{Color.RESET} {len(reqs)}  "
        f"{Color.DIM}Replies:{Color.RESET} {len(replies)}  "
        f"{Color.DIM}Lost:{Color.RESET} {len(lost_seqs)}  "
        f"{Color.DIM}Loss%:{Color.RESET} "
        f"{Color.RED if len(lost_seqs) > 0 else Color.GREEN}"
        f"{(len(lost_seqs) / len(reqs) * 100):.1f}%{Color.RESET}"
    )
    print(f"{thin_sep}")

    hdr = (
        f'{Color.DIM}{"#":>4} {"Timestamp":<16} {"Dir":<5} '
        f'{"Src":<16} {"Dst":<16} {"TTL":>4} {"Seq":>5} {"Size":>5} Status{Color.RESET}'
    )
    print(hdr)
    print(f"{Color.DIM}{thin_sep}{Color.RESET}")

    for i, seq in enumerate(all_seqs, 1):
        req = reqs.get(seq, [None])[0]
        rep = replies.get(seq, [None])[0]

        if req and rep:
            ts = req["time"]
            direction = "Bidir"
            src = f'{req["src"]}'
            dst = f'{req["dst"]}'
            ttl_str = str(req["ttl"])
            size = f'{req["length"]}/{rep["length"]}'
            status = f"{Color.GREEN}OK{Color.RESET}"
        elif req:
            ts = req["time"]
            direction = "Out"
            src = req["src"]
            dst = req["dst"]
            ttl_str = str(req["ttl"])
            size = str(req["length"])
            status = f"{Color.RED}LOST{Color.RESET}"
        else:
            ts = rep["time"]
            direction = "In"
            src = rep["src"]
            dst = rep["dst"]
            ttl_str = "-"
            size = str(rep["length"])
            status = f"{Color.YELLOW}ORPHAN{Color.RESET}"

        line = (
            f"  {i:>4} {ts:<16} {direction:<5} "
            f"{src:<16} {dst:<16} {ttl_str:>4} {seq:>5} {size:>5} {status}"
        )
        print(line)

    print(f"{thin_sep}")

    if lost_seqs:
        print(
            f"  {Color.RED}Lost seq numbers: {', '.join(str(s) for s in lost_seqs)}{Color.RESET}"
        )
    else:
        print(f"  {Color.GREEN}No packet loss.{Color.RESET}")
    print()


# ─── Directions display ────────────────────────────────────────────────────────


def display_directions(packets: List[dict]):
    flows = defaultdict(lambda: {"packets": 0, "sessions": set(), "requests": 0, "replies": 0})

    for p in packets:
        if p["type"] == "request":
            client, server = p["src"], p["dst"]
        else:
            client, server = p["dst"], p["src"]
        key = (client, server)
        f = flows[key]
        f["packets"] += 1
        f["sessions"].add(p["icmp_id"])
        if p["type"] == "request":
            f["requests"] += 1
        else:
            f["replies"] += 1

    sep = "\u2550" * 80
    thin_sep = "\u2500" * 80

    print(f"\n{sep}")
    print(f"  ICMP Flow Directions")
    print(f"{sep}")
    print(f"  Total flows: {Color.BOLD}{len(flows)}{Color.RESET} | Total packets: {Color.BOLD}{len(packets)}{Color.RESET}")
    print(f"{thin_sep}")

    hdr = (
        f'{Color.DIM}{"Source":<16} {"Destination":<16} {"Packets":<9} '
        f'{"Sessions":<10} {"Requests":<10} {"Replies":<9} Direction{Color.RESET}'
    )
    print(hdr)
    print(f"{Color.DIM}{thin_sep}{Color.RESET}")

    for (src, dst), f in sorted(flows.items(), key=lambda x: -x[1]["packets"]):
        sessions_count = len(f["sessions"])
        dir_label = f"{Color.CYAN}Out{Color.RESET}" if f["requests"] > f["replies"] else f"{Color.YELLOW}In{Color.RESET}"
        print(
            f"  {src:<16} {dst:<16} {f['packets']:<9} "
            f"{sessions_count:<10} {f['requests']:<10} {f['replies']:<9} {dir_label}"
        )

    print(f"{thin_sep}")
    print(f"  {Color.DIM}Use --host <IP> to filter by a specific host{Color.RESET}")
    print()


# ─── Main ─────────────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(
        description="Analyze ICMP sessions from a pcap file.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s icmp_traffic.pcap\n"
            "  %(prog)s icmp_traffic.pcap --host 166.117.32.120\n"
            "  %(prog)s icmp_traffic.pcap --out report.html\n"
            "  %(prog)s icmp_traffic.pcap --out result.txt\n"
            "  %(prog)s icmp_traffic.pcap --merge\n"
            "  %(prog)s icmp_traffic.pcap -s 44\n"
            "  %(prog)s icmp_traffic.pcap -s 1400-1500\n"
            "  %(prog)s icmp_traffic.pcap --session 40290\n"
            "  %(prog)s icmp_traffic.pcap --type mtr\n"
            "  %(prog)s icmp_traffic.pcap -t ping -s 1400-1500\n"
            "  %(prog)s icmp_traffic.pcap --directions --out flows.html\n"
        ),
    )
    parser.add_argument("pcap", help="Path to pcap file")
    parser.add_argument("--host", "-H", help="Filter by destination host")
    parser.add_argument("--out", "-o", help="Write output to file (.html for HTML, or plain text)")
    parser.add_argument(
        "--merge", "-m", action="store_true", help="Merge multi-ID sessions into groups"
    )
    parser.add_argument(
        "--size", "-s", type=str, help="Filter by packet size (e.g. 64, 1400-1500)"
    )
    parser.add_argument(
        "--session", "-S", type=int, help="Show detailed info for a specific session ID"
    )
    parser.add_argument(
        "--type", "-t", choices=["ping", "mtr"],
        help="Filter sessions by type (ping or mtr)"
    )
    parser.add_argument(
        "--directions", "-d", action="store_true",
        help="Show flow directions (src->dst pairs) instead of session table"
    )

    args = parser.parse_args()

    # Validate prerequisites
    try:
        subprocess.run(["tcpdump", "--version"], capture_output=True)
    except FileNotFoundError:
        print(f"{Color.RED}Error: tcpdump is required but not found.{Color.RESET}")
        sys.exit(1)

    print(f"{Color.DIM}Reading pcap: {args.pcap}{Color.RESET}")
    packets = parse_pcap(args.pcap, args.host)

    if not packets:
        print(f"{Color.YELLOW}No ICMP packets found.{Color.RESET}")
        sys.exit(1)

    if args.out and args.out.lower().endswith(".html"):
        if args.directions:
            write_output(render_directions_html, args.out, packets)
        elif args.session is not None:
            write_output(render_session_detail_html, args.out, packets, args.session)
        else:
            sessions = build_sessions(packets)
            sessions = _apply_filters(sessions, args)
            write_output(render_sessions_html, args.out, sessions, len(packets))
        return

    if args.directions:
        write_output(display_directions, args.out, packets)
        return

    if args.session is not None:
        write_output(display_session_detail, args.out, packets, args.session)
        return

    sessions = build_sessions(packets)
    sessions = _apply_filters(sessions, args)
    write_output(display_sessions, args.out, sessions, len(packets))


def _apply_filters(sessions: List[dict], args) -> List[dict]:
    if args.size:
        before = len(sessions)
        sessions = filter_sessions_by_size(sessions, args.size)
        if not sessions:
            print(
                f"{Color.YELLOW}No sessions match size filter: {args.size}{Color.RESET}"
            )
            sys.exit(1)
        print(
            f"{Color.DIM}Size filter: {args.size} ({before} -> {len(sessions)} sessions){Color.RESET}"
        )

    if args.type:
        before = len(sessions)
        sessions = [s for s in sessions if s["type"].lower() == args.type.lower()]
        if not sessions:
            print(
                f"{Color.YELLOW}No sessions match type filter: {args.type}{Color.RESET}"
            )
            sys.exit(1)
        print(
            f"{Color.DIM}Type filter: {args.type} ({before} -> {len(sessions)} sessions){Color.RESET}"
        )

    if args.merge:
        merged = merge_multi_id_sessions(sessions)
        for s in merged:
            if s["requests"] > 0:
                s["loss_pct"] = (s["lost"] / s["requests"]) * 100
            else:
                s["loss_pct"] = 0.0
        sessions = merged

    return sessions


if __name__ == "__main__":
    main()
