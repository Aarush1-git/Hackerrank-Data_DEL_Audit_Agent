"""Tolerant parser that turns heterogeneous log lines into flat dicts.

Supported shapes (all seen in dataset/evidence/logs):
  - ``ts level=INFO service=x event=y key=value ...``
  - ``ts [LEVEL] [service] [trace] event: key="value" ...``
  - ``ts <15>1 node svc trace - - level=.. event="..." key="v"``
  - ``ts {"severity":..., "event": ...}`` (JSON lines)
  - ``ts | LEVEL | service | trace | event | key="v" ...``
  - ``ts requestId=.. level=.. function=svc message="k=\\"v\\" ..."``
"""
import json
import re

TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s*(.*)$")
PAIR_RE = re.compile(r'([A-Za-z_][\w\.]*)=(?:\\"(.*?)\\"|"(.*?)"|(\S+))')
BRACKET_RE = re.compile(r"^\[(\w+)\]\s+\[(\w+)\]\s+\[([\w\-]+)\]\s+(\w+):\s*(.*)$")
PIPE_RE = re.compile(r"^\|?\s*(\w+)\s*\|\s*(\w+)\s*\|\s*([\w\-]+)\s*\|\s*(\w+)\s*\|\s*(.*)$")
SYSLOG_RE = re.compile(r"^<\d+>\d+\s+\S+\s+(\w+)\s+([\w\-]+)\s+-\s+-\s+(.*)$")


def _pairs(text):
    out = {}
    for m in PAIR_RE.finditer(text):
        k = m.group(1)
        v = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
        out[k] = v
    return out


def parse_line(line):
    """Return a flat dict for one log line, or None when it is not parseable."""
    line = line.rstrip("\n")
    m = TS_RE.match(line)
    if not m:
        return None
    ts, rest = m.group(1), m.group(2).strip()
    rec = {"ts": ts}
    if rest.startswith("{"):
        try:
            obj = json.loads(rest)
        except ValueError:
            return None
        rec.update({k: v for k, v in obj.items()})
        rec.setdefault("service", obj.get("logger"))
        return _finish(rec)
    mb = BRACKET_RE.match(rest)
    if mb:
        rec.update(level=mb.group(1), service=mb.group(2), trace_id=mb.group(3), event=mb.group(4))
        rec.update(_pairs(mb.group(5)))
        return _finish(rec)
    mp = PIPE_RE.match(rest)
    if mp:
        rec.update(level=mp.group(1), service=mp.group(2), trace_id=mp.group(3), event=mp.group(4))
        rec.update(_pairs(mp.group(5)))
        return _finish(rec)
    ms = SYSLOG_RE.match(rest)
    if ms:
        rec.update(service=ms.group(1), trace_id=ms.group(2))
        rec.update(_pairs(ms.group(3)))
        return _finish(rec)
    pairs = _pairs(rest)
    if "message" in pairs and "function" in pairs:
        inner = _pairs(pairs["message"].replace('\\"', '"'))
        rec.update(pairs)
        rec["service"] = pairs.get("function")
        rec["trace_id"] = pairs.get("requestId")
        rec.update(inner)
        return _finish(rec)
    rec.update(pairs)
    return _finish(rec)


def _finish(rec):
    for k, v in list(rec.items()):
        if isinstance(v, str) and v in ("null", "None"):
            rec[k] = None
    if "event" in rec and isinstance(rec["event"], str):
        rec["event"] = rec["event"].strip()
    return rec


def parse_file(path):
    out = []
    with open(path, errors="replace") as fh:
        for line in fh:
            r = parse_line(line)
            if r:
                out.append(r)
    return out
