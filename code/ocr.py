"""Read screenshots (PNG) and PDF documents.

Text comes from `tesseract` / `pdftotext` when installed.  Business facts are then extracted with
line-local patterns: a resource id found on the same line as an email / user reference belongs to that
person.  OCR noise in e-mail addresses is repaired against the user directory (fuzzy match), and the data
catalog's LINK_RESOURCE_IDENTITY activity rows (resource -> email/user) ground the screenshots further.
"""
import difflib
import os
import re
import shutil
import subprocess

from extract import Obs, Snapshot, mk_ids, merge_ids, ref_ids, EMAIL

RID = re.compile(r"\b(account|search|support|analytics|export|data[_\. ]?flow|backup|audit[_ ]?record|tombstone|marketing|legal[_ ]?hold)[_\.\- ]?(\d{1,5})\b", re.I)
USER = re.compile(r"\buser[_ ](\d+)\b", re.I)
PREFIX_KIND = {"account": "account", "search": "search", "support": "support_msg", "analytics": "analytics",
               "export": "export", "data_flow": "flow", "backup": "backup", "audit_record": "audit",
               "tombstone": "tombstone", "marketing": "marketing", "legal_hold": "legal"}
PREFIX_SYS = {"account": "account_service", "search": "search_service", "support": "support_platform",
              "analytics": "analytics_platform", "export": "export_service", "data_flow": "integration_service",
              "backup": "backup_service", "audit_record": "security_service", "tombstone": "identity_service",
              "marketing": "analytics_platform", "legal_hold": "legal_service"}


def _norm_prefix(p):
    p = re.sub(r"[ \.]", "_", p.lower())
    return {"dataflow": "data_flow", "auditrecord": "audit_record", "legalhold": "legal_hold"}.get(p.replace("_", ""), p) \
        if p.replace("_", "") in ("dataflow", "auditrecord", "legalhold") else p


def read_text(path):
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext == ".pdf" and shutil.which("pdftotext"):
            return subprocess.run(["pdftotext", "-layout", path, "-"], capture_output=True, text=True, timeout=60).stdout
        if ext in (".png", ".jpg", ".jpeg") and shutil.which("tesseract"):
            return subprocess.run(["tesseract", path, "-", "--psm", "6"], capture_output=True, text=True, timeout=120).stdout
    except Exception:
        return ""
    return ""


class Repair:
    """Fix OCR noise in e-mail addresses using the directory of known identities."""

    def __init__(self, emails):
        self.emails = sorted(set(emails))
        self.set = set(self.emails)

    def email(self, e):
        e = e.strip(".,;:()[]").lower()
        if e in self.set:
            return e
        m = difflib.get_close_matches(e, self.emails, n=1, cutoff=0.88)
        return m[0] if m else e


def load_doc(evid, path, captured_at, snaps, repair, catalog):
    text = read_text(path)
    if not text.strip():
        return []
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    lower = text.lower()
    is_attachment = "attachment" in lower and ("file " in lower or ".pdf" in lower)
    out, seen = [], {}
    doc_emails = [repair.email(e) for e in EMAIL.findall(text)]
    doc_users = {"user_" + u for u in USER.findall(text)}
    for i, line in enumerate(lines):
        for m in RID.finditer(line):
            prefix = _norm_prefix(m.group(1))
            if prefix not in PREFIX_KIND:
                continue
            rid = f"{prefix}_{m.group(2)}"
            emails = [repair.email(e) for e in EMAIL.findall(line)]
            users = ["user_" + u for u in USER.findall(line)]
            # a "Record ... audit_record_003" line is followed by "subject reference user_03" detail lines
            nxt = " ".join(lines[i + 1:i + 3])
            if prefix == "audit_record" and not users:
                users = ["user_" + u for u in USER.findall(nxt)]
            ids = mk_ids(emails=emails, users=users)
            if not (emails or users) and len(set(doc_emails)) + len(doc_users) <= 2:
                ids = mk_ids(emails=doc_emails, users=sorted(doc_users))   # single-subject document
            cat = catalog.get(rid)
            if cat:
                ids = merge_ids(ids, cat)
            kind = PREFIX_KIND[prefix]
            if prefix == "support" and is_attachment:
                kind = "support_att"
            attrs = {}
            if kind == "analytics":
                attrs["identifiable"] = bool(emails or doc_emails)
            elif kind == "support_msg":
                attrs["exposed"] = bool(emails or doc_emails)
            elif kind == "flow":
                attrs["enabled"] = not re.search(r"disabled|paused|stopped", lower)
            elif kind == "backup":
                attrs["restore_allowed"] = not re.search(r"blocked|restore disabled|restore blocked", lower)
            elif kind == "tombstone":
                attrs["exposed"] = bool(doc_emails)
            elif kind == "audit":
                mr = re.search(r"retain until\s+(\d{1,2} \w{3} \d{4})", lower)
                if mr:
                    attrs["retention_text"] = mr.group(1)
            key = rid
            if key in seen:
                o = seen[key]
                o.ids = merge_ids(o.ids, ids)
                continue
            o = Obs(evid, captured_at, PREFIX_SYS[prefix], rid, kind, True, ids, attrs)
            seen[key] = o
            out.append(o)
    snaps.append(Snapshot(evid, captured_at, os.path.basename(path), set(), complete=False))
    return out


def build_catalog(activity_rows):
    """LINK_RESOURCE_IDENTITY rows: 'Data catalog linked X (X) to <email> and <user_id>.'"""
    cat = {}
    for r in activity_rows:
        if r["event_type"] != "LINK_RESOURCE_IDENTITY":
            continue
        m = re.search(r"linked\s+(\S+)\s+\(\S+\)\s+to\s+(\S+@\S+?)\s+and\s+(user_\d+)", r["details"])
        if m:
            cat[r["resource_id"]] = mk_ids(emails=[m.group(2).rstrip(".")], users=[m.group(3)])
    return cat
