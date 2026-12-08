"""Turn every evidence file into normalized observations.

An observation says: at time ``t`` (as captured/observed in evidence ``evid``) the
resource ``rid`` of system ``sysid`` was seen with a given state.  Absence is
recorded explicitly (``present=False``) when the evidence says "not found",
and implicitly through ``Snapshot.covers`` for point-in-time snapshots.
"""
import csv
import json
import os
import re
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field

import logparse

HEX64 = re.compile(r"^[0-9a-f]{64}$")
EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

PREFIX_SYSTEM = {
    "account": "account_service",
    "search": "search_service",
    "support": "support_platform",
    "analytics": "analytics_platform",
    "export": "export_service",
    "data_flow": "integration_service",
    "backup": "backup_service",
    "audit_record": "security_service",
    "legal_hold": "legal_service",
    "tombstone": "identity_service",
    "marketing": "marketing_platform",
    "cache": "cache_service",
}


def prefix_of(rid):
    m = re.match(r"^([a-z_]+?)_\d+$", rid or "")
    return m.group(1) if m else ""


def norm_phone(p):
    return re.sub(r"\D", "", p) if p else ""


@dataclass
class Obs:
    evid: str
    t: str
    sysid: str
    rid: str
    kind: str          # account search support_msg support_att analytics marketing export flow backup audit legal tombstone ...
    present: object    # True / False / None
    ids: dict = field(default_factory=dict)    # emails, users, hashes, phones, names (sets)
    attrs: dict = field(default_factory=dict)


@dataclass
class Snapshot:
    evid: str
    t: str
    origin: str
    covers: set          # system ids covered by the snapshot (for implicit absence)
    complete: bool = True
    topo: str = "primary"   # "primary" or "replica:<table>"; replicas drift independently of the primary
    fcap: str = ""          # capture time of the evidence file (manifest)
    weak: bool = False      # sampled listing: absence only fills gaps, it never overrides an explicit observation


def mk_ids(emails=(), users=(), hashes=(), phones=(), names=()):
    d = {
        "emails": {e.strip().lower() for e in emails if e and "@" in str(e)},
        "users": {u.strip().lower() for u in users if u and re.match(r"^user_\d+$", str(u).strip().lower())},
        "hashes": {h.strip().lower() for h in hashes if h and HEX64.match(str(h).strip().lower())},
        "phones": {norm_phone(p) for p in phones if p and len(norm_phone(p)) >= 7},
        "names": {n.strip().lower() for n in names if n and len(str(n).strip()) > 3},
    }
    return d


def ref_ids(ref):
    """subject_reference / lookup values are emails, user ids or hashes."""
    if ref is None:
        return mk_ids()
    ref = str(ref).strip()
    low = ref.lower()
    if "@" in ref:
        return mk_ids(emails=[ref])
    if HEX64.match(low):
        return mk_ids(hashes=[low])
    if low.startswith("user_"):
        return mk_ids(users=[low])
    return mk_ids()


def merge_ids(*ds):
    out = mk_ids()
    for d in ds:
        for k, v in d.items():
            out[k] |= v
    return out


def truthy(v):
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    return str(v).strip().lower() in ("1", "true", "yes", "y", "active", "enabled")


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------

def _result_obs(evid, t, r):
    """Ledger style rows: system / resource_id / record_type / result / subject_reference."""
    sysid, rid, rtype, res = r["system"], r["resource_id"], r["record_type"], r["result"]
    ids = ref_ids(r.get("subject_reference"))
    res_u = str(res).upper()
    attrs = {}
    kind = {
        "USER_PROFILE": "account", "SEARCH_INDEX_ENTRY": "search", "SUPPORT_MESSAGE": "support_msg",
        "SUPPORT_ATTACHMENT": "support_att", "ANALYTICS_PROFILE": "analytics", "USER_EXPORT": "export",
        "DATA_FLOW": "flow", "BACKUP_ARCHIVE": "backup", "SECURITY_AUDIT_LOG": "audit",
        "LEGAL_HOLD_RECORD": "legal", "ACCOUNT_TOMBSTONE": "tombstone", "MARKETING_PROFILE": "marketing",
        "CACHE_ENTRY": "cache", "SECONDARY_IDENTIFIER": "secondary_id", "EMAIL_DELIVERY_LOG": "email_log",
        "PRODUCT_TELEMETRY": "telemetry",
    }.get(rtype, rtype.lower())
    present = res_u not in ("NOT_FOUND", "ABSENT", "DELETED", "NONE")
    if kind == "analytics":
        attrs["identifiable"] = res_u == "IDENTIFIABLE"
    if kind == "support_msg":
        attrs["exposed"] = res_u == "IDENTIFIABLE"
    if kind == "flow":
        attrs["enabled"] = res_u == "ACTIVE"
    if kind == "backup":
        attrs["restore_allowed"] = res_u == "ACTIVE"
    if kind == "tombstone":
        attrs["exposed"] = res_u in ("IDENTIFIABLE", "FOUND", "EXPOSED")
    return Obs(evid, t, sysid, rid, kind, present, ids, attrs)


def load_json(evid, path, captured_at, snaps):
    out = []
    with open(path) as fh:
        d = json.load(fh)
    if not isinstance(d, dict):
        return out
    t = d.get("captured_at") or d.get("exported_at") or captured_at
    # ledger style
    if "records" in d and d["records"] and "record_type" in d["records"][0]:
        systems = set()
        for r in d["records"]:
            out.append(_result_obs(evid, r.get("recorded_at") or t, r))
            systems.add(r["system"])
        snaps.append(Snapshot(evid, t, d.get("origin", ""), set(), complete=False))
        return out
    # collection style (analytics report, export jobs)
    if "collection" in d and "records" in d:
        coll = d["collection"]
        if coll == "customer_analytics_reports":
            for r in d["records"]:
                out.append(analytics_obs(evid, t, r))
            snaps.append(Snapshot(evid, t, d.get("source", ""), {"analytics_platform"}, complete=False))
        elif coll == "customer_export_jobs":
            for r in d["records"]:
                out.append(export_obs(evid, t, r.get("resource_id"), r.get("owner_email"), None, None,
                                      r.get("download_available", True)))
            snaps.append(Snapshot(evid, t, d.get("source", ""), {"export_service"}, complete=False))
        return out
    # snapshot bundle
    if "snapshots" in d:
        for s in d["snapshots"]:
            st = s.get("captured_at") or t
            store = s.get("data_store")
            coll = s.get("collection")
            for r in s.get("records", []):
                out.extend(collection_obs(evid, st, store, coll, r))
            snaps.append(Snapshot(evid, st, d.get("source", ""), {store}, complete=True, weak=True))
        return out
    # per-service resource export
    if "service_exports" in d:
        for service, body in d["service_exports"].items():
            for key, lst in body.items():
                for r in lst:
                    out.extend(service_export_obs(evid, t, service, key, r))
            snaps.append(Snapshot(evid, t, d.get("source", ""), {service}, complete=False))
        return out
    return out


def analytics_obs(evid, t, r):
    ids = mk_ids([r.get("email")], [r.get("user_id") or r.get("customer_reference")],
                 [r.get("email_hash")], [r.get("phone")])
    ident = bool(r.get("email") or r.get("phone") or r.get("email_hash") or r.get("user_id") or r.get("customer_reference"))
    return Obs(evid, t, "analytics_platform", r["resource_id"], "analytics", True, ids,
               {"identifiable": ident})


def export_obs(evid, t, rid, email, phone, ref, available):
    ids = merge_ids(mk_ids([email], [ref], [], [phone]), ref_ids(ref))
    return Obs(evid, t, "export_service", rid, "export", bool(available) if available is not None else True, ids, {})


def collection_obs(evid, t, store, coll, r):
    rid = r.get("resource_id")
    if store == "account_service":
        ids = mk_ids([r.get("email")], [r.get("customer_reference")], [r.get("email_hash")],
                     [r.get("phone")], [r.get("full_name")])
        return [Obs(evid, t, store, rid, "account", True, ids, {"status": r.get("account_status")})]
    if store == "search_service":
        doc = r.get("document") or r
        ids = mk_ids([doc.get("email")], [doc.get("customer_reference")], [doc.get("email_hash")],
                     [doc.get("phone")], [doc.get("display_name")])
        return [Obs(evid, t, store, rid, "search", True, ids, {})]
    if store == "analytics_platform":
        return [analytics_obs(evid, t, r)]
    if store == "support_platform":
        if coll == "ticket_attachments":
            ids = mk_ids([r.get("uploaded_by")])
            return [Obs(evid, t, store, rid, "support_att", True, ids, {})]
        text = r.get("message_text") or ""
        ids = merge_ids(ref_ids(r.get("subject_reference")), mk_ids(EMAIL.findall(text)))
        exposed = bool(EMAIL.search(text))
        return [Obs(evid, t, store, rid, "support_msg", True, ids, {"exposed": exposed})]
    if store == "export_service":
        return [export_obs(evid, t, rid, r.get("owner_email"), None, None, r.get("download_available", True))]
    if store == "integration_service":
        ids = ref_ids(r.get("subject_selector"))
        return [Obs(evid, t, store, rid, "flow", True, ids, {"enabled": bool(r.get("enabled"))})]
    if store == "backup_service":
        ids = ref_ids(r.get("subject_reference"))
        return [Obs(evid, t, store, rid, "backup", True, ids, {"restore_allowed": bool(r.get("restore_allowed"))})]
    if store == "security_service":
        ids = ref_ids(r.get("subject_reference"))
        return [Obs(evid, t, store, rid, "audit", True, ids, {"retention_until": r.get("retention_until")})]
    if store == "legal_service":
        ids = ref_ids(r.get("subject_reference"))
        return [Obs(evid, t, store, rid, "legal", True, ids, {"retained_until": r.get("retained_until")})]
    if store == "identity_service":
        ids = merge_ids(ref_ids(r.get("subject_reference")), mk_ids([r.get("email")], [], [r.get("email_hash")],
                                                                 [r.get("phone")], [r.get("name")]))
        exposed = any(r.get(k) for k in ("name", "email", "phone", "email_hash"))
        return [Obs(evid, t, store, rid, "tombstone", True, ids, {"exposed": exposed})]
    return []


def service_export_obs(evid, t, service, key, r):
    ot = r.get("observed_at") or t
    rid = r.get("resource_id")
    if service == "account_service":
        p = r.get("profile")
        if p:
            ids = mk_ids([p.get("email")], [p.get("customer_reference")], [p.get("email_hash")],
                         [p.get("phone")], [p.get("full_name")])
            return [Obs(evid, ot, service, rid, "account", True, ids, {"status_code": r.get("status_code")})]
        return [Obs(evid, ot, service, rid, "account", False, mk_ids(), {"status_code": r.get("status_code")})]
    if service == "analytics_platform":
        return [analytics_obs(evid, ot, r)]
    if service == "backup_service":
        ids = merge_ids(mk_ids([r.get("customer_email")]), ref_ids(r.get("customer_reference")))
        return [Obs(evid, ot, service, rid, "backup", True, ids, {"restore_allowed": bool(r.get("restore_allowed"))})]
    if service == "export_service":
        return [export_obs(evid, ot, rid, r.get("owner_email"), r.get("owner_phone"), r.get("customer_reference"), True)]
    if service == "integration_service":
        ids = merge_ids(mk_ids([r.get("customer_email")]), ref_ids(r.get("customer_reference")))
        return [Obs(evid, ot, service, rid, "flow", True, ids, {"enabled": bool(r.get("enabled"))})]
    if service == "search_service":
        out = []
        for doc in (r.get("hits") or {}).get("documents", []):
            ids = mk_ids([doc.get("email")], [doc.get("customer_reference")], [doc.get("email_hash")],
                         [doc.get("phone")], [doc.get("display_name")])
            out.append(Obs(evid, ot, service, doc.get("resource_id") or rid, "search", True, ids, {}))
        if not out:
            out.append(Obs(evid, ot, service, rid, "search", False, mk_ids(), {}))
        return out
    if service == "security_service":
        ids = ref_ids(r.get("subject_reference"))
        return [Obs(evid, ot, service, rid, "audit", True, ids, {"retention_until": r.get("retention_until")})]
    if service == "support_platform":
        ids = merge_ids(mk_ids([r.get("requester_email")], [], [], [r.get("requester_phone")], [r.get("requester_name")]),
                        ref_ids(r.get("customer_reference")))
        exposed = bool(r.get("requester_email") or r.get("requester_name") or r.get("requester_phone"))
        return [Obs(evid, ot, service, rid, "support_msg", True, ids, {"exposed": exposed})]
    return []


# --------------------------------------------------------------------------
# SQL snapshots
# --------------------------------------------------------------------------

def load_sql(evid, path, captured_at, snaps):
    out = []
    text = open(path, errors="replace").read()
    m = re.search(r"snapshot_completed_at=(\S+)", text) or re.search(r"Captured at:\s*(\S+)", text)
    t = m.group(1) if m else captured_at
    con = sqlite3.connect(":memory:")
    con.executescript(text)
    con.row_factory = sqlite3.Row
    tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
    covers = set()
    scope_rows = []
    if "snapshot_scope" in tables:
        scope_rows = [(r["origin_system"], r["captured_at"]) for r in con.execute("select * from snapshot_scope")]
        for s, st in scope_rows:
            covers.add(s)
    for tb in tables:
        rows = [dict(r) for r in con.execute(f'select * from "{tb}"')]
        topo = tb
        if tb in ("customer_profiles_primary", "customer_profiles_failover_replica"):
            covers.add("account_service")
            for r in rows:
                ids = mk_ids([r["email"]], [r["user_id"]], [], [r["phone"]], [r["full_name"]])
                out.append(Obs(evid, t, "account_service", r["resource_id"], "account",
                               True, ids, {"status": r["account_status"], "topo": "replica:" + tb if "replica" in tb else "primary"}))
        elif tb == "customer_profiles":
            for r in rows:
                ids = merge_ids(mk_ids([r["email"]], [], [r["email_hash"]], [r["phone"]], [r["full_name"]]),
                                ref_ids(r["customer_reference"]))
                out.append(Obs(evid, t, "account_service", r["resource_id"], "account", True, ids, {"status": r["account_status"]}))
        elif tb == "customer_search_documents":
            for r in rows:
                ids = merge_ids(mk_ids([r["email"]], [], [r["email_hash"]], [r["phone"]], [r["display_name"]]),
                                ref_ids(r["customer_reference"]))
                out.append(Obs(evid, t, "search_service", r["resource_id"], "search", True, ids, {}))
        elif tb == "search_documents_primary":
            covers.add("search_service")
            for r in rows:
                ids = mk_ids([r["email"]], [], [], [], [r["display_name"]])
                out.append(Obs(evid, t, "search_service", r["resource_id"], "search", True, ids,
                               {"source_resource_id": r["source_resource_id"]}))
        elif tb == "customer_analytics_profiles":
            for r in rows:
                ids = merge_ids(mk_ids([r["email"]], [], [r["email_hash"]], [r["phone"]]), ref_ids(r["customer_reference"]))
                ident = bool(r["email"] or r["phone"] or r["email_hash"] or r["customer_reference"])
                out.append(Obs(evid, t, "analytics_platform", r["resource_id"], "analytics", True, ids, {"identifiable": ident}))
        elif tb == "support_records":
            for r in rows:
                ids = merge_ids(mk_ids([r["requester_email"]], [], [], [r["requester_phone"]], [r["requester_name"]]),
                                ref_ids(r["customer_reference"]))
                exposed = bool(r["requester_email"] or r["requester_phone"] or r["requester_name"])
                out.append(Obs(evid, t, "support_platform", r["resource_id"], "support_msg", True, ids, {"exposed": exposed}))
        elif tb == "customer_exports":
            for r in rows:
                out.append(export_obs(evid, t, r["resource_id"], r["owner_email"], r["owner_phone"], r["customer_reference"], True))
        elif tb == "connector_subscriptions":
            for r in rows:
                ids = merge_ids(mk_ids([r["customer_email"]]), ref_ids(r["customer_reference"]))
                out.append(Obs(evid, t, "integration_service", r["resource_id"], "flow", True, ids, {"enabled": bool(r["enabled"])}))
        elif tb == "backup_restore_entries":
            for r in rows:
                ids = merge_ids(mk_ids([r["customer_email"]]), ref_ids(r["customer_reference"]))
                out.append(Obs(evid, t, "backup_service", r["resource_id"], "backup", True, ids, {"restore_allowed": bool(r["restore_allowed"])}))
        elif tb == "security_audit_records":
            for r in rows:
                out.append(Obs(evid, t, "security_service", r["resource_id"], "audit", True, ref_ids(r["subject_reference"]),
                               {"retention_until": r["retention_until"]}))
        elif tb.startswith("customer_data_") and "record_json" in (rows[0].keys() if rows else []):
            for r in rows:
                rec = json.loads(r["record_json"])
                rec.setdefault("resource_id", r["resource_id"])
                out.extend(collection_obs(evid, t, r["origin_system"], r["collection_name"], rec))
                covers.add(r["origin_system"])
            if not rows:
                pass
    if any(tb.startswith("customer_data_") and tb != "snapshot_scope" for tb in tables):
        # these replica dumps are partial samples: only treat their systems as covered when scope-less
        pass
    if "customer_profiles_primary" in tables:
        snaps.append(Snapshot(evid, t, os.path.basename(path), {"account_service"}, True, "primary"))
    if "customer_profiles_failover_replica" in tables:
        snaps.append(Snapshot(evid, t, os.path.basename(path), {"account_service"}, True,
                              "replica:customer_profiles_failover_replica"))
    if "search_documents_primary" in tables:
        snaps.append(Snapshot(evid, t, os.path.basename(path), {"search_service"}, True, "primary"))
    if scope_rows:
        snaps.append(Snapshot(evid, t, os.path.basename(path), {s for s, _ in scope_rows}, True, "primary"))
    return out


# --------------------------------------------------------------------------
# Plain-text handover records
# --------------------------------------------------------------------------

def load_txt(evid, path, captured_at, snaps):
    out = []
    t = captured_at
    for line in open(path, errors="replace"):
        m = re.match(r"^Snapshot:\s*(\S+)", line)
        if m:
            t = m.group(1)
        if line.startswith("- "):
            p = [x.strip() for x in line[2:].split("|")]
            if len(p) >= 6:
                out.append(_result_obs(evid, p[0], {"system": p[1], "resource_id": p[2], "record_type": p[3],
                                                    "result": p[4], "subject_reference": p[5]}))
    snaps.append(Snapshot(evid, t, os.path.basename(path), set(), complete=False))
    return out


# --------------------------------------------------------------------------
# Logs
# --------------------------------------------------------------------------

def load_log(evid, path, captured_at, snaps):
    out = []
    recs = logparse.parse_file(path)
    # index "started" events by trace id so completed events can pick up the lookup key
    started = {}
    for r in recs:
        ev = r.get("event") or ""
        if ev.endswith("_started") or ev in ("audit_record_query_started",):
            key = r.get("lookup_key") or r.get("subject_key") or r.get("subject_ref") or r.get("scan_key") \
                or r.get("match_key") or r.get("owner_key")
            if key and r.get("trace_id"):
                started[r["trace_id"]] = key
    for r in recs:
        ev = r.get("event") or ""
        t = r["ts"]
        rid = r.get("resource_id")
        key = started.get(r.get("trace_id"))
        key_ids = ref_ids(key)
        corr = r.get("correlation_key")
        corr_ids = ref_ids(corr) if corr else mk_ids()
        if ev == "record_lookup":
            out.append(_result_obs(evid, t, {"system": r["system"], "resource_id": rid, "record_type": r["record_type"],
                                             "result": r["result"], "subject_reference": r.get("subject_reference")}))
        elif ev == "profile_lookup_completed":
            rows = int(r.get("rows") or 0)
            ids = merge_ids(key_ids, corr_ids, mk_ids([r.get("email")], [r.get("customer_reference")], [], [r.get("phone")]))
            out.append(Obs(evid, t, "account_service", rid, "account", rows > 0 or str(r.get("http_status")) == "200", ids,
                           {"status_code": r.get("http_status")}))
        elif ev == "index_query_completed":
            res = str(r.get("result") or "").lower()
            ids = merge_ids(key_ids, corr_ids, mk_ids([r.get("email")], [r.get("customer_reference")]))
            out.append(Obs(evid, t, "search_service", rid, "search", res == "hit", ids, {}))
        elif ev in ("analytics_profile_read_completed", "analytics_profile_read"):
            ids = merge_ids(key_ids, corr_ids, mk_ids([r.get("email")], [r.get("customer_reference")],
                                                      [r.get("email_hash")], [r.get("phone")]))
            ident = bool(r.get("email") or r.get("phone") or r.get("email_hash") or r.get("customer_reference")
                         or int(r.get("direct_identifiers") or 0) > 0)
            out.append(Obs(evid, t, "analytics_platform", rid, "analytics", True, ids, {"identifiable": ident}))
        elif ev == "analytics_identity_scan":
            ids = ref_ids(r.get("matched_value"))
            out.append(Obs(evid, t, "analytics_platform", rid, "analytics", True, ids, {"identifiable": True}))
        elif ev == "contact_lookup_completed":
            ids = merge_ids(key_ids, corr_ids)
            out.append(Obs(evid, t, "analytics_platform", rid, "marketing", int(r.get("rows") or 0) > 0, ids, {}))
        elif ev == "message_pii_scan":
            ids = ref_ids(r.get("matched_value"))
            out.append(Obs(evid, t, "support_platform", rid, "support_msg", True, ids, {"exposed": True}))
        elif ev == "message_read":
            ids = ref_ids(r.get("subject_ref"))
            exposed = "[REDACTED]" not in str(r.get("message_text") or "") and bool(EMAIL.search(str(r.get("message_text") or "")))
            out.append(Obs(evid, t, "support_platform", rid, "support_msg", True, ids, {"exposed": exposed}))
        elif ev == "attachment_pii_scan":
            ids = ref_ids(r.get("matched_value"))
            out.append(Obs(evid, t, "support_platform", rid, "support_att", True, ids, {}))
        elif ev == "support_ticket_read_completed":
            ids = merge_ids(key_ids, mk_ids([r.get("requester_email")], [], [], [r.get("requester_phone")], [r.get("requester_name")]),
                            ref_ids(r.get("customer_reference")))
            exposed = bool(r.get("requester_email") or r.get("requester_phone") or r.get("requester_name"))
            out.append(Obs(evid, t, "support_platform", rid, "support_msg", True, ids, {"exposed": exposed}))
        elif ev == "audit_record_read_completed":
            ids = merge_ids(key_ids, corr_ids, ref_ids(r.get("subject_reference")))
            out.append(Obs(evid, t, "security_service", rid, "audit", int(r.get("rows") or 0) > 0, ids,
                           {"retention_until": r.get("retention_until")}))
        elif ev in ("restore_policy_read_completed",):
            ids = merge_ids(key_ids, mk_ids([r.get("customer_email")]), ref_ids(r.get("customer_reference")))
            out.append(Obs(evid, t, "backup_service", rid, "backup", truthy(r.get("archive_present")), ids,
                           {"restore_allowed": truthy(r.get("restore_allowed"))}))
        elif ev == "restore_candidate_evaluated":
            ids = merge_ids(key_ids, corr_ids)
            out.append(Obs(evid, t, "backup_service", rid, "backup", True, ids,
                           {"restore_allowed": truthy(r.get("eligible")) and not truthy(r.get("deletion_block"))}))
        elif ev == "restore_authorization_completed":
            ids = merge_ids(key_ids, corr_ids)
            out.append(Obs(evid, t, "backup_service", rid, "backup", True, ids,
                           {"restore_allowed": str(r.get("decision")).lower() == "allow"}))
        elif ev == "connector_config_read_completed":
            ids = merge_ids(key_ids, mk_ids([r.get("customer_email")]), ref_ids(r.get("customer_reference")))
            out.append(Obs(evid, t, "integration_service", rid, "flow", True, ids, {"enabled": truthy(r.get("enabled"))}))
        elif ev in ("connector_config_loaded", "connector_heartbeat"):
            ids = merge_ids(key_ids, corr_ids)
            out.append(Obs(evid, t, "integration_service", rid, "flow", True, ids, {"enabled": truthy(r.get("enabled"))}))
        elif ev in ("export_metadata_read_completed",):
            ids = merge_ids(key_ids, mk_ids([r.get("owner_email")]))
            out.append(Obs(evid, t, "export_service", rid, "export", truthy(r.get("available")), ids, {}))
        elif ev == "export_download_check_completed":
            ids = merge_ids(key_ids, corr_ids)
            out.append(Obs(evid, t, "export_service", rid, "export", truthy(r.get("available")), ids, {}))
        elif ev == "contact_query_completed":
            ids = merge_ids(key_ids)
            out.append(Obs(evid, t, "support_platform", rid, "support_att", int(r.get("rows") or 0) > 0, ids, {}))
        elif ev == "retained_order_loaded":
            ids = key_ids
            out.append(Obs(evid, t, "legal_service", rid, "legal", True, ids, {}))
    ts = [r["ts"] for r in recs]
    snaps.append(Snapshot(evid, captured_at, os.path.basename(path), set(), complete=False))
    return out


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------

def load_all(root, extra_loaders=None):
    manifest = list(csv.DictReader(open(os.path.join(root, "evidence_files.csv"))))
    obs, snaps = [], []
    for row in manifest:
        path = os.path.join(root, row["file_path"])
        ext = os.path.splitext(path)[1].lower()
        evid, cap = row["file_id"], row["captured_at"]
        loader = None
        if ext == ".json":
            loader = load_json
        elif ext == ".sql":
            loader = load_sql
        elif ext == ".log":
            loader = load_log
        elif ext == ".txt":
            loader = load_txt
        elif extra_loaders and ext in extra_loaders:
            loader = extra_loaders[ext]
        if loader:
            n0 = len(snaps)
            got = loader(evid, path, cap, snaps)
            for o in got:
                o.attrs["fcap"] = cap
                o.attrs["origin"] = row["origin"]
                o.attrs.setdefault("topo", "primary")
            for sn in snaps[n0:]:
                sn.fcap = cap
                sn.origin = row["origin"]
            obs.extend(got)
    return obs, snaps, {r["file_id"]: r for r in manifest}
