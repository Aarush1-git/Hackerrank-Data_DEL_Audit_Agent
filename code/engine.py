"""Per-case deletion audit: link evidence to the subject, apply deletion_rules, emit ordered steps."""
import csv
import os
from collections import defaultdict

from extract import prefix_of, PREFIX_SYSTEM

# category order used when emitting steps of each phase (derived from the policy dependency graph:
# flows/restores are stopped first, source copies are handled before derived copies)
ORDER_F = ["account", "export", "marketing", "search", "analytics", "support_att", "support_msg", "flow", "backup",
           "tombstone"]
ORDER_R = ["flow", "backup", "account", "export", "marketing", "search", "support_att", "support_msg", "analytics",
           "tombstone"]
ORDER_V = ["account", "export", "marketing", "search", "support_att", "audit", "legal", "support_msg", "analytics",
           "flow", "backup", "tombstone"]

SYSTEM_OF_KIND = {
    "account": "account_service", "export": "export_service", "marketing": "analytics_platform",
    "search": "search_service", "analytics": "analytics_platform", "support_att": "support_platform",
    "support_msg": "support_platform", "flow": "integration_service", "backup": "backup_service",
    "tombstone": "identity_service", "audit": "security_service", "legal": "legal_service",
}

KIND_OF_PREFIX = {"account": "account", "search": "search", "support": "support_msg", "analytics": "analytics",
                  "export": "export", "data_flow": "flow", "backup": "backup", "audit_record": "audit",
                  "legal_hold": "legal", "tombstone": "tombstone"}

DELETE_KINDS = {"account", "export", "marketing", "search", "support_att"}

FINDING_OP = {
    "account": "REPORT_REMAINING_RECORD", "export": "REPORT_REMAINING_RECORD", "marketing": "REPORT_REMAINING_RECORD",
    "search": "REPORT_REMAINING_RECORD", "support_att": "REPORT_REMAINING_RECORD",
    "support_msg": "REPORT_EXPOSED_PII", "analytics": "REPORT_EXPOSED_PII", "tombstone": "REPORT_EXPOSED_PII",
    "flow": "REPORT_ACTIVE_DATA_FLOW", "backup": "REPORT_RESTORE_RISK",
}
FINDING_STATE = {"REPORT_REMAINING_RECORD": "PRESENT", "REPORT_EXPOSED_PII": "PRESENT",
                 "REPORT_ACTIVE_DATA_FLOW": "ACTIVE", "REPORT_RESTORE_RISK": "ACTIVE"}
REMEDIATION = {
    "account": ("DELETE_RECORD", "ABSENT"), "export": ("DELETE_RECORD", "ABSENT"),
    "marketing": ("DELETE_RECORD", "ABSENT"), "search": ("DELETE_RECORD", "ABSENT"),
    "support_att": ("DELETE_RECORD", "ABSENT"), "support_msg": ("REDACT_RECORD", "REDACTED"),
    "analytics": ("ANONYMIZE_RECORD", "ANONYMIZED"), "tombstone": ("REDACT_RECORD", "REDACTED"),
    "flow": ("DISABLE_DATA_FLOW", "DISABLED"), "backup": ("BLOCK_RESTORE", "BLOCKED"),
}
VERIFICATION = {
    "account": ("VERIFY_RECORD_ABSENT", "ABSENT"), "export": ("VERIFY_RECORD_ABSENT", "ABSENT"),
    "marketing": ("VERIFY_RECORD_ABSENT", "ABSENT"), "search": ("VERIFY_RECORD_ABSENT", "ABSENT"),
    "support_att": ("VERIFY_RECORD_ABSENT", "ABSENT"), "support_msg": ("VERIFY_RECORD_REDACTED", "REDACTED"),
    "analytics": ("VERIFY_RECORD_ANONYMIZED", "ANONYMIZED"), "tombstone": ("VERIFY_RECORD_REDACTED", "REDACTED"),
    "flow": ("VERIFY_DATA_FLOW_DISABLED", "DISABLED"), "backup": ("VERIFY_RESTORE_BLOCKED", "BLOCKED"),
    "audit": ("VERIFY_RECORD_PRESENT", "PRESENT"), "legal": ("VERIFY_RECORD_PRESENT", "PRESENT"),
}


def load_rules(root):
    return {r["data_category"]: r for r in csv.DictReader(open(os.path.join(root, "deletion_rules.csv")))}


class Auditor:
    def __init__(self, obs, snaps):
        self.obs = sorted(obs, key=lambda o: o.t)
        self.snaps = snaps
        self.by_rid = defaultdict(list)
        for o in self.obs:
            self.by_rid[o.rid].append(o)

    # ---- linking --------------------------------------------------------
    def linked_resources(self, subject, audit_at):
        strong = subject.strong()
        rids = {}
        for o in self.obs:
            if any(o.ids.get(k) and (o.ids[k] & strong[k]) for k in strong):
                rids.setdefault(o.rid, o.kind)
                src = o.attrs.get("source_resource_id")
                if src:
                    rids.setdefault(src, "account")
        return rids

    # ---- state at audit time --------------------------------------------
    def state(self, rid, kind, audit_at):
        """Latest knowledge of ``rid`` at ``audit_at``.

        Evidence captured after ``audit_at`` is ignored.  Each storage topology (the primary store and every
        replica) keeps its own timeline: a later snapshot of the primary does not prove a replica was cleaned.
        """
        events = []   # (t, topo, present, obs-or-None, evid)
        for o in self.by_rid.get(rid, []):
            if o.attrs.get("fcap", "") <= audit_at and o.t <= audit_at:
                events.append((o.attrs.get("fcap", o.t), o.attrs.get("topo", "primary"), o.present, o, o.evid))
        if not events and kind is None:
            return None
        sysid = SYSTEM_OF_KIND.get(kind) if kind else None
        listed = {(o.evid, o.attrs.get("topo", "primary")) for o in self.by_rid.get(rid, [])}
        if sysid and kind in DELETE_KINDS:
            for sn in self.snaps:
                if sn.complete and sn.fcap <= audit_at and sn.t <= audit_at and sysid in sn.covers \
                        and (sn.evid, sn.topo) not in listed:
                    if sn.weak and any(e[1] == sn.topo for e in events if e[3] is not None):
                        continue
                    events.append((sn.fcap or sn.t, sn.topo, False, None, sn.evid))
        if not events:
            return None
        topo_latest = {}
        for ev in sorted(events, key=lambda e: (e[0], e[2] is True)):
            topo_latest[ev[1]] = ev
        latest = list(topo_latest.values())
        present = any(e[2] for e in latest)
        pool = [e for e in latest if bool(e[2]) == present]
        pick = sorted(pool, key=lambda e: (e[0], e[4]), reverse=True)[0]
        # attributes come from the observations that decided the state
        attrs = {}
        for e in pool:
            o = e[3]
            if o is None:
                continue
            for k, v in o.attrs.items():
                if k in ("exposed", "identifiable", "enabled", "restore_allowed"):
                    attrs[k] = attrs.get(k, False) or bool(v)
                else:
                    attrs.setdefault(k, v)
        return {"kind": kind, "present": present, "attrs": attrs, "evid": pick[4], "t": pick[0]}

    # ---- compliance -----------------------------------------------------
    @staticmethod
    def violation(kind, st):
        if st is None:
            return False
        a = st["attrs"]
        if kind in DELETE_KINDS:
            return bool(st["present"])
        if kind == "support_msg":
            return bool(st["present"]) and bool(a.get("exposed"))
        if kind == "analytics":
            return bool(a.get("identifiable"))
        if kind == "flow":
            return bool(a.get("enabled"))
        if kind == "backup":
            return bool(a.get("restore_allowed"))
        if kind == "tombstone":
            return bool(a.get("exposed"))
        return False

    def audit_case(self, subject, audit_at, extra=None):
        rids = dict(self.linked_resources(subject, audit_at))
        for rid in (extra or ()):
            rids.setdefault(rid, KIND_OF_PREFIX.get(prefix_of(rid), ""))
        res = {}
        for rid, k0 in rids.items():
            kinds = {o.kind for o in self.by_rid.get(rid, []) if o.attrs.get("fcap", "") <= audit_at}
            if not kinds and rid not in (extra or ()) and False:
                continue
            kind = "marketing" if "marketing" in kinds else (k0 if k0 in kinds or not kinds else sorted(kinds)[0])
            if not kind:
                continue
            st = self.state(rid, kind, audit_at)
            if st is None and kind == "audit":
                st = {"kind": kind, "present": True, "attrs": {}, "evid": "", "t": None}
            if st is None:
                if rid in (extra or ()):
                    continue          # chain-linked resource without any supporting evidence
                st = {"kind": kind, "present": False, "attrs": {}, "evid": "", "t": None}
            res[rid] = {"kind": kind, "st": st, "bad": self.violation(kind, st)}
        return res


def _sort_key(order):
    def k(item):
        rid, info = item
        kind = info["kind"]
        return (order.index(kind) if kind in order else len(order), rid)
    return k


def build_steps(res, audit_at):
    items = [(rid, i) for rid, i in res.items() if i["kind"] in VERIFICATION or i["kind"] in FINDING_OP]
    bad = [(r, i) for r, i in items if i["bad"]]
    steps = []

    def add(phase, sysid, rid, op, state, evid):
        steps.append({"step_no": len(steps) + 1, "phase": phase, "system_id": sysid, "resource_id": rid,
                      "operation": op, "state": state, "evidence_id": evid})

    def verify_ok(i):
        k = i["kind"]
        if k == "audit":
            return bool(i["st"]["present"])
        return True

    if not bad:
        for rid, i in sorted(items, key=_sort_key(ORDER_V)):
            k = i["kind"]
            if k not in VERIFICATION or not verify_ok(i):
                continue
            op, state = VERIFICATION[k]
            add("VERIFICATION", SYSTEM_OF_KIND[k], rid, op, state, i["st"]["evid"])
        return "COMPLETE", steps
    for rid, i in sorted(bad, key=_sort_key(ORDER_F)):
        k = i["kind"]
        op = FINDING_OP[k]
        add("FINDING", SYSTEM_OF_KIND[k], rid, op, FINDING_STATE[op], i["st"]["evid"])
    for rid, i in sorted(bad, key=_sort_key(ORDER_R)):
        k = i["kind"]
        op, state = REMEDIATION[k]
        add("REMEDIATION", SYSTEM_OF_KIND[k], rid, op, state, "")
    for rid, i in sorted(items, key=_sort_key(ORDER_V)):
        k = i["kind"]
        if k not in VERIFICATION or not verify_ok(i):
            continue
        op, state = VERIFICATION[k]
        add("VERIFICATION", SYSTEM_OF_KIND[k], rid, op, state, "")
    return "INCOMPLETE", steps
