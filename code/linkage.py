"""Link identifier-less resources to cases through the deletion workflow's activity trail.

Some evidence rows carry no identifier (HTTP 404 on a deleted account, a fully anonymized analytics
profile...).  The only grounded link is the deletion worker's activity, which runs shortly before the
workflow reports its status.  We link such rows by timing and by the workflow result, then resolve
contention between cases with a global greedy assignment (unique candidates first).
"""
import datetime as dt
from collections import defaultdict

RESULT_FOR = {"COMPLETE": "SUCCESS", "PARTIALLY_COMPLETE": "PARTIAL", "NOT_STARTED": "FAILED"}

# chain slots: (kind, event_type, target_system)
CHAIN_SLOTS = [
    ("analytics", "ANONYMIZE_RECORD", "analytics_platform"),
    ("support_msg", "REDACT_RECORD", "support_platform"),
    ("tombstone", "REDACT_RECORD", "identity_service"),
    ("flow", "DISABLE_DATA_FLOW", "integration_service"),
    ("flow", "CHECK_DATA_FLOW", "integration_service"),
    ("backup", "BLOCK_RESTORE", "backup_service"),
    ("backup", "CHECK_RESTORE_ACCESS", "backup_service"),
]


def P(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


class Linker:
    def __init__(self, auditor, activity, directory):
        self.a, self.act, self.dir = auditor, activity, directory
        self.owner = defaultdict(set)   # rid -> user ids that own it through identifiers
        self._index_owners()

    def _uids(self, ids):
        out = set()
        for e in ids.get("emails", ()):
            u = self.dir.by_email.get(e)
            if u:
                out.add(u)
        for u in ids.get("users", ()):
            out.add(u)
        for h in ids.get("hashes", ()):
            u = self.dir.by_hash.get(h)
            if u:
                out.add(u)
        for p in ids.get("phones", ()):
            u = self.dir.by_phone.get(p)
            if u:
                out.add(u)
        return out

    def _index_owners(self):
        for o in self.a.obs:
            self.owner[o.rid] |= self._uids(o.ids)

    def foreign(self, rid, uid):
        own = self.owner.get(rid)
        return bool(own) and uid not in own

    # ---------------------------------------------------------------
    def account_anchor(self, cases):
        """cases: list of dict(case_id,uid,reported_status,reported_at,has_account)"""
        dels = [r for r in self.act.rows if r["event_type"] == "DELETE_RECORD" and r["target_system"] == "account_service"]
        cands = {}
        for c in cases:
            if c["has_account"]:
                continue
            rep = P(c["reported_at"])
            want = RESULT_FOR.get(c["reported_status"])
            lst = []
            for e in dels:
                d = (P(e["event_time"]) - rep).total_seconds() / 60
                if -80 <= d <= 10 and not self.foreign(e["resource_id"], c["uid"]):
                    lst.append((e, d))
            strict = [x for x in lst if x[0]["reported_result"] == want]
            cands[c["case_id"]] = strict if strict else lst
        claimed = {}
        taken = set()
        changed = True
        while changed:
            changed = False
            for cid, lst in cands.items():
                if cid in claimed:
                    continue
                free = [x for x in lst if x[0]["resource_id"] not in taken]
                if len(free) == 1:
                    claimed[cid] = free[0]
                    taken.add(free[0][0]["resource_id"])
                    changed = True
        for cid, lst in cands.items():
            if cid in claimed:
                continue
            free = [x for x in lst if x[0]["resource_id"] not in taken]
            if free:
                best = min(free, key=lambda x: abs(x[1] + 55))
                claimed[cid] = best
                taken.add(best[0]["resource_id"])
        return {cid: (v[0]["resource_id"], v[0]["event_time"]) for cid, v in claimed.items()}

    def chain(self, anchors, cases):
        """anchors: case_id -> (account rid, event_time).  returns case_id -> set(rid)"""
        by_case = {c["case_id"]: c for c in cases}
        out = defaultdict(set)
        events = [r for r in self.act.rows if r["source_system"] == "deletion_worker"]
        cand = {}
        for cid, (rid, t0) in anchors.items():
            c = by_case[cid]
            T0 = P(t0)
            for slot in CHAIN_SLOTS:
                kind, et, tgt = slot
                lst = []
                for e in events:
                    if e["event_type"] != et or e["target_system"] != tgt:
                        continue
                    d = (P(e["event_time"]) - T0).total_seconds() / 60
                    if 0 <= d <= 240 and not self.foreign(e["resource_id"], c["uid"]):
                        # skip rows that are explicitly owned by identifiers of other users
                        lst.append((e, d))
                cand[(cid, slot)] = lst
        claimed = {}
        taken = set()
        changed = True
        while changed:
            changed = False
            for key, lst in cand.items():
                if key in claimed:
                    continue
                free = [x for x in lst if x[0]["resource_id"] not in taken]
                if len(free) == 1:
                    claimed[key] = free[0]
                    taken.add(free[0][0]["resource_id"])
                    changed = True
        for (cid, slot), e in claimed.items():
            out[cid].add(e[0]["resource_id"])
        return out
