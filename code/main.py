"""Entry point: python code/main.py [--requests PATH] [--out PATH] [--root DATASET_DIR]

Reads dataset/, writes output.csv (case_id,deletion_status,steps_json) sorted by case_id.
"""
import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import extract  # noqa: E402
import ocr  # noqa: E402
from engine import Auditor, build_steps  # noqa: E402
from identity import Directory  # noqa: E402
from intent import classify  # noqa: E402
from activity import Activity  # noqa: E402
from linkage import Linker  # noqa: E402


def run(root, requests_csv, out_csv):
    directory = Directory(root)
    act = Activity(root)
    repair = ocr.Repair(list(directory.by_email))
    catalog = ocr.build_catalog(act.rows)

    def doc_loader(evid, path, cap, snaps):
        return ocr.load_doc(evid, path, cap, snaps, repair, catalog)

    obs, snaps, manifest = extract.load_all(root, {".png": doc_loader, ".pdf": doc_loader})
    auditor = Auditor(obs, snaps)
    linker = Linker(auditor, act, directory)
    reqs = list(csv.DictReader(open(requests_csv)))
    # other requests in the dataset compete for the same identifier-less resources; they take part in the
    # global assignment (but produce no output rows here)
    claimants = []
    for name in ("deletion_requests.csv", "sample_deletion_requests.csv"):
        path = os.path.join(root, name)
        if os.path.exists(path) and os.path.abspath(path) != os.path.abspath(requests_csv):
            claimants += list(csv.DictReader(open(path)))
    rows, cases, first = [], [], {}
    for req in reqs + claimants:
        mine = req in reqs
        if not classify(req["request_text"]):
            if mine:
                rows.append((req["case_id"], "NOT_APPLICABLE", []))
            continue
        subject = directory.resolve(req["email"])
        if subject is None:
            if mine:
                rows.append((req["case_id"], "NOT_APPLICABLE", []))
            continue
        res = auditor.audit_case(subject, req["audit_at"])
        has_acct = any(i["kind"] == "account" for i in res.values())
        first[req["case_id"]] = (req, subject, res)
        cases.append({"case_id": req["case_id"], "uid": subject.user_id, "reported_status": req["reported_status"],
                      "reported_at": req["reported_at"], "has_account": has_acct})
    # pass 2: identifier-less resources, linked through the deletion worker's activity trail
    anchors = linker.account_anchor(cases)
    for c in cases:
        if c["has_account"]:
            req, subject, res = first[c["case_id"]]
            acc = [r for r, i in res.items() if i["kind"] == "account"]
            ev = [e for e in act.rows if e["event_type"] == "DELETE_RECORD" and e["target_system"] == "account_service"
                  and e["resource_id"] in acc]
            if ev:
                anchors[c["case_id"]] = (ev[0]["resource_id"], ev[0]["event_time"])
    chains = linker.chain(anchors, cases)
    mine_ids = {r["case_id"] for r in reqs}
    for cid, (req, subject, res) in first.items():
        if cid not in mine_ids:
            continue
        extra = set(chains.get(cid, set()))
        if cid in anchors and not any(i["kind"] == "account" for i in res.values()):
            extra.add(anchors[cid][0])
        if extra:
            res = auditor.audit_case(subject, req["audit_at"], extra=extra)
        status, steps = build_steps(res, req["audit_at"])
        rows.append((cid, status, steps))
    rows.sort(key=lambda r: r[0])
    with open(out_csv, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["case_id", "deletion_status", "steps_json"])
        for cid, status, steps in rows:
            w.writerow([cid, status, json.dumps(steps, separators=(",", ":"), sort_keys=True)])
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    repo = os.path.dirname(HERE)
    ap.add_argument("--root", default=os.path.join(repo, "dataset"))
    ap.add_argument("--requests", default=None)
    ap.add_argument("--out", default=os.path.join(repo, "output.csv"))
    a = ap.parse_args()
    run(a.root, a.requests or os.path.join(a.root, "deletion_requests.csv"), a.out)
    print("wrote", a.out)
