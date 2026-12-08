"""Score a predictions CSV against sample_output.csv: status, step-, field- and sequence-level accuracy."""
import csv
import json
import sys

FIELDS = ["phase", "system_id", "resource_id", "operation", "state", "evidence_id"]


def load(path):
    return {r["case_id"]: r for r in csv.DictReader(open(path))}


def score(pred_path, gold_path, verbose=False):
    pred, gold = load(pred_path), load(gold_path)
    n = len(gold)
    status_ok = seq_ok = 0
    step_tp = step_pred = step_gold = 0
    field_ok = field_tot = 0
    bad = []
    for cid, g in sorted(gold.items()):
        p = pred.get(cid)
        gs = json.loads(g["steps_json"])
        ps = json.loads(p["steps_json"]) if p else []
        if p and p["deletion_status"] == g["deletion_status"]:
            status_ok += 1
        key = lambda s: tuple(s[f] for f in FIELDS)
        gset, pset = [key(s) for s in gs], [key(s) for s in ps]
        if gset == pset:
            seq_ok += 1
        elif verbose:
            bad.append(cid)
        step_gold += len(gs)
        step_pred += len(ps)
        pool = list(gset)
        for k in pset:
            if k in pool:
                pool.remove(k)
                step_tp += 1
        for a, b in zip(gs, ps):
            for f in FIELDS:
                field_tot += 1
                field_ok += a[f] == b[f]
        field_tot += abs(len(gs) - len(ps)) * len(FIELDS)
    out = {
        "cases": n,
        "status_accuracy": status_ok / n,
        "sequence_accuracy": seq_ok / n,
        "step_precision": step_tp / max(step_pred, 1),
        "step_recall": step_tp / max(step_gold, 1),
        "field_accuracy": field_ok / max(field_tot, 1),
        "mismatched_cases": bad,
    }
    return out


if __name__ == "__main__":
    r = score(sys.argv[1], sys.argv[2], verbose=True)
    print(json.dumps(r, indent=2))
