"""Does the request text actually authorize deletion?

Hybrid: deterministic multilingual rules decide the clear cases; texts that mix deletion words with
"keep / only / copy / correct ..." cues are ambiguous and go to an optional LLM (ANTHROPIC_API_KEY).
Without a key the rule-based verdict is used, so the pipeline always runs offline and deterministically.
Results and token usage are cached under .cache/ so reruns cost nothing.
"""
import json
import os
import re
import urllib.request

DEL = re.compile(
    r"delet|remov|erase|erasure|eliminar|eliminaci|elimin[eé]|borrar|borrad|exclus|excluir|exclu[ií]|apagar|supprim|suppress|"
    r"effac|ferm(?:er|ez|eture)|lösch|loesch|entfern|schlie[sß]|verwijder|usu[nń]|cancel|cerrar|encerrar|rimuov|elimina|"
    r"cancella|削除|消去|삭제|删除|刪除|удал|حذف|\bclose\b|\bclosed\b",
    re.I,
)
# phrases that say "keep the account / change something else" (opposite of deletion)
KEEP = re.compile(
    r"\b(keep|leave|retain)\b[^.]{0,20}\b(account|profile)\b|\bleave\b[^.]{0,30}\bin place|"
    r"\bdo(?:n't| not)\b[^.]{0,15}\b(close|delete|remove|erase|change)\b|\bwithout (removing|deleting|closing)\b|"
    r"\bstill (need|use|want)\b[^.]{0,30}\b(account|receipts|history)|continue using|"
    r"\bonly\b[^.]{0,40}\b(marketing|promotional)|marketing lists only|stop the promotional|"
    r"unsubscribe|opt[- ]?out|marketing[^.]{0,30}\bonly\b|"
    r"not (?:a )?request to (?:erase|delete|remove)|information request|what (?:personal )?(?:information|data) you hold|"
    r"ne (?:supprimez|fermez) pas|no (?:elimin|borr|cierr)\w*|nicht (?:l[oö]sch|schlie)\w*",
    re.I,
)

_CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".cache")
_CACHE = os.path.join(_CACHE_DIR, "intent.json")
_USAGE = os.path.join(_CACHE_DIR, "usage.jsonl")


def rule_verdict(text):
    """Return (verdict, confident)."""
    has_del = bool(DEL.search(text))
    keep = bool(KEEP.search(text))
    if has_del and not keep:
        return True, True
    if keep and not has_del:
        return False, True
    if keep and has_del:
        return False, False      # e.g. "remove me from marketing lists only", "do not close the account"
    return True, False           # no known deletion or keep cue: unseen wording/language


def _load_cache():
    try:
        return json.load(open(_CACHE))
    except Exception:
        return {}


def _llm(text):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None
    model = os.environ.get("INTENT_MODEL", "claude-haiku-5-5")
    body = {
        "model": model,
        "max_tokens": 5,
        "system": "You triage privacy requests. Answer only YES if the person asks for their account/personal data "
                  "to be deleted or asks to verify/complete a deletion they requested; answer NO for access, export, "
                  "correction, login, marketing opt-out or any request that keeps the account. Text may be in any language.",
        "messages": [{"role": "user", "content": text}],
    }
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages", data=json.dumps(body).encode(),
        headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            d = json.load(r)
    except Exception:
        return None
    os.makedirs(_CACHE_DIR, exist_ok=True)
    with open(_USAGE, "a") as fh:
        fh.write(json.dumps({"model": model, **d.get("usage", {})}) + "\n")
    ans = (d.get("content") or [{}])[0].get("text", "").strip().upper()
    return ans.startswith("Y")


def classify(text):
    verdict, confident = rule_verdict(text)
    if confident:
        return verdict
    cache = _load_cache()
    if text in cache:
        return cache[text]
    ans = _llm(text)
    if ans is None:
        return verdict
    cache[text] = ans
    os.makedirs(_CACHE_DIR, exist_ok=True)
    json.dump(cache, open(_CACHE, "w"), indent=0)
    return ans
