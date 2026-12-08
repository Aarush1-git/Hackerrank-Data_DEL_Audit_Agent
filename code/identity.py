"""Identity resolution: current snapshot + historical audit log -> every identifier of one person."""
import csv
import hashlib
import os
import re
from dataclasses import dataclass, field

from extract import norm_phone


@dataclass
class Subject:
    user_id: str
    emails: set = field(default_factory=set)
    phones: set = field(default_factory=set)
    hashes: set = field(default_factory=set)
    names: set = field(default_factory=set)

    def strong(self):
        return {"emails": self.emails, "users": {self.user_id.lower()}, "hashes": self.hashes, "phones": self.phones}


def sha(e):
    return hashlib.sha256(e.strip().lower().encode()).hexdigest()


class Directory:
    def __init__(self, root):
        self.users = {r["user_id"]: r for r in csv.DictReader(open(os.path.join(root, "user_identities.csv")))}
        self.audit = list(csv.DictReader(open(os.path.join(root, "user_audit_log.csv"))))
        self.by_email = {}
        self.by_hash = {}
        self.by_phone = {}
        for u in self.users.values():
            self.by_email[u["email"].strip().lower()] = u["user_id"]
            self.by_hash.setdefault(u["email_hash"].strip().lower(), u["user_id"])
            if u["phone"]:
                self.by_phone.setdefault(norm_phone(u["phone"]), u["user_id"])
        for a in self.audit:
            f = a["field_name"]
            for v in (a["old_value"], a["new_value"]):
                if not v:
                    continue
                if f == "email":
                    self.by_email.setdefault(v.strip().lower(), a["user_id"])
                    self.by_hash.setdefault(sha(v), a["user_id"])
                elif f == "email_hash":
                    self.by_hash.setdefault(v.strip().lower(), a["user_id"])
                elif f == "phone":
                    self.by_phone.setdefault(norm_phone(v), a["user_id"])

    def resolve(self, email, audit_at=None):
        uid = self.by_email.get(email.strip().lower())
        if not uid:
            return None
        u = self.users[uid]
        s = Subject(uid)
        s.emails.add(u["email"].strip().lower())
        s.hashes.add(u["email_hash"].strip().lower())
        if u["phone"]:
            s.phones.add(norm_phone(u["phone"]))
        s.names.add(u["name"].strip().lower())
        for a in self.audit:
            if a["user_id"] != uid:
                continue
            f = a["field_name"]
            for v in (a["old_value"], a["new_value"]):
                if not v:
                    continue
                if f == "email":
                    s.emails.add(v.strip().lower()); s.hashes.add(sha(v))
                elif f == "email_hash":
                    s.hashes.add(v.strip().lower())
                elif f == "phone":
                    s.phones.add(norm_phone(v))
        s.emails.add(email.strip().lower())
        return s
