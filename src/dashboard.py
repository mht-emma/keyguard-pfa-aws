"""État de la console KeyGuard (TP 6) : une fiche par clé d'accès.
  build_state(use_aws)  -> dictionnaire JSON utilisé par la console (server.py) et par l'instantané statique
  python -m src.dashboard [--no-aws]  -> reports/dashboard.html : instantané en lecture seule de la console
Tout vient de la base SQLite ; IAM n'est interrogé qu'en lecture (profil keyguard-reader)."""
import argparse
import json
import os
from collections import Counter
from datetime import datetime, timezone

from src import storage
from src.config import EMPLOYEES, PROTECTION, SETTINGS
from src.detector import cumulative_score, level_from_score

LEVEL_ORDER = ["FAIBLE", "MODERE", "ELEVE", "CRITIQUE"]
WRITE_PREFIXES = ("Create", "Put", "Delete", "Update", "Attach", "Detach", "Run", "Terminate", "Stop",
                  "Start", "Modify", "Remove", "Add", "Set", "Copy", "Upload")
TEMPLATE = os.path.join(os.path.dirname(__file__), "console.html")


class IamReader:
    """Lecture seule d'IAM. Si l'accès échoue (hors ligne, droits manquants), on le signale au lieu de planter."""
    def __init__(self, enabled, client=None):
        self.client, self.error, self.cache = client, None, {}
        if client or not enabled:
            self.error = None if client else "IAM non interrogé (mode hors ligne)"
            return
        try:
            import boto3
            self.client = boto3.Session(profile_name=SETTINGS["aws"]["reader_profile"]).client("iam")
        except Exception as ex:
            self.error = f"IAM indisponible : {ex}"

    def user_info(self, user):
        if user in self.cache:
            return self.cache[user]
        info = {"keys": None, "attached": None, "inline": None, "error": self.error}
        if self.client:
            try:
                info["keys"] = {k["AccessKeyId"]: k["Status"] for k in
                                self.client.list_access_keys(UserName=user)["AccessKeyMetadata"]}
                info["attached"] = [p["PolicyName"] for p in
                                    self.client.list_attached_user_policies(UserName=user)["AttachedPolicies"]]
                info["inline"] = self.client.list_user_policies(UserName=user)["PolicyNames"]
                info["error"] = None
            except Exception as ex:
                info["error"] = f"lecture IAM refusée ou impossible : {ex}"
        self.cache[user] = info
        return info


def _geo():
    try:
        from src.enricher import Enricher
        en = Enricher()
        return lambda ip: en._geo(ip)[0]
    except Exception:
        return lambda ip: None


def _top(counter, n=8):
    return [[k, v] for k, v in counter.most_common(n) if k]


def build_state(use_aws=True, iam_client=None):
    storage.init_db()
    with storage.db() as c:
        events = [json.loads(p) for (p,) in c.execute("SELECT payload FROM raw_events ORDER BY event_time")]
        alerts = [dict(zip(["id", "time", "user", "key", "level", "score", "why", "mitre", "details", "created",
                            "count", "last"], r))
                  for r in c.execute("SELECT alert_id, event_time, username, access_key, level, score, why, mitre, "
                                     "details, created_at, COALESCE(occurrences, 1), COALESCE(last_seen, event_time) "
                                     "FROM alerts ORDER BY alert_id DESC")]
        actions = [dict(zip(["id", "alert", "user", "action", "status", "details", "at"], r))
                   for r in c.execute("SELECT action_id, alert_id, username, action, status, details, done_at "
                                      "FROM actions ORDER BY action_id DESC")]
    for a in alerts:
        a["why"] = json.loads(a["why"] or "[]")
    geo, iam = _geo(), IamReader(use_aws, iam_client)

    profiles, temp = {}, Counter()
    for r in events:
        ui = r.get("userIdentity") or {}
        k = ui.get("accessKeyId")
        if not k:
            continue
        if ui.get("type") != "IAMUser":
            temp[(ui.get("type") or "?", (ui.get("arn") or "?").split("/")[-1])] += 1
            continue
        p = profiles.setdefault(k, {"key": k, "user": ui.get("userName"), "ev": [], "ips": Counter(),
                                    "countries": Counter(), "regions": Counter(), "services": Counter(),
                                    "actions": Counter(), "buckets": Counter(), "instances": Counter(),
                                    "days": Counter(), "keys_created": [], "users_created": [],
                                    "policies_changed": [], "errors": 0, "writes": 0})
        params, name, ip = r.get("requestParameters") or {}, r.get("eventName"), r.get("sourceIPAddress")
        p["ev"].append(r)
        p["ips"][ip] += 1
        country = geo(ip)
        if country:
            p["countries"][country] += 1
        p["regions"][r.get("awsRegion")] += 1
        p["services"][(r.get("eventSource") or "").split(".")[0]] += 1
        p["actions"][name] += 1
        p["days"][(r.get("eventTime") or "")[:10]] += 1
        p["errors"] += bool(r.get("errorCode"))
        p["writes"] += bool(name and name.startswith(WRITE_PREFIXES))
        if params.get("bucketName"):
            p["buckets"][params["bucketName"]] += 1
        if name == "RunInstances":
            items = (params.get("instancesSet") or {}).get("items") or []
            p["instances"][params.get("instanceType") or (items[0].get("instanceType") if items else "?")] += 1
        if name == "CreateAccessKey":
            new = ((r.get("responseElements") or {}).get("accessKey") or {}).get("accessKeyId", "?")
            p["keys_created"].append({"key": new, "for": params.get("userName", p["user"]), "at": r.get("eventTime")})
        if name in ("CreateUser", "CreateLoginProfile"):
            p["users_created"].append(params.get("userName", "?"))
        if name in ("AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy", "PutRolePolicy", "PutBucketPolicy"):
            p["policies_changed"].append(f"{name} {params.get('userName') or params.get('roleName') or params.get('bucketName') or ''}".strip())

    keys = []
    for p in profiles.values():
        mine = [a for a in alerts if a["key"] == p["key"]]
        last = p["ev"][-1]["eventTime"]
        score = round(cumulative_score(p["key"], last), 1)
        level = level_from_score(score)
        for a in mine:
            if LEVEL_ORDER.index(a["level"]) > LEVEL_ORDER.index(level):
                level = a["level"]
        emp = EMPLOYEES.get(p["user"]) or {}
        info = iam.user_info(p["user"])
        resp = storage.response_state(p["user"])
        quarantined = resp in ("REVOKED", "CONTAINED", "CONFIRMED")
        app = (PROTECTION.get("critical_apps") or {}).get(p["user"])
        real = (info.get("keys") or {}).get(p["key"])
        label = {"REVOKED": "quarantaine", "CONTAINED": "confinée", "CONFIRMED": "supprimée"}.get(resp)
        if resp == "CONFIRMED":
            state = "Supprimée (compromission confirmée)"
        elif real:
            state = ("Active" if real == "Active" else "Désactivée") + (f" · {label}" if label else "")
        else:
            state = {"REVOKED": "Coupée (quarantaine)", "CONTAINED": "Confinée (clé active, accès restreint)"}.get(resp, "Inconnu (IAM non lu)")
        keys.append({
            "key": p["key"], "user": p["user"], "role": emp.get("role"), "hr_status": emp.get("status"),
            "end_date": emp.get("end_date"), "protected": p["user"] in PROTECTION["protected_users"]
            or p["key"] in PROTECTION["protected_keys"],
            "level": level, "score": score, "state": state, "iam_status": real, "quarantined": quarantined,
            "response": resp, "critical_app": app,
            "first": p["ev"][0]["eventTime"], "last": last, "count": len(p["ev"]),
            "writes": p["writes"], "errors": p["errors"],
            "countries": _top(p["countries"]), "ips": _top(p["ips"], 6), "regions": _top(p["regions"]),
            "services": _top(p["services"]), "actions": _top(p["actions"], 10), "buckets": _top(p["buckets"]),
            "instances": _top(p["instances"]), "days": sorted([d, n] for d, n in p["days"].items() if d)[-14:],
            "keys_created": p["keys_created"], "users_created": p["users_created"],
            "policies_changed": p["policies_changed"],
            "rights": {"attached": info.get("attached"), "inline": info.get("inline"), "error": info.get("error")},
            "alerts": [a["id"] for a in mine],
            "timeline": [{"t": r.get("eventTime"), "a": r.get("eventName"),
                          "s": (r.get("eventSource") or "").split(".")[0], "ip": r.get("sourceIPAddress"),
                          "r": r.get("awsRegion"), "e": r.get("errorCode")} for r in p["ev"][-40:][::-1]],
        })
    keys.sort(key=lambda k: (-LEVEL_ORDER.index(k["level"]), -k["score"]))
    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dry_run": SETTINGS["response"]["dry_run"], "iam_error": iam.error,
        "keys": keys, "alerts": alerts, "actions": actions,
        "temp": [{"type": t, "session": s, "count": n} for (t, s), n in temp.most_common(25)],
        "events_total": len(events),
    }


def render_page(state, live=False, token=""):
    with open(TEMPLATE, encoding="utf-8") as f:
        page = f.read()
    data = json.dumps(state, ensure_ascii=False).replace("<", "\\u003c")
    return (page.replace("/*__STATE__*/null", data)
                .replace("/*__LIVE__*/false", "true" if live else "false")
                .replace("/*__TOKEN__*/\"\"", json.dumps(token)))


def generate(use_aws=True):
    """Instantané statique (lecture seule) : reports/dashboard.html."""
    state = build_state(use_aws)
    path = SETTINGS["paths"]["report"].replace("rapport.html", "dashboard.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(render_page(state, live=False))
    return path, len(state["keys"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-aws", action="store_true", help="ne pas interroger IAM")
    path, n = generate(not ap.parse_args().no_aws)
    print(f"[+] Instantané de la console généré : {path} ({n} clé(s))")
