"""État de la console KeyGuard (TP 6) : une fiche par clé d'accès.
  build_state(use_aws)  -> dictionnaire JSON utilisé par la console (server.py) et par l'instantané statique
  python -m src.dashboard [--no-aws]  -> reports/dashboard.html : instantané en lecture seule de la console
Tout vient de la base SQLite ; IAM n'est interrogé qu'en lecture (profil keyguard-reader)."""
import argparse
import json
import os
from collections import Counter
from datetime import datetime, timezone

from src import aws_session, inventory, narration, storage
from src.config import PROTECTION, SETTINGS
from src.detector import cumulative_score, level_from_score
from src.responder import current_dry_run, protected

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
            self.client = aws_session.client("read", "iam")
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
        rows = c.execute("SELECT payload, source, received_at FROM raw_events ORDER BY event_time").fetchall()
        events = [json.loads(p) for p, _, _ in rows]
        sources = {e.get("eventID"): (src, rec) for e, (_, src, rec) in zip(events, rows)}
        alerts = [dict(zip(["id", "time", "user", "key", "level", "score", "why", "mitre", "details", "created",
                            "count", "last", "event_id"], r))
                  for r in c.execute("SELECT alert_id, event_time, username, access_key, level, score, why, mitre, "
                                     "details, created_at, COALESCE(occurrences, 1), COALESCE(last_seen, event_time), event_id "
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
        emp = inventory.profile_for(p["user"]) or {}
        info = iam.user_info(p["user"])
        resp = storage.response_state(p["user"])
        quarantined = resp in ("REVOKED", "CONTAINED", "CONFIRMED")
        app = inventory.critical_app(p["user"])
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
            "end_date": emp.get("end_date"), "protected": bool(protected(p["user"], p["key"])),
            "kind": inventory.kind(p["user"]), "name": inventory.display_name(p["user"]),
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
    by_id = {e.get("eventID"): e for e in events}
    incidents = build_incidents(alerts, actions, by_id, sources, geo)
    conn = aws_session.connection()
    return {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dry_run": current_dry_run(), "iam_error": iam.error,
        "keys": keys, "alerts": alerts, "actions": actions,
        "temp": [{"type": t, "session": s, "count": n} for (t, s), n in temp.most_common(25)],
        "events_total": len(events),
        # --- console v2 : lisible par tous ---
        "incidents": incidents,
        "inventory": build_inventory(keys),
        "protections": build_protections(actions, alerts),
        "summary": build_summary(incidents, keys, actions),
        "connection": {k: conn.get(k) for k in ("status", "external_id", "account_id", "read_role_arn",
                                                 "responder_role_arn", "connected_at", "previous_account_id",
                                                 "disconnected_at", "keys_found", "users_found")},
        "access_mode": aws_session.mode(), "quick_link": aws_session.quick_create_link(),
        "editor_account": str(SETTINGS["aws"].get("editor_account_id") or SETTINGS["aws"].get("account_id") or ""),
        "roles": inventory.roles_for_people(),
    }


DECISION_STATES = ("REVOKED", "CONTAINED", "DRY_RUN")
FINAL_STATES = {"RESTORED": "Accès rétabli", "CONFIRMED": "Clé supprimée définitivement",
                "ACKNOWLEDGED": "Examiné : décision prise"}


def _secs(a, b):
    try:
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        return int((datetime.strptime(b, fmt) - datetime.strptime(a, fmt)).total_seconds())
    except (TypeError, ValueError):
        return None


def _who(user):
    p, a = inventory.person(user), inventory.application(user)
    return {"name": inventory.display_name(user), "kind": inventory.kind(user),
            "role_label": (p or {}).get("service"), "status": (p or {}).get("status"),
            "end_date": (p or {}).get("end_date"), "critical": bool(a and a["critical"])}


def build_incidents(alerts, actions, by_id, sources, geo):
    """Regroupe les alertes ÉLEVÉ et CRITIQUE d'une même identité (fenêtre d'une heure) en incidents lisibles."""
    incidents, last_of = [], {}
    for a in sorted(alerts, key=lambda x: x["id"]):
        if a["level"] not in ("ELEVE", "CRITIQUE"):
            continue
        cur = last_of.get(a["user"])
        gap = _secs(cur["last"], a["time"]) if cur else None
        if cur and gap is not None and 0 <= gap <= 3600:
            cur["alert_ids"].append(a["id"]); cur["count"] += a.get("count") or 1; cur["last"] = a.get("last") or a["time"]
            if LEVEL_ORDER.index(a["level"]) > LEVEL_ORDER.index(cur["level"]):
                cur["level"] = a["level"]
            continue
        ev = dict(by_id.get(a.get("event_id")) or {})
        ev["_country"] = geo(ev.get("sourceIPAddress")) if ev else None
        who = _who(a["user"])
        text = narration.describe(a, ev, who)
        params = ev.get("requestParameters") or {}
        src, received = sources.get(a.get("event_id"), (None, None))
        cur = {"id": a["id"], "user": a["user"], "key": a["key"], "level": a["level"], "at": a["time"], "last": a["time"],
               "created": a.get("created"), "count": a.get("count") or 1, "alert_ids": [a["id"]],
               "title": text["title"], "reasons": text["reasons"], "who": who,
               "tech": {"action": ev.get("eventName"), "service": (ev.get("eventSource") or "").split(".")[0],
                        "bucket": params.get("bucketName"), "object": params.get("key"),
                        "ip": ev.get("sourceIPAddress"), "country": ev.get("_country"), "region": ev.get("awsRegion"),
                        "error": ev.get("errorCode"), "why": a["why"], "mitre": a["mitre"], "score": a["score"],
                        "source": src, "detect_s": _secs(a["time"], a.get("created"))}}
        incidents.append(cur)
        last_of[a["user"]] = cur
    for inc in incidents:
        mine = [x for x in actions if x["alert"] in inc["alert_ids"]
                or (x["alert"] is None and x["user"] == inc["user"] and (x["at"] or "") >= (inc["created"] or ""))]
        mine.sort(key=lambda x: x["id"])
        done = [x for x in mine if x["status"] == "SUCCESS" and x["action"] in narration.RESPONSE_WORDS]
        inc["timeline"] = [{"at": x["at"], "action": x["action"], "text": narration.RESPONSE_WORDS[x["action"]],
                            "manual": x["alert"] is None} for x in done]
        skipped = [x for x in mine if x["action"] == "SKIPPED"]
        last = done[-1]["action"] if done else None
        first_resp = next((x for x in done if x["action"] in ("REVOKED", "CONTAINED")), None)
        inc["response_s"] = _secs(inc["at"], first_resp["at"]) if first_resp else None
        if last in FINAL_STATES:
            inc.update(status="resolved", status_label=FINAL_STATES[last])
        elif last in DECISION_STATES:
            label = {"REVOKED": "Accès coupé · en attente de votre décision",
                     "CONTAINED": "Confinée · en attente de votre décision",
                     "DRY_RUN": "Simulation · KeyGuard aurait coupé l'accès"}[last]
            inc.update(status="pending", status_label=label)
        else:
            why = skipped[-1]["status"] if skipped else ""
            inc.update(status="pending", status_label="À examiner" + (" (outil protégé)" if "protégée" in why else
                                                                     " (frein d'urgence actif)" if "disjoncteur" in why else ""))
        inc["response"] = last
    incidents.sort(key=lambda i: (i["status"] != "pending", -i["id"]))
    return incidents


def build_inventory(keys):
    by_user = {}
    for k in keys:
        by_user.setdefault(k["user"], []).append(k)

    def state(user, terminated=False):
        ks = by_user.get(user, [])
        resp = storage.response_state(user)
        last = max((k["last"] for k in ks), default=None)
        if resp == "REVOKED":
            lab, tone = "Accès coupé", "bad"
        elif resp == "CONTAINED":
            lab, tone = "Confinée", "warn"
        elif resp == "CONFIRMED":
            lab, tone = "Clé supprimée", "bad"
        elif terminated and ks:
            lab, tone = "Clé à supprimer", "warn"
        elif any(k["level"] in ("ELEVE", "CRITIQUE") for k in ks):
            lab, tone = "À examiner", "warn"
        else:
            lab, tone = ("Normal", "ok") if ks else ("Aucune activité", "muted")
        return {"state": lab, "tone": tone, "last": last, "keys": len(ks)}

    people = [{**p, **state(p["user"], p["status"] == "TERMINATED")} for p in inventory.people()]
    apps = [{**a, **state(a["user"])} for a in inventory.applications()]
    tools = []
    for t in inventory.tools():
        ks = by_user.get(t["user"], [])
        off = any(k["level"] != "FAIBLE" for k in ks)
        tools.append({**t, "state": "Comportement inhabituel" if off else ("Habituel" if ks else "Aucune activité"),
                      "tone": "warn" if off else ("ok" if ks else "muted"), "keys": len(ks),
                      "last": max((k["last"] for k in ks), default=None)})
    known = {x["user"] for x in people + apps + tools}
    unknown = sorted({k["user"] for k in keys if k["user"] and k["user"] not in known})
    return {"people": people, "applications": apps, "tools": tools, "unknown": unknown}


def build_protections(actions, alerts):
    cb = PROTECTION["circuit_breaker"]
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    in_month = [x for x in actions if (x["at"] or "").startswith(month) and x["status"] == "SUCCESS"]
    return {
        "breaker_used": storage.revocations_since(cb["window_minutes"]), "breaker_max": cb["max_revocations"],
        "breaker_window": cb["window_minutes"],
        "restored_month": sum(x["action"] == "RESTORED" for x in in_month),
        "auto_deleted": sum(x["action"] == "CONFIRMED" and x["alert"] is not None for x in actions),
        "skipped_month": sum(x["action"] == "SKIPPED" and "déjà en cours" in (x["status"] or "")
                             for x in actions if (x["at"] or "").startswith(month)),
        "tools": len(inventory.tools()),
        "critical_apps": sum(a["critical"] for a in inventory.applications()),
        "tools_off_profile": sum(1 for a in alerts if "off_profile" in json.dumps(a["why"])),
        "dry_run": current_dry_run(), "access_mode": aws_session.mode(),
    }


def build_summary(incidents, keys, actions):
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    resp = [i["response_s"] for i in incidents if i.get("response_s") is not None and i["response_s"] <= 3600]
    inv_kinds = [k.get("kind") for k in keys]
    return {
        "pending": sum(i["status"] == "pending" for i in incidents),
        "resolved_month": sum(i["status"] == "resolved" and (i["at"] or "").startswith(month) for i in incidents),
        "avg_response_s": round(sum(resp) / len(resp)) if resp else None,
        "keys": len(keys), "people": inv_kinds.count("personne"), "applications": inv_kinds.count("application"),
        "tools": inv_kinds.count("outil"), "unknown": inv_kinds.count("inconnu"),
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
