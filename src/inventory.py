"""Inventaire des identités qui possèdent une clé d'accès, en trois types bien séparés :
  - personne    : un employé (service, statut RH, date de fin)
  - application : un service technique (mission, responsable, adresses autorisées) : JAMAIS de statut RH
  - outil       : une identité de KeyGuard lui-même (protégée, profil d'actions attendu)
Les personnes et les applications vivent dans SQLite et se modifient depuis la console.
Au premier lancement, elles sont importées des anciens fichiers (employees.csv, critical_keys.yaml) : rien n'est perdu."""
import csv
import io
import ipaddress
import json
import re

from src import storage
from src.config import EMPLOYEES, PROTECTION, ROLES, RULES

ROLE_LABELS = {"OPS": "Exploitation", "DEV": "Développement", "FIN": "Finance", "APP": "Application"}
STATUS_LABELS = {"ACTIVE": "Actif", "NOTICE": "En préavis", "LEAVE": "En congé", "TERMINATED": "Parti"}
TOOL_MISSIONS = {
    "keyguard-reader": "Lit les journaux AWS et l'état des clés. Ne peut rien modifier.",
    "keyguard-responder": "Coupe ou confine un accès, uniquement sur décision de KeyGuard ou d'un analyste.",
    "keyguard-admin": "Administration de KeyGuard.",
    "keyguard-platform": "Ouvre les rôles KeyGuard dans le compte connecté. N'a aucun autre droit.",
}
IAM_NAME = re.compile(r"^[\w+=,.@-]{1,64}$")


def _role_label(code):
    return ROLE_LABELS.get(code, code or "")


def _pretty(user):
    """karim.dev -> Karim ; ex.compta -> Ex compta."""
    head = (user or "").split(".")[0] if user and not user.startswith("ex.") else (user or "").replace(".", " ")
    return head[:1].upper() + head[1:]


# ---------- premier lancement : reprise des anciens fichiers ----------
def ensure_seeded():
    if storage.get_state("inventory_seeded"):
        return
    apps_cfg = PROTECTION.get("critical_apps") or {}
    with storage.db() as c:
        for user, row in EMPLOYEES.items():
            if row.get("role") == "APP" or user in apps_cfg:
                continue                      # une application n'est pas une personne
            c.execute("INSERT OR IGNORE INTO people VALUES (?,?,?,?,?)",
                      (user, _pretty(user), row.get("role"), row.get("status") or "ACTIVE", row.get("end_date") or None))
        app_users = set(apps_cfg) | {u for u, r in EMPLOYEES.items() if r.get("role") == "APP"}
        for user in app_users:
            cfg = apps_cfg.get(user) or {}
            c.execute("INSERT OR IGNORE INTO applications VALUES (?,?,?,?,?,?,?,?)",
                      (user, cfg.get("application", _pretty(user)).split(" (")[0], cfg.get("application"), cfg.get("owner"),
                       "APP", 1 if cfg.get("mode", "contain") == "contain" else 0,
                       json.dumps(cfg.get("allowed_ips") or []), cfg.get("runbook")))
    storage.set_state("inventory_seeded", "1")


# ---------- lecture ----------
def people():
    ensure_seeded()
    with storage.db() as c:
        rows = c.execute("SELECT iam_user, name, role, status, end_date FROM people ORDER BY name").fetchall()
    return [{"user": u, "name": n or _pretty(u), "role": r, "service": _role_label(r), "status": s or "ACTIVE",
             "status_label": STATUS_LABELS.get(s or "ACTIVE", s), "end_date": e} for u, n, r, s, e in rows]


def applications():
    ensure_seeded()
    with storage.db() as c:
        rows = c.execute("SELECT iam_user, name, description, owner, role, critical, allowed_ips, runbook "
                         "FROM applications ORDER BY name").fetchall()
    return [{"user": u, "name": n or _pretty(u), "description": d, "owner": o, "role": r or "APP",
             "critical": bool(cr), "allowed_ips": json.loads(ips or "[]"), "runbook": rb}
            for u, n, d, o, r, cr, ips, rb in rows]


def tools():
    names = list(dict.fromkeys(list(PROTECTION.get("protected_users") or []) + list(RULES.get("technical_identities") or {})))
    return [{"user": u, "name": {"keyguard-reader": "Lecteur KeyGuard", "keyguard-responder": "Répondeur KeyGuard",
                                 "keyguard-admin": "Administration KeyGuard", "keyguard-platform": "Plateforme KeyGuard"}.get(u, u),
             "mission": TOOL_MISSIONS.get(u, "Identité protégée."), "protected": True} for u in names]


def person(user):
    return next((p for p in people() if p["user"] == user), None)


def application(user):
    return next((a for a in applications() if a["user"] == user), None)


def is_tool(user):
    return any(t["user"] == user for t in tools())


def kind(user):
    if is_tool(user):
        return "outil"
    if application(user):
        return "application"
    if person(user):
        return "personne"
    return "inconnu"


def display_name(user):
    p = person(user) or application(user)
    if p:
        return p["name"]
    t = next((t for t in tools() if t["user"] == user), None)
    return t["name"] if t else user


def profile_for(user):
    """Ce que l'enrichisseur doit savoir : le profil d'actions (rôle) et, pour une personne seulement, le statut RH."""
    p = person(user)
    if p:
        return {"type": "personne", "role": p["role"], "status": p["status"], "end_date": p["end_date"]}
    a = application(user)
    if a:
        return {"type": "application", "role": a["role"], "status": None, "end_date": None}
    return None


def critical_app(user):
    """Application à confiner (et non à couper) en cas d'alerte, au format attendu par le responder."""
    a = application(user)
    if not a or not a["critical"]:
        return None
    return {"application": a["description"] or a["name"], "mode": "contain",
            "allowed_ips": a["allowed_ips"], "runbook": a["runbook"]}


# ---------- écriture (depuis la console) ----------
class InvalidInput(ValueError):
    pass


def _check_user(user):
    user = str(user or "").strip()
    if not IAM_NAME.match(user):
        raise InvalidInput("Nom d'utilisateur IAM invalide (lettres, chiffres et + = , . @ - _ seulement).")
    if is_tool(user):
        raise InvalidInput("Cette identité est un outil KeyGuard : elle ne peut pas être modifiée ici.")
    return user


def upsert_person(d):
    user = _check_user(d.get("user"))
    role = str(d.get("role") or "").strip()
    if role not in ROLES["roles"] or role == "APP":
        raise InvalidInput("Service inconnu.")
    status = str(d.get("status") or "ACTIVE")
    if status not in STATUS_LABELS:
        raise InvalidInput("Statut inconnu.")
    end = str(d.get("end_date") or "").strip() or None
    if end and not re.match(r"^\d{4}-\d{2}-\d{2}$", end):
        raise InvalidInput("Date de fin au format AAAA-MM-JJ.")
    name = str(d.get("name") or "").strip()[:80] or _pretty(user)
    ensure_seeded()
    with storage.db() as c:
        c.execute("DELETE FROM applications WHERE iam_user = ?", (user,))
        c.execute("INSERT OR REPLACE INTO people VALUES (?,?,?,?,?)", (user, name, role, status, end))
    return user


def upsert_application(d):
    user = _check_user(d.get("user"))
    ips = d.get("allowed_ips") or []
    if isinstance(ips, str):
        ips = [x.strip() for x in ips.replace(";", ",").split(",") if x.strip()]
    clean = []
    for ip in ips:
        try:
            clean.append(str(ipaddress.ip_network(ip if "/" in ip else f"{ip}/32", strict=False)))
        except ValueError:
            raise InvalidInput(f"Adresse IP invalide : {ip}")
    critical = bool(d.get("critical", True))
    if critical and not clean:
        raise InvalidInput("Une application critique doit avoir au moins une adresse autorisée (celle de son serveur).")
    name = str(d.get("name") or "").strip()[:80] or _pretty(user)
    ensure_seeded()
    with storage.db() as c:
        c.execute("DELETE FROM people WHERE iam_user = ?", (user,))
        c.execute("INSERT OR REPLACE INTO applications VALUES (?,?,?,?,?,?,?,?)",
                  (user, name, str(d.get("description") or "")[:200], str(d.get("owner") or "")[:80],
                   "APP", 1 if critical else 0, json.dumps(clean), str(d.get("runbook") or "")[:500] or None))
    return user


def delete_identity(user):
    user = _check_user(user)
    ensure_seeded()
    with storage.db() as c:
        n = c.execute("DELETE FROM people WHERE iam_user = ?", (user,)).rowcount
        n += c.execute("DELETE FROM applications WHERE iam_user = ?", (user,)).rowcount
    return n > 0


def import_people_csv(text):
    """CSV avec en-tête : iam_user,name,role,status,end_date (name et end_date facultatifs). Retourne (importés, erreurs)."""
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or "iam_user" not in reader.fieldnames:
        raise InvalidInput("Le fichier doit avoir une ligne d'en-tête contenant au moins iam_user, role, status.")
    ok, errors = 0, []
    for i, row in enumerate(reader, start=2):
        if i > 2001:
            errors.append("Plus de 2000 lignes : le reste est ignoré.")
            break
        try:
            if (row.get("role") or "").strip() == "APP":
                raise InvalidInput("une application se déclare dans « Applications », pas dans les personnes")
            upsert_person({**row, "user": row.get("iam_user")})
            ok += 1
        except InvalidInput as e:
            errors.append(f"ligne {i} : {e}")
    return ok, errors[:20]


def roles_for_people():
    return [{"code": c, "label": _role_label(c)} for c in ROLES["roles"] if c != "APP"]
