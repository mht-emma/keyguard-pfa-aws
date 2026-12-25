"""Test de la console (server.py) SANS AWS : page, API d'état, révocation, restauration, sécurité.
Lancer depuis la racine :  python -m tests.test_console"""
import json
import os
import sys
import threading
import types
import urllib.error
import urllib.request
from datetime import datetime

os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.getcwd())
fake = types.ModuleType("geoip2"); fake.database = types.ModuleType("geoip2.database")
class _R:
    def __init__(self, p): raise FileNotFoundError(p)
fake.database.Reader = _R
sys.modules.setdefault("geoip2", fake); sys.modules.setdefault("geoip2.database", fake.database)

DB = "data/keyguard.db"
if os.path.exists(DB):
    os.remove(DB)
os.makedirs("reports", exist_ok=True)
import main  # noqa: E402
from src import storage  # noqa: E402
from src.config import PROTECTION, SETTINGS  # noqa: E402
storage.init_db()
main.replay("tests/samples", None)


class FakeIAM:
    def __init__(self):
        self.keys = {"karim.dev": [{"AccessKeyId": "AKIAKARIMDEV", "Status": "Active", "CreateDate": datetime(2026, 10, 1)}],
                     "app.facturation": [{"AccessKeyId": "AKIAAPPFACTU", "Status": "Active", "CreateDate": datetime(2026, 9, 1)}]}
        self.policies = {}
    def list_access_keys(self, UserName): return {"AccessKeyMetadata": self.keys.get(UserName, [])}
    def list_attached_user_policies(self, UserName): return {"AttachedPolicies": [{"PolicyName": "AmazonS3ReadOnlyAccess"}]}
    def list_user_policies(self, UserName): return {"PolicyNames": [p for (u, p) in self.policies if u == UserName]}
    def update_access_key(self, UserName, AccessKeyId, Status):
        for k in self.keys.get(UserName, []):
            if k["AccessKeyId"] == AccessKeyId: k["Status"] = Status
    def put_user_policy(self, UserName, PolicyName, PolicyDocument): self.policies[(UserName, PolicyName)] = json.loads(PolicyDocument)
    def delete_user_policy(self, UserName, PolicyName): self.policies.pop((UserName, PolicyName), None)
    def delete_access_key(self, UserName, AccessKeyId):
        self.keys[UserName] = [k for k in self.keys.get(UserName, []) if k["AccessKeyId"] != AccessKeyId]


import server  # noqa: E402
iam = FakeIAM()
server.CFG.update(aws=False, iam_client=iam, responder_iam=iam)
SETTINGS["response"]["dry_run"] = False
srv = server.make_server(8765)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:8765"

results = []
def check(name, cond):
    cond = bool(cond); results.append(cond); print(("  OK   " if cond else "  ÉCHEC ") + name)

def call(path, body=None, token=server.TOKEN, host=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "X-KeyGuard-Token": token})
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

print("\n== Console KeyGuard ==")
code, page = call("/")
check("Page servie, en mode pilotable, avec le jeton", code == 200 and "const LIVE = true" in page and server.TOKEN in page)
code, st = call("/api/state")
st = json.loads(st)
karim = next(k for k in st["keys"] if k["key"] == "AKIAKARIMDEV")
check("État : clés triées par risque, critiques en tête", st["keys"][0]["level"] == "CRITIQUE")
check("État : fiche complète (où, comment, impact, droits IAM)", karim["buckets"] and karim["instances"] and karim["rights"]["attached"] == ["AmazonS3ReadOnlyAccess"])
check("État : statut IAM réel lu", karim["iam_status"] == "Active")
check("Sécurité : API sans jeton refusée", call("/api/state", token="faux")[0] == 403)
check("Sécurité : action sans jeton refusée", call("/api/revoke", {"key": "AKIAKARIMDEV"}, token="faux")[0] == 403)
check("Sécurité : hôte étranger refusé (anti DNS rebinding)", call("/api/state", host="evil.example:8765")[0] == 403)
check("Sécurité : corps invalide refusé proprement", call("/api/revoke", "pas un objet")[0] == 400)

code, r = call("/api/revoke", {"key": "AKIAKARIMDEV"})
r = json.loads(r)
check("Révocation depuis la console : clé désactivée + quarantaine", r["ok"] and iam.keys["karim.dev"][0]["Status"] == "Inactive"
      and ("karim.dev", "Quarantine-DenyAll") in iam.policies)
st = json.loads(call("/api/state")[1])
karim = next(k for k in st["keys"] if k["key"] == "AKIAKARIMDEV")
check("Après révocation : clé affichée coupée, action au journal (manuelle)", karim["quarantined"] and st["actions"][0]["action"] == "REVOKED" and st["actions"][0]["alert"] is None)
r = json.loads(call("/api/revoke", {"key": "AKIAKARIMDEV"})[1])
check("Deuxième révocation refusée : déjà en quarantaine", not r["ok"])
r = json.loads(call("/api/revoke", {"key": "AKIAKEYGUARD"})[1])
check("Identité protégée jamais révoquée", not r["ok"] and ("keyguard-admin", "Quarantine-DenyAll") not in iam.policies)
r = json.loads(call("/api/restore", {"user": "karim.dev"})[1])
check("Restauration depuis la console : clé réactivée, quarantaine retirée", r["ok"] and iam.keys["karim.dev"][0]["Status"] == "Active"
      and ("karim.dev", "Quarantine-DenyAll") not in iam.policies)
print("\n== Réponse graduée : application critique ==")
from src.responder import Responder  # noqa: E402
ok = Responder(iam_client=iam, dry_run=False).revoke({"username": "app.facturation", "user_type": "IAMUser",
     "access_key": "AKIAAPPFACTU", "event_time": "2026-12-01T03:12:00Z", "level": "CRITIQUE"}, alert_id=None)
pol = iam.policies.get(("app.facturation", "KeyGuard-Containment"))
check("Auto : application critique CONFINÉE, pas révoquée (clé toujours active)", ok and pol and iam.keys["app.facturation"][0]["Status"] == "Active"
      and ("app.facturation", "Quarantine-DenyAll") not in iam.policies)
check("Confinement : actions dangereuses interdites + IP hors liste refusées", "iam:*" in pol["Statement"][0]["Action"]
      and pol["Statement"][1]["Condition"]["NotIpAddress"]["aws:SourceIp"] == PROTECTION["critical_apps"]["app.facturation"]["allowed_ips"])
st = json.loads(call("/api/state")[1])
app = next(k for k in st["keys"] if k["key"] == "AKIAAPPFACTU")
check("Console : badge application critique + état confiné", app["critical_app"] and app["response"] == "CONTAINED")
r = json.loads(call("/api/restore", {"user": "app.facturation"})[1])
check("Restauration d'un confinement : politique retirée, clé intacte", r["ok"] and pol and ("app.facturation", "KeyGuard-Containment") not in iam.policies
      and iam.keys["app.facturation"][0]["Status"] == "Active")
r = json.loads(call("/api/contain", {"key": "AKIAAPPFACTU"})[1])
check("Confinement manuel depuis la console", r["ok"] and ("app.facturation", "KeyGuard-Containment") in iam.policies)
r = json.loads(call("/api/confirm", {"key": "AKIAAPPFACTU", "confirm": "mauvais"})[1])
check("Suppression définitive refusée sans la bonne confirmation", not r["ok"] and iam.keys["app.facturation"])
r = json.loads(call("/api/confirm", {"key": "AKIAAPPFACTU", "confirm": "AKIAAPPFACTU"})[1])
check("Compromission confirmée : clé supprimée, quarantaine complète", r["ok"] and iam.keys["app.facturation"] == []
      and ("app.facturation", "Quarantine-DenyAll") in iam.policies)
st = json.loads(call("/api/state")[1])
check("Après confirmation : état « supprimée », restauration impossible", next(k for k in st["keys"] if k["key"] == "AKIAAPPFACTU")["response"] == "CONFIRMED"
      and not json.loads(call("/api/restore", {"user": "app.facturation"})[1])["ok"])

r = json.loads(call("/api/scan", {})[1])
check("Analyse refusée proprement en mode sans AWS", not r["ok"] and "no-aws" in r["message"])
check("Clé inconnue : refus explicite", not json.loads(call("/api/revoke", {"key": "AKIAINCONNUE"})[1])["ok"])

from src.dashboard import generate  # noqa: E402
path, n = generate(use_aws=False)
snap = open(path, encoding="utf-8").read()
check("Instantané statique : lecture seule, données intégrées", "const LIVE = false" in snap and "AKIAKARIMDEV" in snap)

srv.shutdown()
os.remove(DB)
print(f"\n{sum(results)}/{len(results)} vérifications réussies")
sys.exit(0 if all(results) else 1)
