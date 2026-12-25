"""Test de la console v2 SANS AWS : inventaire (personnes / applications / outils), phrases en clair, incidents,
paramètres modifiables, connexion par rôles (AssumeRole + ExternalId), déconnexion du client, modèle CloudFormation.
Lancer depuis la racine :  python -m tests.test_v2"""
import io
import json
import os
import sys
import threading
import types
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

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
from src import aws_session, inventory, storage  # noqa: E402
from src.config import PROTECTION, SETTINGS  # noqa: E402
storage.init_db()
with redirect_stdout(io.StringIO()):
    main.replay("tests/samples", None)

results = []
def check(name, cond):
    cond = bool(cond); results.append(cond); print(("  OK   " if cond else "  ÉCHEC ") + name)


class FakeIAM:
    def __init__(self):
        self.keys = {"karim.dev": [{"AccessKeyId": "AKIAKARIMDEV", "Status": "Active", "CreateDate": datetime(2026, 10, 1)}]}
        self.policies = {}
    def list_users(self): return {"Users": [{"UserName": "karim.dev"}, {"UserName": "sara.ops"}]}
    def list_access_keys(self, UserName): return {"AccessKeyMetadata": self.keys.get(UserName, [])}
    def list_attached_user_policies(self, UserName): return {"AttachedPolicies": []}
    def list_user_policies(self, UserName): return {"PolicyNames": [p for (u, p) in self.policies if u == UserName]}
    def update_access_key(self, UserName, AccessKeyId, Status):
        for k in self.keys.get(UserName, []):
            if k["AccessKeyId"] == AccessKeyId: k["Status"] = Status
    def put_user_policy(self, UserName, PolicyName, PolicyDocument): self.policies[(UserName, PolicyName)] = json.loads(PolicyDocument)
    def delete_user_policy(self, UserName, PolicyName): self.policies.pop((UserName, PolicyName), None)


class FakeSTS:
    """Joue le rôle d'AWS : n'ouvre les rôles que si le code de connexion (ExternalId) est le bon."""
    def __init__(self, expected): self.expected, self.calls = expected, []
    def assume_role(self, RoleArn, RoleSessionName, ExternalId, DurationSeconds):
        self.calls.append((RoleArn, ExternalId))
        if ExternalId != self.expected:
            raise Exception("AccessDenied: not authorized to perform sts:AssumeRole")
        return {"Credentials": {"AccessKeyId": "ASIATEMP", "SecretAccessKey": "x", "SessionToken": "t",
                                "Expiration": datetime.now(timezone.utc) + timedelta(hours=1)}}


# ===== 1. Inventaire =====
print("\n== 1. Trois types d'identités ==")
check("Application sortie du fichier RH : app.facturation est une application, pas une personne",
      inventory.kind("app.facturation") == "application" and not inventory.person("app.facturation"))
check("Une application n'a jamais de statut RH", inventory.profile_for("app.facturation")["status"] is None)
check("Personnes reprises de l'ancien fichier (karim en préavis)", (inventory.person("karim.dev") or {}).get("status") == "NOTICE")
check("Outils KeyGuard listés à part et protégés", inventory.kind("keyguard-reader") == "outil")
check("Application critique : confinement avec ses adresses autorisées",
      inventory.critical_app("app.facturation")["allowed_ips"] == PROTECTION["critical_apps"]["app.facturation"]["allowed_ips"]
      and inventory.critical_app("app.facturation")["allowed_ips"])

# ===== 2. Phrases en clair =====
print("\n== 2. Incidents en clair ==")
from src.dashboard import build_state  # noqa: E402
st = build_state(use_aws=False)
karim = next(i for i in st["incidents"] if i["user"] == "karim.dev")
check("Titre lisible : « Karim (Développement, en préavis) a téléchargé un fichier du service Finance »",
      karim["title"].startswith("Karim (Développement, en préavis) a téléchargé un fichier du service Finance"))
check("Raison en clair (préavis + hors rôle), sans code technique", any("préavis" in r for r in karim["reasons"])
      and not any("C2_" in r for r in karim["reasons"]))
check("Détail technique conservé pour l'analyste (règle, MITRE)", "C2_RH_HORS_ROLE" in json.dumps(karim["tech"]["why"]) and karim["tech"]["mitre"])
app = next(i for i in st["incidents"] if i["user"] == "app.facturation")
check("Application décrite comme application critique, sans statut RH", "(application critique)" in app["title"] and "préavis" not in app["title"])
check("Alertes de karim regroupées en un seul incident (fenêtre d'une heure)", len([i for i in st["incidents"] if i["user"] == "karim.dev"]) == 1)
check("Résumé de la situation calculé", st["summary"]["pending"] >= 1 and st["summary"]["keys"] >= 4)

# ===== 3. Console : paramètres et décisions =====
print("\n== 3. Paramètres modifiables et décisions ==")
import server  # noqa: E402
iam = FakeIAM()
server.CFG.update(aws=False, iam_client=iam, responder_iam=iam)
SETTINGS["response"]["dry_run"] = False
srv = server.make_server(8766)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:8766"

def call(path, body=None, token=server.TOKEN):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", "X-KeyGuard-Token": token})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
post = lambda p, b: json.loads(call(p, b)[1])

r = post("/api/people/save", {"user": "lina.fin", "name": "Lina", "role": "FIN", "status": "NOTICE", "end_date": "2027-01-31"})
check("Ajouter une personne depuis la console", r["ok"] and inventory.person("lina.fin")["status"] == "NOTICE")
check("Saisie invalide refusée (statut inconnu)", not post("/api/people/save", {"user": "x.y", "role": "FIN", "status": "BOSS"})["ok"])
check("Un outil KeyGuard ne peut pas être modifié", not post("/api/people/save", {"user": "keyguard-reader", "role": "OPS", "status": "ACTIVE"})["ok"])
r = post("/api/people/import", {"csv": "iam_user,name,role,status,end_date\nomar.ops,Omar,OPS,ACTIVE,\nbad name,X,OPS,ACTIVE,\napp.x,,APP,ACTIVE,\n"})
check("Import CSV : lignes valides importées, erreurs signalées (dont une application mise dans les personnes)",
      r["ok"] and inventory.person("omar.ops") and "ligne 3" in r["message"] and "ligne 4" in r["message"])
check("Application critique sans adresse autorisée refusée", not post("/api/apps/save", {"user": "app.paie", "name": "Paie", "critical": True})["ok"])
check("Adresse IP invalide refusée", not post("/api/apps/save", {"user": "app.paie", "allowed_ips": "999.1.1.1", "critical": True})["ok"])
r = post("/api/apps/save", {"user": "app.paie", "name": "Paie", "owner": "RH", "allowed_ips": "10.0.0.5", "critical": True})
check("Déclarer une application : adresse normalisée (/32)", r["ok"] and inventory.application("app.paie")["allowed_ips"] == ["10.0.0.5/32"])
check("Retirer une identité de l'inventaire", post("/api/identity/delete", {"user": "omar.ops"})["ok"] and not inventory.person("omar.ops"))

from src.responder import Responder  # noqa: E402
post("/api/mode", {"mode": "simulation"})
check("Mode Simulation choisi dans la console : le responder ne modifie plus rien", Responder(iam_client=iam).dry_run is True)
post("/api/mode", {"mode": "automatique"})
check("Mode Automatique : le responder agit", Responder(iam_client=iam).dry_run is False)

r = post("/api/revoke", {"key": "AKIAKARIMDEV"})
st = json.loads(call("/api/state")[1])
inc = next(i for i in st["incidents"] if i["user"] == "karim.dev")
check("Après coupure : incident « en attente de votre décision »", r["ok"] and inc["status"] == "pending" and inc["response"] == "REVOKED")
r = post("/api/acknowledge", {"user": "karim.dev", "alert": inc["id"]})
st = json.loads(call("/api/state")[1])
inc = next(i for i in st["incidents"] if i["user"] == "karim.dev")
check("« Garder l'accès coupé » : décision journalisée, incident réglé, accès toujours coupé",
      r["ok"] and inc["status"] == "resolved" and iam.keys["karim.dev"][0]["Status"] == "Inactive")

# ===== 4. Connexion par rôles =====
print("\n== 4. Connexion d'un compte par rôles (sans clé) ==")
code = aws_session.connection()["external_id"]
check("Code de connexion unique généré (kg-…)", code.startswith("kg-") and len(code) >= 9)
READ, RESP = "arn:aws:iam::111122223333:role/KeyGuardReadRole", "arn:aws:iam::111122223333:role/KeyGuardResponderRole"
server.CFG.update(sts=FakeSTS("kg-mauvais"), iam_factory=lambda cr: FakeIAM())
check("Adresse de rôle invalide refusée", not post("/api/connect", {"read_role_arn": "n'importe quoi", "responder_role_arn": RESP})["ok"])
r = post("/api/connect", {"read_role_arn": READ, "responder_role_arn": RESP})
check("Mauvais code de connexion : AWS refuse, message clair", not r["ok"] and code in r["message"])
sts = FakeSTS(code)
server.CFG.update(sts=sts)
r = post("/api/connect", {"read_role_arn": READ, "responder_role_arn": RESP})
st = json.loads(call("/api/state")[1])
check("Bon code : les deux rôles s'ouvrent, compte connecté", r["ok"] and st["access_mode"] == "roles"
      and st["connection"]["account_id"] == "111122223333" and len(sts.calls) == 2 and all(e == code for _, e in sts.calls))
check("Aucune clé stockée : seuls les ARN (non secrets) et le code sont enregistrés",
      "SecretAccessKey" not in json.dumps(storage.get_setting("connection")) and "ASIATEMP" not in json.dumps(storage.get_setting("connection")))

# ===== 5. Déconnexion =====
print("\n== 5. Le client arrête la surveillance ==")
check("Déconnexion refusée sans retaper le numéro du compte", not post("/api/disconnect", {"confirm": "000000000000"})["ok"])
r = post("/api/disconnect", {"confirm": "1111 2222 3333", "erase": False})
st = json.loads(call("/api/state")[1])
check("Déconnexion : plus aucun accès, nouveau code (l'ancien ne sert plus)", r["ok"] and st["access_mode"] == "disconnected"
      and st["connection"]["external_id"] != code and "CloudFormation" in r["message"])
r = post("/api/restore", {"user": "karim.dev"})
check("Compte déconnecté : KeyGuard refuse d'agir", not r["ok"] and "déconnecté" in r["message"])
out = io.StringIO()
with redirect_stdout(out):
    main.run()
check("Compte déconnecté : la surveillance (main.py) ne démarre pas", "déconnecté" in out.getvalue())
check("Historique conservé si on ne demande pas l'effacement", st["events_total"] > 0)
server.CFG.update(sts=FakeSTS(st["connection"]["external_id"]))
post("/api/connect", {"read_role_arn": READ, "responder_role_arn": RESP})
r = post("/api/disconnect", {"confirm": "111122223333", "erase": True})
st = json.loads(call("/api/state")[1])
check("Déconnexion avec effacement : événements, incidents et inventaire supprimés",
      r["ok"] and st["events_total"] == 0 and not st["incidents"] and not st["inventory"]["people"])

# ===== 6. Modèle CloudFormation =====
print("\n== 6. Modèle CloudFormation ==")
code_http, tpl = call("/modele/keyguard-connexion.yaml")
import yaml  # noqa: E402
class L(yaml.SafeLoader): pass
L.add_multi_constructor("!", lambda loader, suffix, node: None)
doc = yaml.load(tpl, Loader=L)
res = doc["Resources"]
read_pol = json.dumps(res["KeyGuardReadRole"]["Properties"]["Policies"])
resp_stmts = res["KeyGuardResponderRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
check("Modèle téléchargeable depuis la console", code_http == 200 and "ExternalId" in doc["Parameters"])
check("Confiance conditionnée au code de connexion (sts:ExternalId) sur les deux rôles",
      all("sts:ExternalId" in json.dumps(res[r]["Properties"]["AssumeRolePolicyDocument"]) for r in ("KeyGuardReadRole", "KeyGuardResponderRole")))
check("Rôle de lecture : aucune action d'écriture IAM", not any(a in read_pol for a in ("UpdateAccessKey", "PutUserPolicy", "DeleteAccessKey")))
check("Rôle de réponse : interdiction explicite de toucher aux identités KeyGuard",
      any(s.get("Effect") == "Deny" for s in resp_stmts))

code_http, page = call("/")
check("Page v2 servie : situation, incidents, paramètres, déconnexion", code_http == 200 and "const LIVE = true" in page
      and all(t in page for t in ["Situation", "Votre décision", "Déconnecter le compte", "Connecter un compte AWS"]))

srv.shutdown()
os.remove(DB)
print(f"\n{sum(results)}/{len(results)} vérifications réussies")
sys.exit(0 if all(results) else 1)
