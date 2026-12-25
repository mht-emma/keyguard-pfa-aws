"""Test de bout en bout SANS AWS : collecte simulée, détection, rapport, révocation, restauration.
Lancer depuis la racine du projet :  python -m tests.test_e2e
"""
import gzip
import io
import json
import os
import sys
import types
from datetime import datetime

os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.getcwd())

# ---- Faux GeoIP (pas besoin des fichiers .mmdb pour le test) ----
GEO = {"185.220.101.45": ("DE", "Stiftung Erneuerbare Freiheit"), "90.60.10.10": ("FR", "Orange"),
       "196.117.158.20": ("MA", "Maroc Telecom"), "196.117.158.21": ("MA", "Maroc Telecom"),
       "196.117.158.30": ("MA", "Maroc Telecom"), "196.115.81.236": ("MA", "Maroc Telecom"),
       "13.60.243.77": ("SE", "Amazon.com, Inc.")}
fake = types.ModuleType("geoip2"); fake.database = types.ModuleType("geoip2.database")
class _Reader:
    def __init__(self, path): self.kind = "asn" if "ASN" in path else "city"
    def city(self, ip): return types.SimpleNamespace(country=types.SimpleNamespace(iso_code=GEO[ip][0]))
    def asn(self, ip): return types.SimpleNamespace(autonomous_system_organization=GEO[ip][1])
fake.database.Reader = _Reader
sys.modules["geoip2"] = fake; sys.modules["geoip2.database"] = fake.database

# ---- Base et liste Tor de test ----
DB = "data/keyguard.db"
if os.path.exists(DB):
    os.remove(DB)
os.makedirs("data", exist_ok=True); os.makedirs("reports", exist_ok=True)
tor_backup = open("data/tor_nodes.txt").read() if os.path.exists("data/tor_nodes.txt") else None
open("data/tor_nodes.txt", "w").write("185.220.101.45\n")

from src import storage  # noqa: E402
from src.config import SETTINGS  # noqa: E402
storage.init_db()


class FakeIAM:
    def __init__(self):
        self.keys = {"sara.ops": [{"AccessKeyId": "AKIASARAOPSX", "Status": "Active", "CreateDate": datetime(2026, 11, 1)},
                                  {"AccessKeyId": "AKIAATTACKER", "Status": "Active", "CreateDate": datetime(2026, 12, 1, 2, 17, 33)}],
                     "karim.dev": [{"AccessKeyId": "AKIAKARIMDEV", "Status": "Active", "CreateDate": datetime(2026, 10, 1)}]}
        self.policies = {}
    def list_access_keys(self, UserName): return {"AccessKeyMetadata": self.keys.get(UserName, [])}
    def update_access_key(self, UserName, AccessKeyId, Status):
        for k in self.keys[UserName]:
            if k["AccessKeyId"] == AccessKeyId: k["Status"] = Status
    def put_user_policy(self, UserName, PolicyName, PolicyDocument):
        json.loads(PolicyDocument)      # IAM exige du JSON valide
        self.policies[(UserName, PolicyName)] = PolicyDocument
    def delete_user_policy(self, UserName, PolicyName): del self.policies[(UserName, PolicyName)]


results = []
def check(name, cond):
    cond = bool(cond); results.append(cond); print(("  OK   " if cond else "  ÉCHEC ") + name)


# ===== 1. Collecteur avec AWS simulé =====
print("\n== 1. Collecteur (3 chemins, dédoublonnage) ==")
from src.collector import Collector  # noqa: E402
samples = json.load(open("tests/samples/scenario_A_cle_volee.json"))["Records"]
deleted = []
class FakeSQS:
    def receive_message(self, **kw):
        return {"Messages": [
            {"Body": json.dumps({"detail-type": "AWS API Call via CloudTrail", "detail": samples[0]}), "ReceiptHandle": "m1"},
            {"Body": json.dumps({"detail-type": "AWS API Call via CloudTrail", "detail": samples[0]}), "ReceiptHandle": "m2"},  # doublon
            {"Body": json.dumps({"detail-type": "EC2 Instance State-change Notification", "detail": {"state": "running"}}), "ReceiptHandle": "m3"}]}
    def delete_message(self, QueueUrl, ReceiptHandle): deleted.append(ReceiptHandle)
class FakeCT:
    def __init__(self): self.calls = 0
    def lookup_events(self, **kw):
        self.calls += 1
        if "NextToken" not in kw:
            return {"Events": [{"CloudTrailEvent": json.dumps(samples[1])}], "NextToken": "p2"}
        return {"Events": [{"CloudTrailEvent": json.dumps(samples[1])}]}   # même événement relu (chevauchement)
class FakeS3:
    def get_paginator(self, name):
        return types.SimpleNamespace(paginate=lambda **kw: [{"Contents": [{"Key": kw["Prefix"] + "f1.json.gz"},
                                                                          {"Key": kw["Prefix"] + "digest.json"}]}])
    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(gzip.compress(json.dumps({"Records": samples}).encode()))}
col = Collector.__new__(Collector)
col.sqs, col.ct_iam, col.s3 = FakeSQS(), FakeCT(), FakeS3()
n_sqs = col.poll_sqs()
check("SQS : 1 événement nouveau sur 3 messages (doublon + hors sujet filtrés)", n_sqs == 1)
check("SQS : les 3 messages sont supprimés de la file", deleted == ["m1", "m2", "m3"])
n_lk = col.poll_iam_lookup()
check("LookupEvents us-east-1 : pagination suivie, 1 seul événement IAM gardé", n_lk == 1 and col.ct_iam.calls == 2)
check("LookupEvents : position mémorisée pour le prochain passage", storage.get_state("lookup_last") is not None)
n_s3 = col.sync_s3()
check("S3 : événements déjà reçus par SQS/Lookup ignorés", n_s3 == 0)
check("S3 : fichier marqué comme lu (pas relu au prochain passage)", col.sync_s3() == 0)

# ===== 2. Pipeline complet sur les scénarios =====
print("\n== 2. Détection + réponse (rejeu des scénarios) ==")
import main  # noqa: E402
from src.responder import Responder  # noqa: E402
iam = FakeIAM()
responder = Responder(iam_client=iam, dry_run=False)
for f in ["tests/samples/legitimes.json", "tests/samples/scenario_B_interne.json", "tests/samples/ex_employe.json"]:
    for r in json.load(open(f))["Records"]:
        storage.save_raw_event(r, "REPLAY")
main.process_pending(main.Enricher(), responder)

with storage.db() as c:
    alerts = {r[0]: (r[1], r[2], r[3]) for r in c.execute("SELECT event_id, level, why, alert_id FROM alerts")}
level = lambda eid: alerts.get(eid, ("FAIBLE",))[0]

check("A : DescribeInstances via Tor -> CRITIQUE (R01)", level("sample-001") == "CRITIQUE" and "R01_TOR" in alerts["sample-001"][1])
check("A : CreateAccessKey via Tor -> CRITIQUE (R01 + C1)", level("sample-002") == "CRITIQUE" and "C1" in alerts["sample-002"][1])
check("B : karim GetObject bucket finance -> CRITIQUE par C2 (préavis + hors rôle)", level("sample-010") == "CRITIQUE" and "C2" in alerts["sample-010"][1])
check("B : karim RunInstances g4dn -> CRITIQUE par C2", level("sample-011") == "CRITIQUE")
check("Légitime : nadia DescribeInstances depuis le Maroc -> FAIBLE", level("sample-020") == "FAIBLE")
check("Légitime : karim (préavis) lit SON bucket dev -> FAIBLE (préavis seul != alerte)", level("sample-021") == "FAIBLE")
check("Légitime : nadia depuis la France en journée -> FAIBLE (un indice seul ne suffit pas)", level("sample-022") == "FAIBLE")
check("Ex-employé : ex.compta utilise sa clé -> CRITIQUE (R02)", level("sample-030") == "CRITIQUE")

check("Réponse : sara -> ses 2 clés désactivées (dont la clé de persistance)",
      all(k["Status"] == "Inactive" for k in iam.keys["sara.ops"]))
check("Réponse : sara -> politique Quarantine-DenyAll en JSON valide", ("sara.ops", "Quarantine-DenyAll") in iam.policies)
check("Réponse : karim révoqué", iam.keys["karim.dev"][0]["Status"] == "Inactive")
check("Réponse : admin CreateUser (protégé, FAIBLE) jamais touché", ("keyguard-admin", "Quarantine-DenyAll") not in iam.policies)
with storage.db() as c:
    acts = c.execute("SELECT action, status, details FROM actions").fetchall()
check("Disjoncteur : au plus 3 révocations réussies en 10 min", sum(a[0] == "REVOKED" and a[1] == "SUCCESS" for a in acts) <= 3)
check("Quarantaine : 2e alerte sur sara ne relance pas de révocation", any(a[0] == "SKIPPED" and "déjà en cours" in a[1] for a in acts))
# 4e utilisateur critique dans la même fenêtre de 10 min -> le disjoncteur doit bloquer
ok4 = responder.revoke({"username": "intrus.4", "user_type": "IAMUser", "access_key": "AKIAINTRUS4",
                        "event_time": "2026-12-01T12:00:00Z", "level": "CRITIQUE"}, alert_id=999)
with storage.db() as c:
    last = c.execute("SELECT action, status FROM actions ORDER BY action_id DESC LIMIT 1").fetchone()
check("Disjoncteur : la 4e révocation en 10 min est bloquée et journalisée", ok4 is False and "disjoncteur" in last[1])

# ===== 3. Restauration =====
print("\n== 3. Restauration (faux positif) ==")
import restore  # noqa: E402
with storage.db() as c:
    sara_alert = c.execute("SELECT alert_id FROM actions WHERE username='sara.ops' AND action='REVOKED' AND status='SUCCESS'").fetchone()[0]
restore.restore(sara_alert, iam=iam)
ks = {k["AccessKeyId"]: k["Status"] for k in iam.keys["sara.ops"]}
check("Restauration : clé d'origine de sara réactivée", ks["AKIASARAOPSX"] == "Active")
check("Restauration : clé créée par l'attaquant reste INACTIVE", ks["AKIAATTACKER"] == "Inactive")
check("Restauration : politique de quarantaine retirée", ("sara.ops", "Quarantine-DenyAll") not in iam.policies)

# ===== 4. Pas d'emballement du score =====
print("\n== 4. Le score ne s'emballe pas ==")
from src.detector import cumulative_score  # noqa: E402
storage.add_points("AKIATEST", "2026-12-01T00:00:00Z", 30)
check("Score : 30 points -> 15 après 6 h (demi-vie)", abs(cumulative_score("AKIATEST", "2026-12-01T06:00:00Z") - 15) < 0.1)
check("Score : événement banal après une alerte reste FAIBLE (nadia, 2e événement après un 1er indice)", level("sample-022") == "FAIBLE")

# ===== 5. Rapport =====
print("\n== 5. Rapport HTML ==")
from src.report import generate  # noqa: E402
page = open(generate(), encoding="utf-8").read()
check("Rapport généré avec la colonne 'Pourquoi ce niveau'", "Pourquoi ce niveau" in page and "C2_RH_HORS_ROLE" in page)
from src.dashboard import generate as gen_dashboard  # noqa: E402
dpath, nkeys = gen_dashboard(use_aws=False)
dash = open(dpath, encoding="utf-8").read()
check("Console : fiche par clé (où, comment, impact) et incidents en clair (pourquoi, décision)",
      nkeys >= 4 and all(t in dash for t in ["AKIASARAOPSX", "Où", "Comment", "Impact", "Pourquoi c'est inhabituel",
                                             "Votre décision", "g4dn.xlarge"]))

# ===== 6. Anti-bruit (calibration sur les données réelles du TP 7) =====
print("\n== 6. Anti-bruit ==")
_n = [0]
def ev(user, source, name, t, ip="196.115.81.236", key=None, ua="aws-cli/2.15", utype="IAMUser"):
    _n[0] += 1
    return {"eventID": f"bruit-{_n[0]}", "eventTime": t, "eventSource": f"{source}.amazonaws.com", "eventName": name,
            "awsRegion": "eu-north-1", "sourceIPAddress": ip, "userAgent": ua,
            "userIdentity": {"type": utype, "userName": user, "arn": f"arn:aws:iam::1:user/{user}",
                             "accessKeyId": key or f"AKIA{user.upper().replace('-', '')[:12]}"}}
def n_alerts(key):
    with storage.db() as c:
        return c.execute("SELECT COUNT(*), COALESCE(SUM(occurrences), 0) FROM alerts WHERE access_key = ?", (key,)).fetchone()

# a) KeyGuard qui se surveille lui-même la nuit : 300 appels de son travail habituel
for i in range(300):
    name = ["LookupEvents", "ListAccessKeys", "ListUserPolicies"][i % 3]
    src = "cloudtrail" if name == "LookupEvents" else "iam"
    storage.save_raw_event(ev("keyguard-reader", src, name, f"2026-12-12T02:{i // 6:02d}:{i % 60:02d}Z", key="AKIAREADERNUIT"), "REPLAY")
main.process_pending(main.Enricher(), responder)
check("Anti-bruit : 300 appels nocturnes habituels de keyguard-reader -> 0 alerte, score 0",
      n_alerts("AKIAREADERNUIT")[0] == 0 and cumulative_score("AKIAREADERNUIT", "2026-12-12T03:00:00Z") == 0)

# b) La même clé fait quelque chose qui ne fait pas partie de son travail : on doit le voir
for i in range(5):
    storage.save_raw_event(ev("keyguard-reader", "iam", "CreateUser", f"2026-12-12T03:1{i}:00Z", key="AKIAREADERNUIT"), "REPLAY")
main.process_pending(main.Enricher(), responder)
cnt, occ = n_alerts("AKIAREADERNUIT")
check("Anti-bruit : keyguard-reader hors de son profil (CreateUser) -> alerte off_profile, mais jamais révoqué",
      cnt >= 1 and ("keyguard-reader", "Quarantine-DenyAll") not in iam.policies)
check("Anti-bruit : 5 fois la même action hors profil -> 1 seule alerte avec 5 occurrences", cnt == 1 and occ == 5)

# c) Un humain inconnu qui travaille tard : l'heure ne compte qu'une fois par heure
for i in range(40):
    storage.save_raw_event(ev("stagiaire.nuit", "ec2", "DescribeInstances", f"2026-12-12T22:{i:02d}:00Z", key="AKIASTAGIAIRE"), "REPLAY")
main.process_pending(main.Enricher(), responder)
check("Anti-bruit : 40 appels à 22 h -> unusual_time compté 1 fois (score 10, FAIBLE, aucune alerte)",
      n_alerts("AKIASTAGIAIRE")[0] == 0 and 9 <= cumulative_score("AKIASTAGIAIRE", "2026-12-12T22:40:00Z") <= 10)

# d) CloudShell : l'appel part d'une IP Amazon en Suède, ce n'est ni un pays étranger ni un hébergeur suspect
from src.parser import parse  # noqa: E402
e = main.Enricher().enrich(parse(ev("emma", "sts", "GetCallerIdentity", "2026-12-12T15:00:00Z", ip="13.60.243.77",
                                    ua="aws-cli/2.15 md/exec-env#CloudShell")))
check("Anti-bruit : appel depuis CloudShell (IP AWS en Suède) -> ni unusual_country ni is_hosting",
      e["via_cloudshell"] and not e["unusual_country"] and not e["is_hosting"])

if tor_backup is not None:
    open("data/tor_nodes.txt", "w").write(tor_backup)
else:
    os.remove("data/tor_nodes.txt")
os.remove(DB)   # la base de test ne doit pas polluer la vraie
print(f"\n{sum(results)}/{len(results)} vérifications réussies")
sys.exit(0 if all(results) else 1)
