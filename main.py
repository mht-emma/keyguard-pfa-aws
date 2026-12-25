"""Point d'entrée.
  python main.py                      boucle continue (SQS + IAM us-east-1 + S3)
  python main.py --once               un seul passage de collecte puis analyse
  python main.py --replay tests/samples   rejoue des fichiers JSON locaux (sans AWS)
"""
import argparse
import glob
import json
import time

from src import storage
from src.config import RULES, SETTINGS
from src.detector import evaluate
from src.enricher import Enricher
from src.parser import parse
from src.report import generate


def process_pending(enricher, responder):
    """Analyse tous les événements bruts pas encore traités, dans l'ordre chronologique."""
    alerts = 0
    for event_id, rec in storage.unprocessed_events():
        ev = enricher.enrich(parse(rec))
        v = evaluate(ev)
        storage.mark_processed(event_id)
        if v["level"] == "FAIBLE":
            continue
        # Anti-bruit : même clé, mêmes raisons, dans la fenêtre -> on incrémente l'alerte existante.
        # Une alerte CRITIQUE n'est regroupée que si l'utilisateur est déjà en réponse (sinon il faut agir).
        if v["level"] != "CRITIQUE" or storage.is_quarantined(v["username"]):
            group = storage.find_alert_group(v["access_key"], v["signature"], v["event_time"],
                                             RULES.get("alert_group_minutes", 60))
            if group:
                storage.bump_alert(group, v["event_time"], v["score"])
                continue
        alert_id = storage.save_alert(v)
        alerts += 1
        print(f"[ALERTE #{alert_id}] {v['level']:8} score={v['score']:5} {v['username']} : {v['details']}")
        for w in v["why"]:
            print(f"     - {w}")
        if responder:
            responder.handle(v, alert_id, new_key_user=ev.get("new_key_user"))
    if alerts:
        print(f"[+] Rapport mis à jour : {generate()}")
        from src.dashboard import generate as gen_dashboard
        print(f"[+] Vue par clé mise à jour : {gen_dashboard(use_aws=responder is not None)[0]}")
    return alerts


def replay(folder, responder):
    """Charge des enregistrements CloudTrail depuis des fichiers .json (un objet ou {"Records": [...]})."""
    for path in sorted(glob.glob(f"{folder}/*.json")):
        data = json.load(open(path, encoding="utf-8"))
        for rec in data.get("Records", [data]):
            storage.save_raw_event(rec, "REPLAY")
    return process_pending(Enricher(), responder)


def run(once=False):
    from src import aws_session
    from src.collector import Collector
    from src.responder import Responder
    if aws_session.mode() == "disconnected":
        print("[!] Compte AWS déconnecté : la surveillance est arrêtée. Reconnectez-le dans la console (Paramètres).")
        return
    col, enricher, responder = Collector(), Enricher(), Responder()
    print(f"[*] Accès AWS : {'rôles temporaires (AssumeRole)' if aws_session.mode() == 'roles' else 'profils locaux (ancien mode)'}")
    print(f"[*] KeyGuard démarré (dry_run={responder.dry_run})")
    cfg = SETTINGS["collector"]
    last = {"lookup": 0, "s3": 0}
    while True:
        if aws_session.mode() == "disconnected":
            print("[*] Compte déconnecté depuis la console : arrêt de la surveillance.")
            break
        try:
            col.poll_sqs()
            now = time.time()
            if now - last["lookup"] >= cfg["lookup_every_s"]:
                col.poll_iam_lookup(); last["lookup"] = now
            if now - last["s3"] >= cfg["s3_every_s"]:
                col.sync_s3(); last["s3"] = now
            process_pending(enricher, responder)
        except Exception as e:   # une erreur réseau ne doit pas arrêter la surveillance
            print(f"[!] Erreur dans la boucle : {e}")
        if once:
            break
        time.sleep(cfg["sqs_every_s"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--replay")
    a = ap.parse_args()
    storage.init_db()
    if a.replay:
        replay(a.replay, None)
    else:
        run(a.once)
