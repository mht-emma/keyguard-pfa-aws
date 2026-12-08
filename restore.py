"""Annule une révocation après revue humaine (faux positif).
  python restore.py <alert_id>     ou     python restore.py <utilisateur>
Annule une révocation (réactive les clés) ou un confinement (retire la politique de confinement).
Réactive uniquement les clés qui étaient actives AVANT l'attaque : une clé créée au moment
de l'alerte ou après (persistance de l'attaquant) reste désactivée et doit être supprimée à la main."""
import sys

import boto3

from src import storage
from src.config import SETTINGS
from src.responder import CONTAIN_POLICY, POLICY_NAME


def restore(alert_id, iam=None):
    user, details = storage.get_revocation(alert_id)
    if not user:
        print(f"[!] Aucune révocation réussie pour l'alerte #{alert_id}")
        return False
    return _apply(alert_id, user, details, iam)


def restore_user(user, iam=None):
    """Restaure la dernière révocation d'un utilisateur (utilisé par la console)."""
    if storage.response_state(user) not in ("REVOKED", "CONTAINED"):
        print(f"[!] Rien à restaurer pour {user} (aucune révocation ou confinement en cours)")
        return False
    alert_id, details = storage.last_revocation_of(user)
    if not details:
        print(f"[!] Aucune révocation réussie pour {user}")
        return False
    return _apply(alert_id, user, details, iam)


def _apply(alert_id, user, details, iam=None):
    iam = iam or boto3.Session(profile_name=SETTINGS["aws"]["responder_profile"]).client("iam")
    attack_time = details["event_time"]
    if details.get("mode") == "CONTAINED":          # confinement : la clé n'a jamais été coupée
        for u in details["users"]:
            iam.delete_user_policy(UserName=u, PolicyName=CONTAIN_POLICY)
            print(f"  [+] {u} : confinement levé ({CONTAIN_POLICY} retirée)")
        storage.log_action(alert_id, user, "RESTORED", "SUCCESS", details)
        return True
    for u, keys in details["users"].items():
        iam.delete_user_policy(UserName=u, PolicyName=POLICY_NAME)
        for k in keys:
            if k["status"] != "Active":
                continue
            if k["created"] >= attack_time:
                print(f"  [!] {u} {k['id']} créée pendant l'attaque : laissée inactive, à supprimer manuellement")
                continue
            iam.update_access_key(UserName=u, AccessKeyId=k["id"], Status="Active")
            print(f"  [+] {u} {k['id']} réactivée")
    storage.log_action(alert_id, user, "RESTORED", "SUCCESS", details)
    return True


if __name__ == "__main__":
    storage.init_db()
    arg = sys.argv[1]
    restore(int(arg)) if arg.isdigit() else restore_user(arg)
