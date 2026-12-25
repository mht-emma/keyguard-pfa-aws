"""Réponse graduée. Règle d'or : l'automatique est toujours réversible, l'irréversible est toujours humain.

CRITIQUE sur une clé d'HUMAIN -> révocation réversible :
  1. toutes ses clés actives passent en Inactive (y compris une clé de persistance créée par l'attaquant)
  2. politique inline Quarantine-DenyAll (bloque tout, y compris les sessions issues de GetSessionToken)
CRITIQUE sur une APPLICATION CRITIQUE (critical_apps) -> confinement ciblé, la clé reste active :
  politique inline KeyGuard-Containment : actions dangereuses interdites + requêtes hors IP connues refusées
Confirmation (humaine, depuis la console) -> suppression DÉFINITIVE des clés concernées.
restore.py annule une révocation ou un confinement (jamais une confirmation).
"""
import json

from src import inventory, storage
from src.config import PROTECTION, SETTINGS

DENY_ALL = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "KeyGuardQuarantine", "Effect": "Deny", "Action": "*", "Resource": "*"}],
}
POLICY_NAME = "Quarantine-DenyAll"
CONTAIN_POLICY = "KeyGuard-Containment"


def containment_policy(allowed_ips):
    stmts = [{"Sid": "KeyGuardDenySensitive", "Effect": "Deny",
              "Action": PROTECTION["containment"]["deny_actions"], "Resource": "*"}]
    if allowed_ips:
        stmts.append({"Sid": "KeyGuardDenyUnknownOrigin", "Effect": "Deny", "Action": "*", "Resource": "*",
                      "Condition": {"NotIpAddress": {"aws:SourceIp": allowed_ips},
                                    "Bool": {"aws:ViaAWSService": "false"}}})
    return {"Version": "2012-10-17", "Statement": stmts}


def critical_app(user):
    return inventory.critical_app(user)


def current_dry_run():
    """Mode choisi dans la console (Simulation / Automatique), sinon settings.yaml."""
    m = storage.get_setting("mode")
    return SETTINGS["response"]["dry_run"] if m is None else (m == "simulation")


def protected(user, key=None):
    return user in PROTECTION["protected_users"] or inventory.is_tool(user) or (key and key in PROTECTION["protected_keys"])


class Responder:
    def __init__(self, iam_client=None, dry_run=None):
        self._dry_run = dry_run      # None = suivre le mode choisi dans la console, relu à chaque réponse
        # Rôle dédié à la réponse, distinct du rôle de lecture (identifiants temporaires)
        if iam_client is None:
            from src import aws_session
            iam_client = aws_session.client("respond", "iam")
        self.iam = iam_client
        self.cb = PROTECTION["circuit_breaker"]

    @property
    def dry_run(self):
        return current_dry_run() if self._dry_run is None else self._dry_run

    def handle(self, verdict, alert_id, new_key_user=None):
        policy = PROTECTION["response"].get(verdict["level"], "log")
        if policy == "alert":
            print(f"  [ALERTE] #{alert_id} {verdict['level']} {verdict['username']} : à examiner par un analyste")
        if policy != "revoke":
            return None
        return self.revoke(verdict, alert_id, new_key_user)

    def _skip(self, alert_id, user, reason):
        print(f"  [-] Réponse ignorée pour {user} : {reason}")
        storage.log_action(alert_id, user, "SKIPPED", reason)
        return False

    def _checks(self, verdict, alert_id):
        user = verdict["username"]
        if verdict.get("user_type") != "IAMUser":
            return self._skip(alert_id, user, f"identité de type {verdict.get('user_type')} (seuls les utilisateurs IAM sont gérés)")
        if protected(user, verdict.get("access_key")):
            return self._skip(alert_id, user, "identité protégée (outil KeyGuard)")
        if storage.is_quarantined(user):
            # Déjà traité : nouvelle alerte journalisée, pas de nouvelle action (ne compte pas pour le disjoncteur)
            return self._skip(alert_id, user, f"réponse déjà en cours ({storage.response_state(user)})")
        if storage.revocations_since(self.cb["window_minutes"]) >= self.cb["max_revocations"]:
            print("  [!!] DISJONCTEUR : trop de réponses récentes, passage en alerte humaine")
            return self._skip(alert_id, user, "disjoncteur déclenché")
        return True

    def _snapshot(self, users):
        out = {}
        for u in users:
            keys = self.iam.list_access_keys(UserName=u)["AccessKeyMetadata"]
            out[u] = [{"id": k["AccessKeyId"], "status": k["Status"],
                       "created": k["CreateDate"].strftime("%Y-%m-%dT%H:%M:%SZ")} for k in keys]
        return out

    def revoke(self, verdict, alert_id, new_key_user=None, mode=None):
        """mode=None : choix automatique (confinement pour une application critique, révocation sinon).
        mode="revoke" ou "contain" : décision explicite de l'analyste (console)."""
        user = verdict["username"]
        if not self._checks(verdict, alert_id):
            return False
        app = critical_app(user)
        mode = mode or (app.get("mode", "contain") if app else "revoke")
        if mode == "contain":
            return self.contain(verdict, alert_id, app or {})

        targets = [user] + ([new_key_user] if new_key_user and new_key_user != user
                            and not protected(new_key_user) else [])
        report = {"event_time": verdict["event_time"], "users": {}}
        try:
            report["users"] = self._snapshot(targets)
            for u, before in report["users"].items():
                if self.dry_run:
                    print(f"  [DRY-RUN] {u} : désactiverait {[k['id'] for k in before if k['status'] == 'Active']} + {POLICY_NAME}")
                    continue
                for k in before:
                    if k["status"] == "Active":
                        self.iam.update_access_key(UserName=u, AccessKeyId=k["id"], Status="Inactive")
                self.iam.put_user_policy(UserName=u, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(DENY_ALL))
                print(f"  [+] {u} : {sum(k['status'] == 'Active' for k in before)} clé(s) désactivée(s) + {POLICY_NAME}")
            storage.log_action(alert_id, user, "DRY_RUN" if self.dry_run else "REVOKED", "SUCCESS", report)
            return True
        except Exception as e:
            print(f"  [!] Échec de la révocation : {e}")
            storage.log_action(alert_id, user, "REVOKED", f"FAILED: {e}", report)
            return False

    def contain(self, verdict, alert_id, app):
        user = verdict["username"]
        ips = app.get("allowed_ips") or []
        report = {"event_time": verdict["event_time"], "users": {}, "allowed_ips": ips,
                  "application": app.get("application"), "runbook": app.get("runbook")}
        try:
            report["users"] = self._snapshot([user])
            if self.dry_run:
                print(f"  [DRY-RUN] {user} : confinerait la clé ({CONTAIN_POLICY}, IP autorisées {ips})")
            else:
                self.iam.put_user_policy(UserName=user, PolicyName=CONTAIN_POLICY,
                                         PolicyDocument=json.dumps(containment_policy(ips)))
                print(f"  [+] {user} : application critique CONFINÉE ({CONTAIN_POLICY}), clé laissée active")
            storage.log_action(alert_id, user, "DRY_RUN" if self.dry_run else "CONTAINED", "SUCCESS", report)
            return True
        except Exception as e:
            print(f"  [!] Échec du confinement : {e}")
            storage.log_action(alert_id, user, "CONTAINED", f"FAILED: {e}", report)
            return False

    def confirm(self, user):
        """Compromission confirmée par un humain : suppression DÉFINITIVE des clés relevées lors de la réponse,
        y compris celle créée par l'attaquant. La quarantaine reste en place jusqu'à ce qu'un administrateur
        émette une nouvelle clé. Irréversible : jamais appelé automatiquement."""
        alert_id, details = storage.last_revocation_of(user)
        if storage.response_state(user) not in ("REVOKED", "CONTAINED") or not details:
            return False, "Aucune réponse en cours à confirmer pour cet utilisateur."
        deleted = []
        try:
            for u in details["users"]:
                for k in self.iam.list_access_keys(UserName=u)["AccessKeyMetadata"]:
                    if self.dry_run:
                        deleted.append(f"{k['AccessKeyId']} (simulation)")
                        continue
                    self.iam.delete_access_key(UserName=u, AccessKeyId=k["AccessKeyId"])
                    deleted.append(k["AccessKeyId"])
                if details.get("mode") == "CONTAINED" and not self.dry_run:
                    # l'application n'a plus de clé : on remplace le confinement par la quarantaine complète
                    self.iam.put_user_policy(UserName=u, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(DENY_ALL))
            storage.log_action(alert_id, user, "DRY_RUN" if self.dry_run else "CONFIRMED", "SUCCESS",
                               {"deleted": deleted, "previous": details.get("mode")})
            return True, f"Compromission confirmée : clé(s) supprimée(s) {', '.join(deleted) or 'aucune'}."
        except Exception as e:
            storage.log_action(alert_id, user, "CONFIRMED", f"FAILED: {e}", {"deleted": deleted})
            return False, f"Échec de la suppression : {e}"
