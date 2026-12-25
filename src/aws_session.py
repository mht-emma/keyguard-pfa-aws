"""Accès au compte AWS surveillé, SANS clé du client.
Le client crée deux rôles avec le modèle infra/keyguard-connexion.yaml (CloudFormation) ;
KeyGuard les « assume » (STS AssumeRole + code de connexion ExternalId) et reçoit des identifiants
temporaires d'une heure, renouvelés automatiquement avant leur expiration.

Trois situations :
  - connecté      : rôles vérifiés -> on les assume (mode recommandé)
  - non connecté  : ancien mode, profils keyguard-reader / keyguard-responder de ~/.aws/credentials (transition)
  - déconnecté    : le client a arrêté la surveillance -> aucun accès, la collecte s'arrête
L'identité de départ (celle qui assume les rôles) est le profil aws.platform_profile, ou la chaîne boto3 par défaut ;
une fois l'application hébergée, ce sera le rôle de la machine : plus aucune clé nulle part."""
import re
import secrets
from datetime import datetime, timezone

from src import storage
from src.config import SETTINGS

AWS = SETTINGS["aws"]
ROLE_ARN = re.compile(r"^arn:aws:iam::(\d{12}):role/[\w+=,.@/-]{1,128}$")
SESSION_NAME = "keyguard"


class NotConnected(RuntimeError):
    pass


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connection():
    """État de connexion, avec le code de connexion du client (créé au premier appel)."""
    c = storage.get_setting("connection") or {}
    if not c.get("external_id"):
        c = {"status": "not_connected", "external_id": "kg-" + secrets.token_hex(3)}
        storage.set_setting("connection", c)
    return c


def mode():
    c = connection()
    if c.get("status") == "connected":
        return "roles"
    if c.get("status") == "disconnected":
        return "disconnected"
    return "legacy" if AWS.get("reader_profile") else "none"


def _base_session():
    import boto3
    prof = AWS.get("platform_profile")
    return boto3.Session(profile_name=prof) if prof else boto3.Session()


def _assumed_session(role_arn, external_id, region):
    """Session boto3 dont les identifiants temporaires se renouvellent seuls avant l'expiration (1 h)."""
    import boto3
    from botocore.credentials import RefreshableCredentials
    from botocore.session import get_session
    sts = _base_session().client("sts", region_name=region)

    def refresh():
        cr = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION_NAME, ExternalId=external_id,
                             DurationSeconds=3600)["Credentials"]
        return {"access_key": cr["AccessKeyId"], "secret_key": cr["SecretAccessKey"],
                "token": cr["SessionToken"], "expiry_time": cr["Expiration"].isoformat()}

    bs = get_session()
    bs._credentials = RefreshableCredentials.create_from_metadata(metadata=refresh(), refresh_using=refresh,
                                                                  method="sts-assume-role")
    bs.set_config_variable("region", region)
    return boto3.Session(botocore_session=bs)


def session(kind="read", region=None):
    """kind = "read" (lecture) ou "respond" (réponse)."""
    import boto3
    region = region or AWS["region"]
    m = mode()
    if m == "disconnected":
        raise NotConnected("Compte déconnecté : KeyGuard n'a plus accès à AWS. Reconnectez-le dans Paramètres.")
    if m == "roles":
        c = connection()
        arn = c["read_role_arn"] if kind == "read" else c["responder_role_arn"]
        return _assumed_session(arn, c["external_id"], region)
    if m == "legacy":
        prof = AWS["reader_profile"] if kind == "read" else AWS.get("responder_profile")
        return boto3.Session(profile_name=prof, region_name=region)
    raise NotConnected("Aucun compte AWS connecté. Connectez-en un dans Paramètres.")


def client(kind, service, region=None):
    return session(kind, region).client(service, region_name=region or AWS["region"])


# ---------- connexion / déconnexion (console) ----------
def quick_create_link():
    """Lien qui ouvre CloudFormation dans la console du client, formulaire prérempli.
    Nécessite que le modèle soit en ligne (aws.cfn_template_url) ; sinon la console propose de le télécharger."""
    url = AWS.get("cfn_template_url")
    acct = AWS.get("editor_account_id") or AWS.get("account_id")
    if not url or not acct or not str(acct).isdigit():
        return None
    c = connection()
    region = AWS["region"]
    return (f"https://{region}.console.aws.amazon.com/cloudformation/home?region={region}#/stacks/quickcreate"
            f"?templateURL={url}&stackName=KeyGuard-Connexion&param_EditeurAccountId={acct}"
            f"&param_ExternalId={c['external_id']}")


def verify_and_connect(read_arn, responder_arn, sts=None, iam_factory=None):
    """Vérifie que les deux rôles s'ouvrent avec le code de connexion, puis enregistre la connexion.
    sts / iam_factory : injectables pour les tests. Retourne (ok, message)."""
    read_arn, responder_arn = str(read_arn or "").strip(), str(responder_arn or "").strip()
    m1, m2 = ROLE_ARN.match(read_arn), ROLE_ARN.match(responder_arn)
    if not m1 or not m2:
        return False, "Adresse de rôle invalide. Elle ressemble à arn:aws:iam::123456789012:role/KeyGuardReadRole."
    if m1.group(1) != m2.group(1):
        return False, "Les deux rôles doivent appartenir au même compte AWS."
    c = connection()
    try:
        sts = sts or _base_session().client("sts", region_name=AWS["region"])
        found = {}
        for label, arn in (("lecture", read_arn), ("réponse", responder_arn)):
            cr = sts.assume_role(RoleArn=arn, RoleSessionName=SESSION_NAME, ExternalId=c["external_id"],
                                 DurationSeconds=900)["Credentials"]
            found[label] = cr
        if iam_factory:
            iam = iam_factory(found["lecture"])
        else:
            import boto3
            cr = found["lecture"]
            iam = boto3.client("iam", aws_access_key_id=cr["AccessKeyId"], aws_secret_access_key=cr["SecretAccessKey"],
                               aws_session_token=cr["SessionToken"])
        users = iam.list_users().get("Users", [])
        n_keys = sum(len(iam.list_access_keys(UserName=u["UserName"]).get("AccessKeyMetadata", [])) for u in users[:200])
    except Exception as ex:
        msg = str(ex)
        if "AccessDenied" in msg or "not authorized" in msg:
            return False, ("Accès refusé. Vérifiez que la pile CloudFormation est bien créée avec ce code de connexion "
                           f"({c['external_id']}) et le bon numéro de compte éditeur.")
        return False, f"Vérification impossible : {msg[:200]}"
    c.update(status="connected", account_id=m1.group(1), read_role_arn=read_arn, responder_role_arn=responder_arn,
             connected_at=_now(), keys_found=n_keys, users_found=len(users))
    c.pop("disconnected_at", None)
    storage.set_setting("connection", c)
    return True, f"Compte {m1.group(1)} connecté. {len(users)} utilisateur(s) IAM et {n_keys} clé(s) d'accès découvertes."


def disconnect(erase=False):
    """Le client arrête la surveillance. KeyGuard n'utilise plus aucun accès ; le client supprime ensuite la pile
    CloudFormation pour retirer les rôles de son compte (KeyGuard n'a pas le droit de le faire, et c'est voulu)."""
    c = connection()
    account = c.get("account_id")
    if erase:
        storage.erase_collected_data()
        storage.set_state("inventory_seeded", "1")      # ne pas réimporter les anciens fichiers
    c = {"status": "disconnected", "external_id": "kg-" + secrets.token_hex(3),   # nouveau code : l'ancien ne sert plus
         "previous_account_id": account, "disconnected_at": _now(), "erased": bool(erase)}
    storage.set_setting("connection", c)
    return account
