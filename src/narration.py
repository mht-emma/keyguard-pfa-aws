"""Traduit les alertes techniques en phrases lisibles par n'importe qui.
Le vocabulaire technique (nom d'action AWS, règle, MITRE, score) reste disponible dans le « détail technique »."""
import re

# Action AWS -> ce qu'a fait la personne, en français courant
ACTIONS = {
    "GetObject": "a téléchargé un fichier", "HeadObject": "a consulté un fichier",
    "PutObject": "a déposé un fichier", "DeleteObject": "a supprimé un fichier",
    "ListObjects": "a listé le contenu d'un dossier de stockage", "ListObjectsV2": "a listé le contenu d'un dossier de stockage",
    "ListBuckets": "a listé les espaces de stockage", "PutBucketPolicy": "a modifié les droits d'un espace de stockage",
    "DeleteBucketPolicy": "a supprimé les droits d'un espace de stockage", "PutBucketAcl": "a modifié les droits d'un espace de stockage",
    "CreateAccessKey": "a créé une nouvelle clé d'accès", "DeleteAccessKey": "a supprimé une clé d'accès",
    "UpdateAccessKey": "a modifié une clé d'accès", "CreateUser": "a créé un nouvel utilisateur",
    "DeleteUser": "a supprimé un utilisateur", "CreateLoginProfile": "a créé un mot de passe de connexion",
    "UpdateLoginProfile": "a changé un mot de passe de connexion", "AttachUserPolicy": "a ajouté des droits à un utilisateur",
    "PutUserPolicy": "a ajouté des droits à un utilisateur", "AttachRolePolicy": "a ajouté des droits à un rôle",
    "PutRolePolicy": "a ajouté des droits à un rôle", "UpdateAssumeRolePolicy": "a changé qui peut utiliser un rôle",
    "ListUsers": "a listé les utilisateurs", "ListAccessKeys": "a listé des clés d'accès",
    "StopLogging": "a tenté d'arrêter la journalisation AWS", "DeleteTrail": "a tenté de supprimer la journalisation AWS",
    "PutEventSelectors": "a tenté de modifier ce que la journalisation enregistre", "UpdateTrail": "a modifié la journalisation AWS",
    "RunInstances": "a lancé une machine virtuelle", "TerminateInstances": "a détruit une machine virtuelle",
    "DescribeInstances": "a consulté la liste des machines virtuelles", "StopInstances": "a arrêté une machine virtuelle",
    "GetCallerIdentity": "a vérifié son identité AWS", "GetSessionToken": "a demandé un accès temporaire",
    "AssumeRole": "a pris un rôle", "ConsoleLogin": "s'est connecté à la console AWS",
    "LookupEvents": "a lu l'historique des journaux",
}
RULES = {
    "R01_TOR": "La demande est passée par le réseau Tor, utilisé pour cacher l'origine d'une connexion.",
    "R02_EX_EMPLOYE": "{name} a quitté l'entreprise{end}, mais sa clé est encore utilisée.",
    "R03_LOGS_COUPES": "Quelqu'un a tenté de couper ou de modifier la journalisation : c'est ce que fait un attaquant pour effacer ses traces.",
    "C1_PAYS_SENSIBLE": "Une action sensible a été faite depuis un pays inhabituel{country}.",
    "C2_RH_HORS_ROLE": "{name} est {status} et cette action sort de son rôle ({role}) : c'est le profil d'un départ qui emporte des données.",
}
SIGNALS = {
    "is_hosting": "La demande vient d'un serveur d'hébergement, pas d'un poste de travail.",
    "unusual_country": "La demande vient d'un pays inhabituel{country}.",
    "unusual_time": "L'action a eu lieu en dehors des heures habituelles.",
    "out_of_role": "L'action sort du rôle habituel de cette identité.",
    "sensitive_action": "C'est une action sensible (création de clé, changement de droits…).",
    "bulk_read": "Un nombre inhabituel de fichiers a été lu en peu de temps.",
    "off_profile": "Un outil KeyGuard a fait autre chose que sa mission : sa clé a peut-être été volée.",
}
STATUS_WORDS = {"NOTICE": "en préavis", "LEAVE": "en congé", "TERMINATED": "a quitté l'entreprise"}
FOLDER_WORDS = (("finance", "du service Finance"), ("dev", "de l'équipe Développement"), ("ops", "de l'Exploitation"))


def action_words(name):
    return ACTIONS.get(name or "", f"a utilisé l'action {name}" if name else "a utilisé AWS")


def _folder(bucket):
    for key, words in FOLDER_WORDS:
        if bucket and key in bucket:
            return words
    return f"de l'espace « {bucket} »" if bucket else ""


def parse_why(why):
    """['R01_TOR (règle critique)', 'signaux : unusual_country(+20), ...'] -> (règles, signaux)."""
    rules, sig = [], []
    for w in why or []:
        if w.startswith("signaux"):
            sig = re.findall(r"([a-z_]+)\(", w)
        else:
            m = re.match(r"([A-Z0-9_]+)", w)
            if m:
                rules.append(m.group(1))
    return rules, sig


def describe(alert, event, who):
    """alert : ligne d'alerte ; event : enregistrement CloudTrail (ou {}) ; who : {name, kind, role_label, status, end_date}.
    Retourne {title, reasons[]} en français courant."""
    name = who.get("name") or alert.get("user") or "Une identité"
    params = (event or {}).get("requestParameters") or {}
    act = (event or {}).get("eventName") or (alert.get("details") or "").split(" ")[0]
    bucket = params.get("bucketName")
    folder = _folder(bucket)
    denied = bool((event or {}).get("errorCode"))
    status = STATUS_WORDS.get(who.get("status")) if who.get("kind") == "personne" else None
    parts = {"personne": [who.get("role_label"), status], "application": ["application critique" if who.get("critical") else "application"],
             "outil": ["outil KeyGuard"]}.get(who.get("kind"), ["identité non répertoriée"])
    parts = [x for x in parts if x]
    lead = f"{name} ({', '.join(parts)})" if parts else name
    what = action_words(act)
    if folder and act in ("GetObject", "HeadObject", "PutObject", "DeleteObject", "ListObjects", "ListObjectsV2"):
        what += f" {folder}"
    title = f"{lead[:1].upper()}{lead[1:]} {what}" + (" (refusé par AWS)" if denied else "")
    country = f" ({(event or {}).get('_country')})" if (event or {}).get("_country") else ""
    rules, sig = parse_why(alert.get("why"))
    reasons = []
    for r in rules:
        if r in RULES:
            end = who.get("end_date") or ""
            end = f" le {end[8:10]}/{end[5:7]}/{end[:4]}" if len(end) == 10 else ""
            reasons.append(RULES[r].format(name=name, end=end,
                                           country=country, status=status or "dans une situation à risque",
                                           role=who.get("role_label") or "inconnu"))
    for s in sig:
        txt = SIGNALS.get(s)
        if txt and not (s in ("out_of_role", "unusual_country") and any(r.startswith("C") for r in rules)):
            reasons.append(txt.format(country=country))
    return {"title": title, "reasons": reasons or ["Plusieurs indices inhabituels se sont cumulés sur cette clé."]}


RESPONSE_WORDS = {
    "REVOKED": "Son accès a été coupé : clés désactivées et droits bloqués (quarantaine). Rien n'est supprimé.",
    "CONTAINED": "L'application a été confinée : elle continue depuis ses adresses autorisées, et elle est bloquée partout ailleurs.",
    "DRY_RUN": "Mode simulation : KeyGuard aurait coupé l'accès, mais n'a rien modifié.",
    "RESTORED": "L'accès a été rétabli après vérification.",
    "CONFIRMED": "La compromission a été confirmée : la clé a été supprimée définitivement.",
    "ACKNOWLEDGED": "Décision prise : l'accès reste coupé.",
}
