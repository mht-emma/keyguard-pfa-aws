"""Normalise un enregistrement CloudTrail en dictionnaire plat."""
"""Donc ici on recupere les données interessantes et on les mets sous forme de liste plus simple a manipuler que du json volumineux"""

def parse(rec):
    ui = rec.get("userIdentity", {}) or {}
    params = rec.get("requestParameters") or {}
    user_type = ui.get("type")
    if user_type == "IAMUser":
        username = ui.get("userName")
    else:  # rôle assumé, root, service AWS... : on garde la fin de l'ARN pour l'affichage
        username = (ui.get("arn") or "UNKNOWN").split("/")[-1]

    instance_type = params.get("instanceType")
    if not instance_type:  # RunInstances peut aussi passer par instancesSet
        items = (params.get("instancesSet") or {}).get("items") or []
        instance_type = items[0].get("instanceType") if items else None

    return {
        "event_id": rec.get("eventID"),
        "event_time": rec.get("eventTime"),
        "service": (rec.get("eventSource") or "").split(".")[0],   # "s3", "iam", "ec2"...
        "action": rec.get("eventName"),
        "region": rec.get("awsRegion"),
        "ip": rec.get("sourceIPAddress"),
        "user_agent": rec.get("userAgent"),
        "user_type": user_type,
        "username": username,
        "access_key": ui.get("accessKeyId"),
        "error": rec.get("errorCode"),
        "bucket": params.get("bucketName"),
        "instance_type": instance_type,
        "new_key_user": params.get("userName") if rec.get("eventName") == "CreateAccessKey" else None,
    }
