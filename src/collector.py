"""Collecte hybride, 3 chemins, tous dédoublonnés par eventID dans SQLite :
  1. SQS (eu-north-1)        : temps réel, alimenté par EventBridge
  2. LookupEvents (us-east-1): événements IAM, qui ne sont enregistrés qu'en us-east-1
  3. S3 (bucket du trail)    : fichiers de TOUTES les régions du trail multi-région (eu-north-1 + us-east-1)
"""
import gzip
import json
import time
from datetime import datetime, timedelta, timezone

from src import aws_session, storage
from src.config import SETTINGS

AWS = SETTINGS["aws"]
COL = SETTINGS["collector"]


def _utcnow():
    return datetime.now(timezone.utc)


class Collector:
    def __init__(self, session=None):
        # Rôle de lecture uniquement (aucun droit d'écriture sur IAM), identifiants temporaires
        self.session = session or aws_session.session("read")
        self.sqs = self.session.client("sqs", region_name=AWS["region"])
        self.s3 = self.session.client("s3", region_name=AWS["region"])
        self.ct_iam = self.session.client("cloudtrail", region_name=AWS["iam_events_region"])

    # ---------- 1. chemin rapide ----------
    def poll_sqs(self):
        resp = self.sqs.receive_message(QueueUrl=AWS["sqs_queue_url"], MaxNumberOfMessages=10, WaitTimeSeconds=5)
        new = 0
        for msg in resp.get("Messages", []):
            try:
                body = json.loads(msg["Body"])
                if body.get("detail-type", "").startswith("AWS API Call via CloudTrail") or "eventID" in body.get("detail", {}):
                    new += storage.save_raw_event(body["detail"], "SQS")
            except (ValueError, KeyError) as e:
                print(f"[!] message SQS illisible, ignoré : {e}")
            # Toujours supprimer : doublon, message hors sujet ou traité, il ne doit pas revenir en boucle
            self.sqs.delete_message(QueueUrl=AWS["sqs_queue_url"], ReceiptHandle=msg["ReceiptHandle"])
        return new

    # ---------- 2. événements IAM en us-east-1 ----------
    def poll_iam_lookup(self):
        """Lit l'Event history de us-east-1 (autorisé sur le compte même hors région du projet)."""
        last = storage.get_state("lookup_last")
        start = (datetime.fromisoformat(last) if last else _utcnow() - timedelta(hours=1)) \
            - timedelta(minutes=COL["lookup_overlap_min"])
        end = _utcnow()
        new = 0
        token = None
        while True:
            kw = dict(LookupAttributes=[{"AttributeKey": "EventSource", "AttributeValue": "iam.amazonaws.com"}],
                      StartTime=start, EndTime=end, MaxResults=50)
            if token:
                kw["NextToken"] = token
            resp = self.ct_iam.lookup_events(**kw)
            for e in resp.get("Events", []):
                new += storage.save_raw_event(json.loads(e["CloudTrailEvent"]), "LOOKUP_IAM")
            token = resp.get("NextToken")
            if not token:
                break
            time.sleep(0.6)   # LookupEvents est limité à 2 requêtes / seconde
        storage.set_state("lookup_last", end.isoformat())
        return new

    # ---------- 3. rattrapage S3 ----------
    def sync_s3(self, days=1):
        """Lit, pour chaque région du trail, les fichiers du jour (et des jours précédents) pas encore vus."""
        new = 0
        prefixes = [f"AWSLogs/{AWS['account_id']}/CloudTrail/{region}/{(_utcnow() - timedelta(days=d)):%Y/%m/%d}/"
                    for region in AWS.get("s3_regions", [AWS["region"]]) for d in range(days)]
        for prefix in prefixes:
            for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=AWS["s3_bucket"], Prefix=prefix):
                for obj in page.get("Contents", []):
                    key = obj["Key"]
                    if not key.endswith(".json.gz") or storage.s3_file_seen(key):
                        continue
                    raw = self.s3.get_object(Bucket=AWS["s3_bucket"], Key=key)["Body"].read()
                    for rec in json.loads(gzip.decompress(raw)).get("Records", []):
                        new += storage.save_raw_event(rec, "S3")
                    storage.mark_s3_file(key)
        return new
