"""Verdict en 3 couches. Niveau final = le plus haut des trois.
  Couche 1 : règle critique (un signal suffit)            -> CRITIQUE
  Couche 2 : combinaison de signaux                       -> niveau de la combinaison
  Couche 3 : score cumulé par clé, avec demi-vie          -> FAIBLE / MODERE / ELEVE
"""
import math
from datetime import datetime

from src import storage
from src.config import RULES

LEVELS = ["FAIBLE", "MODERE", "ELEVE", "CRITIQUE"]
FMT = "%Y-%m-%dT%H:%M:%SZ"


def level_from_score(score):
    lv = "FAIBLE"
    for name in ("FAIBLE", "MODERE", "ELEVE"):
        if score >= RULES["levels"][name]:
            lv = name
    return lv


def cumulative_score(access_key, at_time):
    """Somme des points de la clé, chacun décru selon son âge par rapport à l'événement courant.
    On compare au temps de l'ÉVÉNEMENT (pas à l'heure actuelle) : rejouer un historique donne le même résultat."""
    if not access_key:
        return 0.0
    t_ref = datetime.strptime(at_time, FMT)
    lam = math.log(2) / (RULES["half_life_hours"] * 3600)
    total = 0.0
    for t, pts in storage.points_of_key(access_key):
        age = (t_ref - datetime.strptime(t, FMT)).total_seconds()
        if age >= 0:
            total += pts * math.exp(-lam * age)
    return min(100.0, total)


def evaluate(ev):
    why, mitre = [], []
    level = 0

    # Couche 1
    for rid, r in RULES["critical"].items():
        if ev.get(r["flag"]):
            level = 3
            why.append(f"{rid} (règle critique)")
            mitre.append(r["mitre"])

    # Couche 2
    for cid, c in RULES["combos"].items():
        if all(ev.get(f) for f in c["si"]):
            level = max(level, LEVELS.index(c["niveau"]))
            why.append(f"{cid} (combinaison : {' + '.join(c['si'])})")
            mitre.append(c["mitre"])

    # Couche 3 : points de cet événement, ajoutés à l'historique de la clé
    signals = {f: w for f, w in RULES["weights"].items() if ev.get(f)}
    mult = RULES["hr_multiplier"].get(ev.get("hr_status"), 1.0)
    points = sum(signals.values()) * mult
    if points and ev.get("access_key"):
        storage.add_points(ev["access_key"], ev["event_time"], points)
    score = cumulative_score(ev.get("access_key"), ev["event_time"])
    level = max(level, LEVELS.index(level_from_score(score)))
    if signals:
        why.append("signaux : " + ", ".join(f"{k}(+{v})" for k, v in signals.items())
                   + (f" x{mult} (statut RH)" if mult != 1.0 else ""))

    return {
        "event_id": ev["event_id"],
        "event_time": ev["event_time"],
        "username": ev["username"],
        "user_type": ev["user_type"],
        "access_key": ev["access_key"],
        "level": LEVELS[level],
        "score": round(score, 1),
        "why": why,
        "mitre": list(dict.fromkeys(mitre)),
        "details": f"{ev['action']} ({ev['service']}) depuis {ev['ip']} [{ev.get('country') or '?'}]"
                   + (f" bucket={ev['bucket']}" if ev.get("bucket") else "")
                   + (f" type={ev['instance_type']}" if ev.get("instance_type") else ""),
    }
