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

    # Couche 3 : points de cet événement, ajoutés à l'historique de la clé.
    # Anti-bruit : un signal déjà compté pour cette clé dans la fenêtre ne rapporte plus rien
    # (500 appels nocturnes = une fois +10, pas +5000).
    signals = {f: w for f, w in RULES["weights"].items() if ev.get(f)}
    mult = RULES["hr_multiplier"].get(ev.get("hr_status"), 1.0)
    key = ev.get("access_key")
    already = storage.recent_signals(key, ev["event_time"], RULES.get("signal_dedup_minutes", 60)) if key else set()
    fresh = {k: w for k, w in signals.items() if k not in already}
    points = sum(fresh.values()) * mult
    if key and fresh:
        storage.add_signal_hits(key, fresh, ev["event_time"])
        storage.add_points(key, ev["event_time"], points)
    score = cumulative_score(key, ev["event_time"])
    level = max(level, LEVELS.index(level_from_score(score)))
    if signals:
        why.append("signaux : " + ", ".join(f"{k}(+{v})" if k in fresh else f"{k}(déjà compté)" for k, v in signals.items())
                   + (f" x{mult} (statut RH)" if mult != 1.0 and fresh else ""))
    if ev.get("off_profile"):
        mitre.append("T1078.004 Valid Accounts: Cloud Accounts")

    # Signature pour regrouper les alertes identiques : même action, même niveau, mêmes règles et signaux.
    # Une action différente (ex. RunInstances après GetObject) reste une alerte à part.
    reasons = sorted(w.split(" ")[0] for w in why if not w.startswith("signaux"))
    signature = "|".join([f"{ev['service']}:{ev['action']}", LEVELS[level], *reasons, *sorted(signals)])

    return {
        "signature": signature,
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
