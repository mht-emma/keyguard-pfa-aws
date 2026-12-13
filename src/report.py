"""Rapport HTML : chaque alerte avec son niveau, son score et POURQUOI elle a ce niveau."""
import html
import json
from datetime import datetime, timezone

from src.config import SETTINGS
from src.storage import db

COLORS = {"CRITIQUE": "#b91c1c", "ELEVE": "#ea580c", "MODERE": "#ca8a04", "FAIBLE": "#15803d"}


def generate():
    with db() as c:
        alerts = c.execute("SELECT alert_id, event_time, username, access_key, level, score, why, mitre, details, "
                           "COALESCE(occurrences, 1), COALESCE(last_seen, event_time) FROM alerts WHERE level != 'FAIBLE' ORDER BY alert_id DESC").fetchall()
        actions = {r[0]: (r[1], r[2]) for r in c.execute("SELECT alert_id, action, status FROM actions")}
    e = lambda x: html.escape(str(x if x is not None else ""))   # les champs viennent des logs : on échappe
    rows = []
    for a in alerts:
        why = "<br>".join(e(w) for w in json.loads(a[6]))
        act = actions.get(a[0])
        rows.append(
            f"<tr><td>#{a[0]}</td><td>{e(a[1])}</td><td>{e(a[2])}<br><small>{e(a[3])}</small></td>"
            f"<td><b style='color:{COLORS.get(a[4], '#000')}'>{e(a[4])}</b><br>score {e(a[5])}</td>"
            f"<td>{why}</td><td>{e(a[7])}</td><td>{e(a[8])}"
            + (f"<br><small>x{a[9]} occurrences, dernière {e(a[10])}</small>" if a[9] > 1 else "") + "</td>"
            f"<td>{e(act[0] + ' / ' + act[1]) if act else '-'}</td></tr>")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    page = f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>IAM KeyGuard - rapport</title>
<style>body{{font-family:Arial,sans-serif;margin:30px;color:#1e293b}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #cbd5e1;padding:8px;font-size:13px;vertical-align:top;text-align:left}}th{{background:#f1f5f9}}</style>
</head><body><h1>IAM KeyGuard - rapport d'alertes</h1><p>Généré le {now} - {len(alerts)} alerte(s) (niveau MODERE et plus)</p>
<table><tr><th>#</th><th>Heure</th><th>Utilisateur / clé</th><th>Niveau</th><th>Pourquoi ce niveau</th>
<th>MITRE ATT&amp;CK</th><th>Détails</th><th>Réponse</th></tr>{''.join(rows)}</table></body></html>"""
    with open(SETTINGS["paths"]["report"], "w", encoding="utf-8") as f:
        f.write(page)
    return SETTINGS["paths"]["report"]
