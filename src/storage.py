"""Base SQLite : événements bruts (dédoublonnés), points de score, alertes, actions, état du collecteur."""
import json
import sqlite3
from contextlib import contextmanager

from src.config import SETTINGS

DB_PATH = SETTINGS["paths"]["db"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_events (
    event_id    TEXT PRIMARY KEY,          -- eventID CloudTrail : clé de dédoublonnage
    event_time  TEXT,
    source      TEXT,                      -- SQS / LOOKUP_IAM / S3
    received_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    processed   INTEGER DEFAULT 0,
    payload     TEXT
);
CREATE TABLE IF NOT EXISTS score_points (   -- couche 3 : points apportés par chaque événement
    access_key  TEXT,
    event_time  TEXT,
    points      REAL
);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    TEXT,
    event_time  TEXT,
    username    TEXT,
    access_key  TEXT,
    level       TEXT,
    score       REAL,
    why         TEXT,                      -- JSON : règles, combinaisons, signaux
    mitre       TEXT,
    details     TEXT,
    created_at  TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE IF NOT EXISTS actions (        -- journal d'audit de la réponse
    action_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id    INTEGER,
    username    TEXT,
    action      TEXT,                      -- REVOKED / RESTORED / SKIPPED / FAILED / DRY_RUN
    status      TEXT,
    details     TEXT,                      -- JSON : clés désactivées, etc.
    done_at     TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE IF NOT EXISTS signal_hits (     -- anti-bruit : quand un signal a rapporté des points pour une clé
    access_key  TEXT,
    signal      TEXT,
    event_time  TEXT
);
CREATE TABLE IF NOT EXISTS people (          -- inventaire : les personnes (saisies dans la console ou importées)
    iam_user    TEXT PRIMARY KEY,
    name        TEXT,
    role        TEXT,                      -- code de rôle métier (roles.yaml) : OPS, DEV, FIN...
    status      TEXT,                      -- ACTIVE / NOTICE / LEAVE / TERMINATED
    end_date    TEXT
);
CREATE TABLE IF NOT EXISTS applications (    -- inventaire : les applications (jamais de statut RH)
    iam_user    TEXT PRIMARY KEY,
    name        TEXT,
    description TEXT,
    owner       TEXT,
    role        TEXT DEFAULT 'APP',        -- profil d'actions attendu (roles.yaml)
    critical    INTEGER DEFAULT 1,         -- 1 = confinée au lieu d'être coupée
    allowed_ips TEXT,                      -- JSON : ["196.117.158.50/32"]
    runbook     TEXT
);
CREATE TABLE IF NOT EXISTS settings_kv (name TEXT PRIMARY KEY, value TEXT);   -- réglages modifiables dans la console
CREATE TABLE IF NOT EXISTS s3_files (key TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS state (name TEXT PRIMARY KEY, value TEXT);
"""


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with db() as c:
        c.executescript(SCHEMA)
        # Bases créées avant l'anti-bruit : on ajoute les colonnes manquantes sans rien perdre
        cols = {r[1] for r in c.execute("PRAGMA table_info(alerts)")}
        for name, ddl in (("signature", "TEXT"), ("occurrences", "INTEGER DEFAULT 1"), ("last_seen", "TEXT")):
            if name not in cols:
                c.execute(f"ALTER TABLE alerts ADD COLUMN {name} {ddl}")


# ---------- événements bruts ----------
def save_raw_event(record, source):
    """Insère un événement CloudTrail. Retourne False si déjà connu (doublon)."""
    event_id = record.get("eventID")
    if not event_id:
        return False
    with db() as c:
        cur = c.execute(
            "INSERT OR IGNORE INTO raw_events(event_id, event_time, source, payload) VALUES (?,?,?,?)",
            (event_id, record.get("eventTime"), source, json.dumps(record)),
        )
        return cur.rowcount == 1


def unprocessed_events():
    with db() as c:
        rows = c.execute(
            "SELECT event_id, payload FROM raw_events WHERE processed = 0 ORDER BY event_time"
        ).fetchall()
    return [(eid, json.loads(p)) for eid, p in rows]


def mark_processed(event_id):
    with db() as c:
        c.execute("UPDATE raw_events SET processed = 1 WHERE event_id = ?", (event_id,))


# ---------- score ----------
def add_points(access_key, event_time, points):
    with db() as c:
        c.execute("INSERT INTO score_points VALUES (?,?,?)", (access_key, event_time, points))


def recent_signals(access_key, event_time, minutes):
    """Signaux qui ont déjà rapporté des points à cette clé dans les `minutes` précédant event_time."""
    with db() as c:
        rows = c.execute(
            "SELECT DISTINCT signal FROM signal_hits WHERE access_key = ? "
            "AND event_time > strftime('%Y-%m-%dT%H:%M:%SZ', ?, ?) AND event_time <= ?",
            (access_key, event_time, f"-{int(minutes)} minutes", event_time)).fetchall()
    return {r[0] for r in rows}


def add_signal_hits(access_key, signals, event_time):
    with db() as c:
        c.executemany("INSERT INTO signal_hits VALUES (?,?,?)", [(access_key, s, event_time) for s in signals])


def points_of_key(access_key):
    with db() as c:
        return c.execute(
            "SELECT event_time, points FROM score_points WHERE access_key = ?", (access_key,)
        ).fetchall()


def reads_last_hour(access_key, event_time, read_actions):
    """Nombre de lectures de la clé dans l'heure qui précède event_time (événements déjà traités)."""
    with db() as c:
        rows = c.execute(
            "SELECT payload FROM raw_events WHERE processed = 1 "
            "AND event_time > strftime('%Y-%m-%dT%H:%M:%SZ', ?, '-1 hour') AND event_time <= ?",
            (event_time, event_time),
        ).fetchall()
    n = 0
    for (p,) in rows:
        r = json.loads(p)
        if r.get("userIdentity", {}).get("accessKeyId") == access_key and r.get("eventName") in read_actions:
            n += 1
    return n


# ---------- alertes et actions ----------
def save_alert(v):
    with db() as c:
        cur = c.execute(
            "INSERT INTO alerts(event_id, event_time, username, access_key, level, score, why, mitre, details,"
            " signature, occurrences, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,1,?)",
            (v["event_id"], v["event_time"], v["username"], v["access_key"], v["level"],
             v["score"], json.dumps(v["why"], ensure_ascii=False), ", ".join(v["mitre"]), v["details"],
             v.get("signature"), v["event_time"]),
        )
        return cur.lastrowid


def find_alert_group(access_key, signature, event_time, minutes):
    """Alerte identique (même clé, même signature) vue dans les `minutes` précédant event_time, sinon None."""
    if not access_key or not signature:
        return None
    with db() as c:
        row = c.execute(
            "SELECT alert_id FROM alerts WHERE access_key = ? AND signature = ? "
            "AND COALESCE(last_seen, event_time) > strftime('%Y-%m-%dT%H:%M:%SZ', ?, ?) "
            "ORDER BY alert_id DESC LIMIT 1",
            (access_key, signature, event_time, f"-{int(minutes)} minutes")).fetchone()
    return row[0] if row else None


def bump_alert(alert_id, event_time, score):
    """Ajoute une occurrence à une alerte regroupée (et garde le score le plus récent)."""
    with db() as c:
        c.execute("UPDATE alerts SET occurrences = COALESCE(occurrences, 1) + 1, last_seen = ?, score = ? "
                  "WHERE alert_id = ?", (event_time, score, alert_id))


def log_action(alert_id, username, action, status, details=None):
    with db() as c:
        c.execute(
            "INSERT INTO actions(alert_id, username, action, status, details) VALUES (?,?,?,?,?)",
            (alert_id, username, action, status, json.dumps(details or {})),
        )


def revocations_since(minutes):
    with db() as c:
        return c.execute(
            "SELECT COUNT(*) FROM actions WHERE action IN ('REVOKED','CONTAINED') AND status = 'SUCCESS' "
            "AND done_at > strftime('%Y-%m-%dT%H:%M:%SZ','now', ?)",
            (f"-{int(minutes)} minutes",),
        ).fetchone()[0]


def response_state(username):
    """État de réponse courant : None (aucune), REVOKED, CONTAINED, CONFIRMED (clés supprimées) ou RESTORED."""
    with db() as c:
        row = c.execute(
            "SELECT action FROM actions WHERE username = ? AND action IN ('REVOKED','CONTAINED','CONFIRMED','RESTORED') "
            "AND status = 'SUCCESS' ORDER BY action_id DESC LIMIT 1", (username,)).fetchone()
    return row[0] if row else None


def is_quarantined(username):
    """Vrai si l'utilisateur fait déjà l'objet d'une réponse en cours (révoqué, confiné ou confirmé)."""
    return response_state(username) in ("REVOKED", "CONTAINED", "CONFIRMED")


def last_revocation_of(username):
    """Dernière révocation réussie d'un utilisateur (automatique ou manuelle)."""
    with db() as c:
        row = c.execute(
            "SELECT alert_id, details, action FROM actions WHERE username = ? AND action IN ('REVOKED','CONTAINED') "
            "AND status = 'SUCCESS' ORDER BY action_id DESC LIMIT 1", (username,)).fetchone()
    if not row:
        return None, None
    details = json.loads(row[1])
    details["mode"] = row[2]
    return row[0], details


def get_revocation(alert_id):
    with db() as c:
        row = c.execute(
            "SELECT username, details FROM actions WHERE alert_id = ? AND action = 'REVOKED' AND status = 'SUCCESS'",
            (alert_id,),
        ).fetchone()
    return (row[0], json.loads(row[1])) if row else (None, None)


# ---------- état du collecteur ----------
def s3_file_seen(key):
    with db() as c:
        return c.execute("SELECT 1 FROM s3_files WHERE key = ?", (key,)).fetchone() is not None


def mark_s3_file(key):
    with db() as c:
        c.execute("INSERT OR IGNORE INTO s3_files VALUES (?)", (key,))


def get_state(name, default=None):
    with db() as c:
        row = c.execute("SELECT value FROM state WHERE name = ?", (name,)).fetchone()
    return row[0] if row else default


def set_state(name, value):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO state VALUES (?,?)", (name, value))


# ---------- réglages modifiables depuis la console ----------
def get_setting(name, default=None):
    with db() as c:
        row = c.execute("SELECT value FROM settings_kv WHERE name = ?", (name,)).fetchone()
    return json.loads(row[0]) if row else default


def set_setting(name, value):
    with db() as c:
        c.execute("INSERT OR REPLACE INTO settings_kv VALUES (?,?)", (name, json.dumps(value)))


def erase_collected_data():
    """Déconnexion avec effacement : supprime tout ce qui a été collecté sur le compte du client."""
    with db() as c:
        for table in ("raw_events", "score_points", "signal_hits", "alerts", "actions", "s3_files", "people", "applications"):
            c.execute(f"DELETE FROM {table}")
        c.execute("DELETE FROM state")
