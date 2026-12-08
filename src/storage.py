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
            "INSERT INTO alerts(event_id, event_time, username, access_key, level, score, why, mitre, details)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (v["event_id"], v["event_time"], v["username"], v["access_key"], v["level"],
             v["score"], json.dumps(v["why"], ensure_ascii=False), ", ".join(v["mitre"]), v["details"]),
        )
        return cur.lastrowid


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
