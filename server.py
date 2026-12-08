"""Console KeyGuard : interface locale pour superviser les clés et piloter la réponse.
  python server.py                -> http://127.0.0.1:8080  (IAM lu avec keyguard-reader, actions avec keyguard-responder)
  python server.py --no-aws       -> sans AWS : consultation des données déjà en base (rejeux), actions désactivées côté AWS
  python server.py --port 8090
Sécurité : écoute UNIQUEMENT sur 127.0.0.1, jeton aléatoire exigé sur chaque appel d'API, en-têtes Host et Origin vérifiés.
Les actions respectent dry_run (settings.yaml) et sont toutes journalisées dans la table actions."""
import argparse
import io
import json
import secrets
import sqlite3
import webbrowser
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src import storage
from src.config import SETTINGS
from src.dashboard import build_state, render_page

TOKEN = secrets.token_urlsafe(24)
CFG = {"aws": True, "port": 8080, "iam_client": None, "responder_iam": None}   # modifiable par les tests


def key_owner(key):
    """Propriétaire et dernière activité d'une clé, d'après les événements en base."""
    with storage.db() as c:
        rows = c.execute("SELECT payload FROM raw_events ORDER BY event_time DESC").fetchall()
    for (p,) in rows:
        ui = json.loads(p).get("userIdentity") or {}
        if ui.get("accessKeyId") == key and ui.get("type") == "IAMUser":
            return ui.get("userName"), json.loads(p).get("eventTime")
    return None, None


def do_revoke(body, mode="revoke"):
    from src.responder import Responder
    if not CFG["aws"] and CFG["responder_iam"] is None:
        return False, "Mode --no-aws : les actions sur AWS sont désactivées. Relancez sans --no-aws pour agir."
    key = str(body.get("key", ""))
    user, last = key_owner(key)
    if not user:
        return False, "Clé inconnue ou non rattachée à un utilisateur IAM."
    out = io.StringIO()
    with redirect_stdout(out):
        r = Responder(iam_client=CFG["responder_iam"])
        ok = r.revoke({"username": user, "user_type": "IAMUser", "access_key": key,
                       "event_time": last, "level": "MANUEL"}, alert_id=None, mode=mode)
    lines = [l.strip() for l in out.getvalue().splitlines() if l.strip()]
    sim = " (simulation : rien n'a été modifié dans AWS)" if r.dry_run else ""
    what = "confinement" if mode == "contain" else "révocation"
    return ok, (f"{user} : {what} demandé{'e' if what == 'révocation' else ''}{sim}. " + " ".join(lines))[:400]


def do_contain(body):
    return do_revoke(body, mode="contain")


def do_confirm(body):
    """Suppression définitive : exige que l'identifiant de la clé soit retapé (double confirmation)."""
    from src.responder import Responder
    if not CFG["aws"] and CFG["responder_iam"] is None:
        return False, "Mode --no-aws : les actions sur AWS sont désactivées. Relancez sans --no-aws pour agir."
    key = str(body.get("key", ""))
    if str(body.get("confirm", "")) != key:
        return False, "Confirmation refusée : l'identifiant de clé retapé ne correspond pas."
    user, _ = key_owner(key)
    if not user:
        return False, "Clé inconnue ou non rattachée à un utilisateur IAM."
    return Responder(iam_client=CFG["responder_iam"]).confirm(user)


def do_restore(body):
    import restore
    if not CFG["aws"] and CFG["responder_iam"] is None:
        return False, "Mode --no-aws : les actions sur AWS sont désactivées. Relancez sans --no-aws pour agir."
    user = str(body.get("user", ""))
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            ok = restore.restore_user(user, iam=CFG["responder_iam"])
    except Exception as ex:
        return False, f"Échec de la restauration : {ex}"
    lines = [l.strip() for l in out.getvalue().splitlines() if l.strip()]
    return ok, (f"{user} : " + (" ".join(lines) or ("restauré." if ok else "rien à restaurer.")))[:400]


def do_scan(_body):
    if not CFG["aws"]:
        return False, "Mode --no-aws : la collecte AWS est désactivée."
    import main
    from src.collector import Collector
    from src.enricher import Enricher
    from src.responder import Responder
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            col = Collector()
            n = col.poll_sqs() + col.poll_iam_lookup() + col.sync_s3()
            alerts = main.process_pending(Enricher(), Responder())
    except Exception as ex:
        return False, f"Analyse interrompue : {ex}"
    return True, f"Analyse terminée : {n} nouvel(s) événement(s), {alerts} alerte(s)."


ACTIONS = {"/api/revoke": do_revoke, "/api/contain": do_contain, "/api/confirm": do_confirm,
           "/api/restore": do_restore, "/api/scan": do_scan}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _host_ok(self):
        allowed = {f"127.0.0.1:{CFG['port']}", f"localhost:{CFG['port']}"}
        origin = self.headers.get("Origin")
        return self.headers.get("Host") in allowed and (origin is None or origin.split("//")[-1] in allowed)

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def _state(self):
        return build_state(CFG["aws"], iam_client=CFG["iam_client"])

    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"ok": False, "message": "Hôte refusé"})
        if self.path in ("/", "/index.html"):
            return self._send(200, render_page(self._state(), live=True, token=TOKEN), "text/html; charset=utf-8")
        if self.path == "/api/state":
            if self.headers.get("X-KeyGuard-Token") != TOKEN:
                return self._json(403, {"ok": False, "message": "Jeton invalide"})
            return self._json(200, self._state())
        self._json(404, {"ok": False, "message": "Introuvable"})

    def do_POST(self):
        if not self._host_ok() or self.headers.get("X-KeyGuard-Token") != TOKEN:
            return self._json(403, {"ok": False, "message": "Requête refusée (hôte ou jeton invalide)"})
        fn = ACTIONS.get(self.path)
        if not fn:
            return self._json(404, {"ok": False, "message": "Introuvable"})
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 10_000)
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, json.JSONDecodeError):
            return self._json(400, {"ok": False, "message": "Corps JSON invalide"})
        try:
            ok, msg = fn(body)
        except (sqlite3.Error, Exception) as ex:
            ok, msg = False, f"Erreur : {ex}"
        self._json(200, {"ok": ok, "message": msg})


def make_server(port):
    CFG["port"] = port
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-aws", action="store_true", help="consulter la base sans interroger AWS")
    a = ap.parse_args()
    CFG["aws"] = not a.no_aws
    storage.init_db()
    srv = make_server(a.port)
    url = f"http://127.0.0.1:{a.port}/"
    print(f"[*] Console KeyGuard : {url}  (dry_run={SETTINGS['response']['dry_run']}, AWS={'oui' if CFG['aws'] else 'non'})")
    print("    Ctrl+C pour arrêter.")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Console arrêtée.")
