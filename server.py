"""Console KeyGuard : interface locale pour superviser les clés et piloter la réponse.
  python server.py                -> http://127.0.0.1:8080  (IAM lu avec keyguard-reader, actions avec keyguard-responder)
  python server.py --no-aws       -> sans AWS : consultation des données déjà en base (rejeux), actions désactivées côté AWS
  python server.py --port 8090
Sécurité : écoute UNIQUEMENT sur 127.0.0.1, jeton aléatoire exigé sur chaque appel d'API, en-têtes Host et Origin vérifiés.
Les actions respectent dry_run (settings.yaml) et sont toutes journalisées dans la table actions."""
import argparse
import io
import json
import os
import secrets
import sqlite3
import webbrowser
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src import aws_session, inventory, storage
from src.config import SETTINGS
from src.dashboard import build_state, render_page

TOKEN = secrets.token_urlsafe(24)
CFG = {"aws": True, "port": 8080, "iam_client": None, "responder_iam": None,   # modifiable par les tests
       "sts": None, "iam_factory": None}
TEMPLATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "infra", "keyguard-connexion.yaml")


def _aws_blocked():
    """Message de refus si une action AWS n'est pas possible (hors ligne ou compte déconnecté), sinon None."""
    if aws_session.mode() == "disconnected":
        return "Le compte AWS est déconnecté : KeyGuard n'agit plus. Reconnectez-le dans Paramètres."
    if not CFG["aws"] and CFG["responder_iam"] is None:
        return "Mode --no-aws : les actions sur AWS sont désactivées. Relancez sans --no-aws pour agir."
    return None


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
    blocked = _aws_blocked()
    if blocked:
        return False, blocked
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
    blocked = _aws_blocked()
    if blocked:
        return False, blocked
    key = str(body.get("key", ""))
    if str(body.get("confirm", "")) != key:
        return False, "Confirmation refusée : l'identifiant de clé retapé ne correspond pas."
    user, _ = key_owner(key)
    if not user:
        return False, "Clé inconnue ou non rattachée à un utilisateur IAM."
    return Responder(iam_client=CFG["responder_iam"]).confirm(user)


def do_restore(body):
    import restore
    blocked = _aws_blocked()
    if blocked:
        return False, blocked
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
    if aws_session.mode() == "disconnected":
        return False, "Le compte AWS est déconnecté : la collecte est arrêtée."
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


def do_acknowledge(body):
    """« Ce n'était pas légitime : garder l'accès coupé » ou « Examiné » : décision humaine, journalisée."""
    user = str(body.get("user", ""))
    alert = body.get("alert")
    if not user or not isinstance(alert, int):
        return False, "Incident inconnu."
    storage.log_action(alert, user, "ACKNOWLEDGED", "SUCCESS", {"note": str(body.get("note", ""))[:200]})
    return True, "Décision enregistrée. L'incident est classé."


def do_mode(body):
    m = body.get("mode")
    if m not in ("simulation", "automatique"):
        return False, "Mode inconnu."
    storage.set_setting("mode", m)
    return True, ("Mode simulation : KeyGuard signale ce qu'il ferait, sans rien couper." if m == "simulation"
                  else "Mode automatique : KeyGuard coupe ou confine un accès dès qu'un incident critique est détecté.")


def _inv(fn, ok_msg):
    def run(body):
        try:
            return True, ok_msg.format(fn(body))
        except inventory.InvalidInput as e:
            return False, str(e)
    return run


def do_import(body):
    try:
        n, errors = inventory.import_people_csv(str(body.get("csv", ""))[:500_000])
    except inventory.InvalidInput as e:
        return False, str(e)
    return n > 0, f"{n} personne(s) importée(s)." + (" Erreurs : " + " ; ".join(errors) if errors else "")


def do_delete_identity(body):
    try:
        return inventory.delete_identity(body.get("user")), "Retiré de l'inventaire."
    except inventory.InvalidInput as e:
        return False, str(e)


def do_connect(body):
    if not CFG["aws"] and CFG["sts"] is None:
        return False, "Mode --no-aws : la connexion à AWS est désactivée. Relancez sans --no-aws."
    return aws_session.verify_and_connect(body.get("read_role_arn"), body.get("responder_role_arn"),
                                          sts=CFG["sts"], iam_factory=CFG["iam_factory"])


def do_disconnect(body):
    c = aws_session.connection()
    if c.get("status") != "connected":
        return False, "Aucun compte connecté."
    if str(body.get("confirm", "")).replace(" ", "") != c.get("account_id"):
        return False, "Confirmation refusée : retapez le numéro du compte (12 chiffres)."
    account = aws_session.disconnect(erase=bool(body.get("erase")))
    return True, (f"Compte {account} déconnecté : KeyGuard n'utilise plus aucun accès. "
                  "Dernière étape, dans votre console AWS : CloudFormation, pile KeyGuard-Connexion, Supprimer.")


ACTIONS = {"/api/revoke": do_revoke, "/api/contain": do_contain, "/api/confirm": do_confirm,
           "/api/restore": do_restore, "/api/scan": do_scan, "/api/acknowledge": do_acknowledge,
           "/api/mode": do_mode, "/api/people/save": _inv(inventory.upsert_person, "{} enregistré."),
           "/api/apps/save": _inv(inventory.upsert_application, "Application {} enregistrée."),
           "/api/people/import": do_import, "/api/identity/delete": do_delete_identity,
           "/api/connect": do_connect, "/api/disconnect": do_disconnect}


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
        if self.path == "/modele/keyguard-connexion.yaml":
            with open(TEMPLATE_FILE, encoding="utf-8") as f:
                data = f.read().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-yaml; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="keyguard-connexion.yaml"')
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return self.wfile.write(data)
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
            length = min(int(self.headers.get("Content-Length") or 0), 600_000)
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
