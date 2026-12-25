"""Ajoute le contexte (IP, RH, rôle) et calcule les signaux booléens utilisés par le détecteur.
L'enrichisseur ne décide pas du risque : il pose des faits."""
import ipaddress
from datetime import datetime
from fnmatch import fnmatch

from src import inventory, storage
from src.config import ROLES, RULES, SETTINGS

PATHS = SETTINGS["paths"]


def _load_tor(path):
    try:
        with open(path, encoding="utf-8") as f:
            return {l.strip() for l in f if l.strip()}
    except FileNotFoundError:
        print(f"[!] {path} absent : la règle Tor ne pourra pas se déclencher")
        return set()


def _open_geo(path):
    try:
        import geoip2.database
        return geoip2.database.Reader(path)
    except Exception as e:   # module ou fichier absent : on continue, mais on le dit
        print(f"[!] Base GeoIP indisponible ({path}) : {e}")
        return None


class Enricher:
    def __init__(self):
        self.tor = _load_tor(PATHS["tor_nodes"])
        self.city = _open_geo(PATHS["geo_city"])
        self.asn = _open_geo(PATHS["geo_asn"])
        self.normal = ROLES["normal"]

    def _geo(self, ip):
        country, asn_org = None, None
        try:
            ipaddress.ip_address(ip)          # "AWS Internal", "s3.amazonaws.com"... ne sont pas des IP
        except (ValueError, TypeError):
            return None, None
        if self.city:
            try:
                country = self.city.city(ip).country.iso_code
            except Exception:
                pass
        if self.asn:
            try:
                asn_org = self.asn.asn(ip).autonomous_system_organization
            except Exception:
                pass
        return country, asn_org

    def enrich(self, ev):
        country, asn_org = self._geo(ev["ip"])
        # Personne (rôle + statut RH) ou application (rôle seul, jamais de statut RH)
        emp = inventory.profile_for(ev["username"]) if ev["user_type"] == "IAMUser" else None
        role = ROLES["roles"].get(emp["role"], {}) if emp else {}
        status = emp["status"] if emp else None

        # --- identité technique (outil KeyGuard) : profil d'actions attendu ---
        profile = RULES.get("technical_identities", {}).get(ev["username"]) if ev["user_type"] == "IAMUser" else None
        ev["technical"] = profile is not None
        ev["off_profile"] = profile is not None and f"{ev['service']}:{ev['action']}" not in profile
        expected_technical = profile is not None and not ev["off_profile"]

        # --- CloudShell : l'appel part d'une IP d'AWS (Stockholm), pas de celle de l'utilisateur ---
        ev["via_cloudshell"] = "cloudshell" in (ev.get("user_agent") or "").lower() or ev["service"] == "cloudshell"

        # --- signaux réseau ---
        ev["country"] = country
        ev["asn_org"] = asn_org
        ev["is_tor"] = ev["ip"] in self.tor
        ev["is_hosting"] = not ev["via_cloudshell"] and bool(asn_org) and \
            any(k in asn_org.lower() for k in RULES["hosting_asn_keywords"])
        ev["unusual_country"] = not ev["via_cloudshell"] and country is not None and country not in self.normal["countries"]

        # --- signaux temps (sans objet pour une machine qui fait son travail habituel) ---
        hour = datetime.strptime(ev["event_time"], "%Y-%m-%dT%H:%M:%SZ").hour
        h0, h1 = self.normal["hours_utc"]
        ev["unusual_time"] = not expected_technical and not (h0 <= hour < h1)

        # --- signaux RH ---
        ev["employee_known"] = emp is not None
        ev["hr_status"] = status
        ev["hr_role"] = emp["role"] if emp else None
        ev["departed"] = status == "TERMINATED"
        ev["hr_risky"] = status in ("NOTICE", "LEAVE")

        # --- écart au rôle (seulement pour les employés connus) ---
        out = False
        if emp:
            if ev["service"] not in role.get("services", []):
                out = True
            if ev["bucket"] and not any(fnmatch(ev["bucket"], p) for p in role.get("buckets", [])):
                out = True
            if ev["instance_type"] and ev["instance_type"] not in role.get("instance_types", []):
                out = True
        ev["out_of_role"] = out

        # --- signaux sur l'action ---
        ev["sensitive_action"] = ev["action"] in RULES["sensitive_actions"]
        ev["cloudtrail_tamper"] = ev["action"] in RULES["cloudtrail_tamper_actions"]
        ev["bulk_read"] = bool(ev["access_key"]) and ev["action"] in RULES["read_actions"] and \
            storage.reads_last_hour(ev["access_key"], ev["event_time"], RULES["read_actions"]) >= self.normal["max_reads_per_hour"]
        return ev
