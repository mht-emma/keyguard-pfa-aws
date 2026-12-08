"""Chargement des fichiers de configuration (un seul endroit)."""
import csv
import yaml


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_employees(path="config/employees.csv"):
    """Retourne {iam_user: {role, status, end_date}}."""
    with open(path, encoding="utf-8") as f:
        return {row["iam_user"]: row for row in csv.DictReader(f)}


SETTINGS = load_yaml("config/settings.yaml")
RULES = load_yaml("config/rules.yaml")
ROLES = load_yaml("config/roles.yaml")
PROTECTION = load_yaml("config/critical_keys.yaml")
EMPLOYEES = load_employees()
