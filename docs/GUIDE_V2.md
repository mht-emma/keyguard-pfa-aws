# KeyGuard v2 : mise à jour et passage à la connexion par rôles

## 1. Installer la mise à jour

1. Arrêter `main.py` et `server.py` (Ctrl+C).
2. Mettre la base de côté : `ren data\keyguard.db keyguard_avant_v2.db`
3. Dézipper la mise à jour dans `iam-keyguard` (remplacer les fichiers).
4. Lancer les tests : `python -m tests.test_e2e` (33/33), `python -m tests.test_console` (24/24), `python -m tests.test_v2` (39/39).
5. Lancer `python server.py` : la nouvelle console s'ouvre. Tout marche encore avec les anciens profils (« Connexion par profils locaux »).

Au premier lancement, les personnes et les applications sont reprises de `employees.csv` et `critical_keys.yaml`. Ensuite, elles se modifient dans la console (Paramètres). L'application de facturation devient une **application** : elle n'a plus de statut RH.

## 2. Passer à la connexion par rôles (plus aucune clé KeyGuard dans le compte surveillé)

### 2.1 L'identité « plateforme » (côté éditeur)

Dans IAM, créer l'utilisateur `keyguard-platform`, sans accès console, avec la politique en ligne `infra/keyguard-platform-policy.json`. Elle n'autorise **qu'une seule chose** : ouvrir les rôles KeyGuard. Créer sa clé d'accès, puis :

```
aws configure --profile keyguard-platform
```

Dans `config/settings.yaml`, section `aws`, ajouter :

```yaml
  platform_profile: keyguard-platform
  editor_account_id: "733385856800"     # le compte éditeur (ici le même que le compte surveillé)
  # cfn_template_url: "https://..."     # facultatif : modèle en ligne -> bouton « Lancer dans AWS »
```

Cette clé seule ne permet ni de lire ni d'agir : il faut aussi le rôle et le code de connexion. Une fois l'application hébergée sur une machine AWS, ce profil est remplacé par le rôle de la machine.

### 2.2 Le client crée les rôles (CloudFormation)

1. Console KeyGuard → **Paramètres** : noter le **code de connexion** (`kg-…`) et cliquer sur **Télécharger le modèle CloudFormation**.
2. Console AWS → **CloudFormation** → **Créer une pile** → **Avec de nouvelles ressources** → **Charger un fichier de modèle** → choisir `keyguard-connexion.yaml`.
3. Nom de la pile : `KeyGuard-Connexion`. Paramètres :

| Paramètre | Valeur |
|---|---|
| EditeurAccountId | `733385856800` |
| ExternalId | le code affiché par la console (`kg-…`) |
| EditeurPrincipal | `arn:aws:iam::733385856800:user/keyguard-platform` |
| EventsQueueArn | `arn:aws:sqs:eu-north-1:733385856800:keyguard-events-queue` |
| TrailBucketName | le nom du bucket du trail |

4. Cocher « Je reconnais qu'AWS CloudFormation peut créer des ressources IAM », puis **Envoyer**.
5. Quand l'état est **CREATE_COMPLETE**, onglet **Sorties** : copier `ReadRoleArn` et `ResponderRoleArn`.

### 2.3 Vérifier dans KeyGuard

Paramètres → coller les deux ARN → **Vérifier**. Message attendu : « Compte 733385856800 connecté. N utilisateur(s) IAM et N clé(s) découvertes. »

Relancer `python main.py` : il affiche « Accès AWS : rôles temporaires (AssumeRole) ».

### 2.4 Retirer les anciennes clés

Quand tout marche : IAM → `keyguard-reader` et `keyguard-responder` → désactiver leurs clés d'accès. KeyGuard n'en a plus besoin.

## 3. Déconnecter un compte (le client arrête)

Paramètres → **Déconnecter le compte…** → retaper le numéro du compte (option : effacer toutes les données collectées).
KeyGuard n'utilise plus aucun accès et `main.py` s'arrête. Dernière étape, chez le client : CloudFormation → pile `KeyGuard-Connexion` → **Supprimer**. Les rôles disparaissent : même avec l'ancien code, plus personne ne peut entrer.

## 4. Responsabilités

| Qui | Fait quoi |
|---|---|
| Client | Crée et peut supprimer la pile ; fournit des données RH et une liste d'applications exactes ; décide de l'irréversible ; choisit le mode |
| KeyGuard | Collecte, détecte, explique ; répond de façon réversible dans les limites des protections ; n'utilise que des identifiants temporaires ; journalise tout |
| Ingénieurs (éditeur) | Écrivent le modèle au moindre privilège ; maintiennent règles, liste Tor, GeoIP ; protègent l'application et sa base ; ne demandent jamais de mot de passe ni de clé |
