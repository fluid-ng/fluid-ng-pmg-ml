# Changelog

## 0.4.0 — 2026-12-28

### Modifié

- Le projet s'appelle **fluid-ng-pmg-ml** : services, comptes, dossiers et fichiers de réglage portent ce nom (le
  module Python reste `pmgml`). Aucun ancien chemin n'est repris.
- Licence AGPL-3.0-or-later.
- Le score va de 1 à 1,9 (au lieu de 0 à 4) : le modèle ne classe jamais un message à lui seul. Observateur au niveau 3.
- Apprendre demande trois personnes de deux domaines, pour « sain » comme pour « indésirable » ; une personne fiable
  seule ne décide plus (réglage `RELIABLE_ALONE`).
- Le modèle livré apprend sur tous les messages ; ses seuils viennent de tes messages sains.
- Noms des votants effacés après 90 jours.
- La machine d'entraînement n'a plus root sur les passerelles.
- Versions, sommes et clé de dépôt fixées.

### Corrigé

- Un rapport malformé n'arrête plus la relève ; une panne de la base ne marque rien lu.
- Une erreur apprise se corrige : un avis contraire rouvre le dossier.

### Retiré

- Les CSV Zenodo (licences d'origine non lues).

## 0.3.0 — 2026-12-25

### Ajouté

- `observe/` : Rspamd note une copie du trafic, relecture des désaccords à l'aveugle, rapport Markdown.
- `observe/rspamd-vm/` : playbook Ansible et configuration de la VM Rspamd + Redis + Unbound.
- `pmgml export` : corpus trié en `.eml`, pour entraîner le Bayes de Rspamd.
- Mode `off` dans `/etc/pmg-ml.conf`, pour observer sans installer `pmg-ml`.

### Modifié

- `pmg-custom-check` dépose une copie des mails si `/var/spool/pmg-observe` existe.

## 0.2.0 — 2026-12-25

### Ajouté

- `collect` : relève en IMAP des signalements « spam / non spam » de Zimbra, protégée par un préfixe secret.
- `triage` : quorum par campagne, fiabilité par utilisateur, newsletters jamais apprises automatiquement.
- `review` et `trust` : révision manuelle et classement des utilisateurs.
- `reference` et `promote` : contrôle sur des hams jamais appris, refus si les faux positifs augmentent, retour arrière.
- `train --days` : entraînement sur une fenêtre glissante.
- `deploy/cycle.sh` : cycles nuit et semaine.

### Modifié

- Le préfixe de sujet `SPAM:` ajouté par PMG est ignoré.
- `purge --days` supprime aussi les signalements en attente trop anciens.

## 0.1.0 — 2026-12-25

### Ajouté

- Import de `.eml`, Maildir, mbox et CSV Zenodo dans SQLite, avec dédoublonnage.
- Regroupement des variantes d'une même campagne (MinHash).
- Entraînement en deux étages, découpage temporel, rapport en Markdown et liste des étiquettes douteuses.
- Démon sur socket Unix, rechargeable à chaud.
- Script `pmg-custom-check` avec modes `shadow` et `active`, score plafonné à 4.
- Purge du corpus par durée ou par source.
- 22 tests, dont 12 entrées hostiles.

### Corrigé

- Expression régulière quadratique sur les adresses : un mail piégé occupait le démon 3 s.
