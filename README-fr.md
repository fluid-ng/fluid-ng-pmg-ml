# fluid-ng-pmg-ml

[English](README.md) | Français

Un module pour Proxmox Mail Gateway (PMG) : un mini-modèle antispam sur CPU. Il ajoute de 0 à 1,9 point au score SpamAssassin, sans jamais le remplacer : la règle de PMG agit dès 3 points, le
modèle ne classe donc jamais un message à lui seul.

- **Modèle** : mots hachés (régression logistique TF-IDF), puis LightGBM sur 56 variables de structure (liens trompeurs, Reply-To, texte caché, pièces jointes…). Même principe que [SpamML](https://github.com/coworkinc/spamml), code indépendant.
- **Coût mesuré** (2 cœurs, corpus SpamAssassin) : 2 ms par mail en médiane, 5 ms au 95e centile, environ 25 ms client compris, 175 Mo de RAM.
- **Vie privée** : le modèle ne contient que des poids hachés. Le démon n'a pas accès au réseau.

Projet indépendant de Fluid-NG, ni édité ni soutenu par Proxmox Server Solutions GmbH. « Proxmox » est une marque de
son propriétaire. Le module Python s'appelle `pmgml`.

## 1. Installer, sur la machine d'entraînement

```bash
apt install python3-venv libgomp1 p7zip-full bzip2 curl
python3 -m venv venv && . venv/bin/activate
pip install --require-hashes -r requirements-train.txt
```

Pas besoin de GPU. N'entraîne pas sur la passerelle elle-même.

## 2. Constituer le corpus

### Tes mails (indispensables)

```bash
python -m pmgml import /chemin/spams-verifies --label spam --source quarantaine --own
python -m pmgml import /chemin/Maildir        --label ham  --source boites      --own
```

Accepte un dossier de `.eml`, un Maildir, un mbox ou un fichier seul. La quarantaine PMG se trouve dans `/var/spool/pmg/spam/` sur chaque nœud.

Règles qui décident du résultat :

- **Vérifie la quarantaine.** Sans tri, le modèle recopie les erreurs de SpamAssassin.
- **Ajoute les spams passés au travers.** Ce sont eux qui apportent du neuf.
- **Varie le ham** : factures, notifications, newsletters voulues, codes de connexion, échanges pros.
- **N'importe pas les dossiers « Envoyés ».**
- **Même période** pour le spam et le ham, sinon le modèle apprend l'année.
- **Sujet modifié** : le préfixe `SPAM:` de PMG est retiré tout seul. Si tu en utilises un autre, adapte `RE_TAGSUBJ` dans `pmgml/mail.py`.

Volume : 500 de chaque au minimum, 5 000 à 10 000 visés. Il faut environ 15 000 hams pour en garder 2 000 à 3 000 au réglage des seuils ; en dessous, le taux de 0,1 % est approximatif.

### Corpus publics (en renfort)

```bash
./fetch-corpus.sh corpus
python -m pmgml import corpus/untroubled --label spam --source untroubled
python -m pmgml import corpus/sa/20030228_easy_ham   --label ham  --source sa
python -m pmgml import corpus/sa/20030228_easy_ham_2 --label ham  --source sa
python -m pmgml import corpus/sa/20030228_hard_ham   --label ham  --source sa
python -m pmgml import corpus/sa/20030228_spam       --label spam --source sa
python -m pmgml import corpus/sa/20050311_spam_2     --label spam --source sa
python -m pmgml stats
```

| Source | Conditions |
| --- | --- |
| untroubled.org (Bruce Guenter) | sans restriction, attribution demandée |
| SpamAssassin public corpus | corpus public |

Retirés en 0.4.0, les trois CSV du lot Zenodo 8339691 (CEAS_08, Nazario, TREC_07). Le lot les publie sous CC BY 4.0,
mais la licence des corpus d'origine n'a pas pu être lue : le NIST écrit que les corpus TREC 2006 et 2007 ne sont plus
distribués à cause de données personnelles, et les accords TREC limitent l'usage à la recherche, sans redistribution ;
pour CEAS 2008, aucune licence trouvée ; le site d'origine de Nazario ne répondait pas. La commande `import-csv` reste
pour un fichier dont tu connais les droits.

`phishing_pot` est volontairement absent : sa licence CC BY-NC exclut l'usage commercial.

Tes mails pèsent 5 fois plus que les mails publics. Un CSV importé n'alimente que le modèle de mots, car il n'a pas de structure MIME.

## 3. Entraîner

```bash
python -m pmgml train --out model
cat model/rapport.md
```

- **Découpage temporel** : 65 % des mails pour apprendre, les 15 % suivants pour régler les seuils, les 20 % les plus récents pour tester.
- **Campagnes déjà vues** écartées du test, pour ne pas gonfler le résultat.
- **`audit.csv`** liste les étiquettes douteuses. À traiter, puis réentraîner :

```bash
python -m pmgml show 37272e68b5f35879
python -m pmgml relabel 37272e68b5f35879 spam   # ou ham, ou drop
```

Pour l'activer, regarde la ligne « 1,9 » du rapport, colonne « borne haute 95 % ».

| Score | Signification |
| --- | --- |
| 0 | rien à signaler, SpamAssassin décide seul |
| 1 à 1,9 | entre 1 % et 0,1 % de faux positifs visés |
| 1,9 | au-delà du seuil de 0,1 % |

## 4. Déployer sur PMG

À faire sur **chaque nœud** du cluster, avant d'activer l'option.

```bash
apt install python3-venv libgomp1
mkdir -p /opt/fluid-ng-pmg-ml && cp -r pmgml model requirements-run.txt /opt/fluid-ng-pmg-ml/
python3 -m venv /opt/fluid-ng-pmg-ml/venv
/opt/fluid-ng-pmg-ml/venv/bin/pip install --require-hashes -r /opt/fluid-ng-pmg-ml/requirements-run.txt
install -m 755 deploy/fluid-ng-pmg-ml-check /usr/local/bin/fluid-ng-pmg-ml-check
install -m 644 deploy/fluid-ng-pmg-ml.service /etc/systemd/system/
echo 'mode=shadow' > /etc/fluid-ng-pmg-ml.conf
systemctl daemon-reload && systemctl enable --now fluid-ng-pmg-ml
/usr/local/bin/fluid-ng-pmg-ml-check v1 /chemin/test.eml    # doit afficher v1 puis OK
```

Dans `/etc/pmg/pmg.conf`, section `admin` :

```
section: admin
	custom_check 1
	custom_check_path /usr/local/bin/fluid-ng-pmg-ml-check
```

Puis `systemctl restart pmg-smtp-filter`.

### Observer, puis activer

En mode `shadow`, le script note tout et n'influence rien :

```bash
journalctl -t fluid-ng-pmg-ml -f
```

Après une à deux semaines sans mauvaise surprise, écris `mode=active` dans `/etc/fluid-ng-pmg-ml.conf`. Effet immédiat, sans redémarrage. Retour arrière : `mode=shadow`.

### Nouveau modèle

Voir la section 5. À la main : copie le dossier vers `/opt/fluid-ng-pmg-ml/model`, puis `systemctl reload fluid-ng-pmg-ml`. Un modèle illisible est refusé et l'ancien reste en service.

## 5. Signalements des utilisateurs (Zimbra)

PMG reste le seul antispam. Zimbra ne sert que de capteur : à chaque clic « spam » ou « non spam », il envoie une copie du mail à un compte dédié. D'après son code (`SpamHandler.java`), cela dépend seulement des deux adresses ci-dessous, pas de l'antispam de Zimbra, qui reste coupé.

**Un clic n'entraîne jamais rien directement.**

### Régler Zimbra

**D'abord, arrêter la tâche de nuit de Zimbra.** Sa crontab lance `zmtrainsa` chaque soir : il entraîne l'antispam de Zimbra
avec les deux comptes de signalement, puis `zmtrainsa --cleanup` **les vide**, avant que `collect` les ait lus. Sur chaque
serveur MTA, en tant qu'utilisateur `zimbra` :

```bash
zmlocalconfig -e zmtrainsa_cleanup_host=false    # plus de vidage
crontab -e                                       # commenter les deux lignes zmtrainsa
```

Après chaque mise à jour de Zimbra, vérifie les deux : `zmlocalconfig zmtrainsa_cleanup_host` et `crontab -l | grep zmtrainsa`.

Ensuite, en tant qu'utilisateur `zimbra` :

```bash
SECRET="pmgml-$(openssl rand -hex 8)"; echo "$SECRET"
zmprov ca signal-spam@exemple.fr 'MOT_DE_PASSE_1' zimbraHideInGal TRUE
zmprov ca signal-ham@exemple.fr  'MOT_DE_PASSE_2' zimbraHideInGal TRUE
# noter les valeurs actuelles avant de les changer
zmprov gacf | grep -E 'zimbraSpamIs(Not)?SpamAccount|zimbraSpamTrainingSubjectPrefix'
zmprov mcf zimbraSpamIsSpamAccount signal-spam@exemple.fr \
           zimbraSpamIsNotSpamAccount signal-ham@exemple.fr \
           zimbraSpamTrainingSubjectPrefix "$SECRET"
```

- Le préfixe est un **secret** : sans lui, n'importe qui pourrait écrire à ces comptes et empoisonner l'apprentissage.
- Vérifie avec un clic « spam » : `Sent SpamReport` doit apparaître dans `mailbox.log`.
- Demande aux utilisateurs de signaler **message par message**.

### Relever et trier

```bash
install -m 600 deploy/fluid-ng-pmg-ml-collect.ini /etc/fluid-ng-pmg-ml-collect.ini   # puis le remplir
python -m pmgml collect
python -m pmgml triage
python -m pmgml review
```

| Situation d'une campagne | Effet |
| --- | --- |
| Spam : 3 personnes dans 2 domaines | apprise |
| Spam ou ham : 1 utilisateur fiable, seul | à revoir, en tête de liste ; jamais appris seul |
| Ham : 3 personnes dans 2 domaines | apprise, avec un poids plus faible |
| Newsletter ou liste signalée en spam | à revoir, jamais automatique |
| Avis opposés | à revoir |
| Un seul « non spam » | à revoir : faux positif possible |
| Moins que le quorum | attend 30 jours, puis expire |

**Fiable** : au moins 80 % d'avis confirmés, en borne basse statistique. Il faut donc environ 16 avis tranchés sans erreur. Seuls comptent ceux confirmés par toi ou par quorum. `python -m pmgml trust` affiche le classement.

Un avis fiable ne décide rien. Sur un petit site d'un seul domaine, où le quorum n'arrivera jamais, la voie normale est
`review` ; on peut aussi mettre `RELIABLE_ALONE = True` dans `pmgml/reports.py`, en sachant qu'un seul compte détourné
suffit alors à faire apprendre.

Si tous tes utilisateurs sont dans un seul domaine, passe `QUORUM_DOMAINS` à 1 dans `pmgml/reports.py`.

Les noms de ceux qui ont voté sont effacés 90 jours après, une fois le dossier tranché (`VOTE_DAYS`). La fiabilité se
juge donc sur les avis des 90 derniers jours.

### Hams de référence

```bash
python -m pmgml reference /chemin/hams-verifies
```

Au moins 200, 1 000 conseillés, vérifiés à la main et variés : factures, codes de connexion, newsletters voulues, clients. Ils ne sont **jamais appris**.

### Mettre en service

`promote` refuse un modèle qui touche plus de hams de référence que l'actuel. Tolérance : 0,1 % au seuil fort (1,9) et 1 % au seuil faible (1). En cas de refus, rien ne change.

```bash
python -m pmgml train --days 90 --out model.new
python -m pmgml promote --new model.new --current model
python -m pmgml promote --rollback        # revenir au précédent
```

### Automatiser

```cron
30 2 * * *  /opt/fluid-ng-pmg-ml/deploy/cycle.sh nuit
0  4 * * 0  NODES="fluid-ng-pmg-ml-push@pmg1 fluid-ng-pmg-ml-push@pmg2" /opt/fluid-ng-pmg-ml/deploy/cycle.sh semaine
```

Le cycle hebdomadaire purge aussi tes mails de plus de 90 jours, sauf les hams de référence. Il suppose le dépôt complet et son `venv` dans `/opt/fluid-ng-pmg-ml` sur la machine d'entraînement.

La machine d'entraînement lit du courrier hostile : elle n'a **pas root** sur les passerelles. Sur chaque nœud :

```bash
useradd --system --create-home --shell /bin/sh fluid-ng-pmg-ml-push
install -d -o fluid-ng-pmg-ml-push -m 755 /opt/fluid-ng-pmg-ml/model
install -m 755 deploy/fluid-ng-pmg-ml-receive /usr/local/bin/
install -m 644 deploy/fluid-ng-pmg-ml-reload.path deploy/fluid-ng-pmg-ml-reload.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now fluid-ng-pmg-ml-reload.path
```

Puis, dans le `authorized_keys` de `fluid-ng-pmg-ml-push`, une seule ligne, la clé publique de la machine d'entraînement :

```
restrict,command="/usr/local/bin/fluid-ng-pmg-ml-receive" ssh-ed25519 AAAA... fluid-ng-pmg-ml
```

## 6. Comparer avec Rspamd

Voir [observe/README.md](observe/README.md) : Rspamd note une copie du trafic, PMG continue de décider seul.

## Comportement avec PMG

Vérifié dans le code de `pmg-api` (branche master, décembre 2026) :

- Le score est **additionné** à celui de SpamAssassin.
- La règle de quarantaine d'origine agit **dès 3 points**. D'où le plafond de 1,9, appliqué par le démon et de nouveau par le script.
- SpamAssassin n'est lancé que si le total avant lui est inférieur à 5 ; une détection heuristique ClamAV compte aussi dans ce total.
- Il n'existe **qu'un seul** emplacement de contrôle personnalisé. Le script fourni gère à la fois `fluid-ng-pmg-ml` et la copie pour l'observation.
- Le script s'exécute aussi sur les mails sortants.

Si le démon est arrêté, trop lent (3 s) ou en erreur, le script répond `OK` : le mail suit son cours normal.

## RGPD

- `corpus.db` contient des mails en clair, et le nom des utilisateurs qui signalent : fichier en mode 600, à garder sur un disque chiffré et hors sauvegardes longues.
- Purge de tes mails importés depuis plus de 90 jours : `python -m pmgml purge --days 90`. À mettre en cron.
- Pour les mails de clients, prévois la base légale et le contrat de sous-traitance avant de collecter.

## Limites

- Le modèle ne lit ni SPF, ni DKIM, ni listes noires, ni le contenu des images et des PDF. SpamAssassin reste nécessaire.
- Les en-têtes de liste et de réponse sont falsifiables. Un spammeur peut faire baisser son score, mais jamais sous 0.
- La collecte Zimbra a été testée avec des rapports simulés au format de `SpamHandler.java`, pas sur un serveur réel.

## Tests

```bash
pip install --require-hashes -r requirements-test.txt && python -m pytest tests
```

`test_hostile[mime]` borne un temps de calcul : il échoue sur un processeur ancien (1,3 s pour 0,7 s sur un Xeon de 2016).

Pas essayé : un vrai PMG, un vrai Zimbra, le playbook, `fluid-ng-pmg-ml-receive` et l'unité `.path` sous systemd.

## Licence

Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>. AGPL-3.0-or-later, texte dans `LICENSE`.
