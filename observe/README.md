# Observation : Rspamd face à PMG, sans risque

Chaque mail entrant est noté par Rspamd **en plus** de PMG. Rien n'est modifié ni bloqué ; la copie prend environ 20 ms. On ne relit que les désaccords, et le rapport dit si Rspamd ferait mieux.

```
PMG ── fluid-ng-pmg-ml-check ──> /var/spool/fluid-ng-pmg-ml-observe ──> fluid-ng-pmg-ml-observe ──HTTPS──> VM Rspamd
 │      (copie, puis OK)                                    │
 └── journal : score PMG, expéditeur d'enveloppe ───────────┘
```

`fluid-ng-pmg-ml` n'est pas nécessaire. S'il tourne, il entre dans la comparaison.

**Attention : cet observateur note et garde les messages de tous les destinataires.** Il n'a pas de contrôle d'accord :
sur du courrier réel, seulement avec l'accord de chaque personne concernée.

## 1. La VM Rspamd

Debian 12 ou 13, 2 vCPU, 4 Go de RAM, 20 Go de disque, sur le même réseau privé que PMG.

```bash
cd observe/rspamd-vm
ansible-playbook -i "10.0.0.50," -u root playbook.yml \
  -e '{"pmg_nodes":["10.0.0.11","10.0.0.12"]}'
```

Le playbook installe Rspamd (dépôt officiel), Redis, Unbound et nginx. Rspamd n'écoute que sur la VM ; les nœuds PMG
l'atteignent en HTTPS sur le port 11343, fermé à tous les autres. Les messages ne passent jamais en clair sur le réseau :
l'observateur refuse un Rspamd distant sans HTTPS. Copie `fluid-ng-pmg-ml-rspamd-ca.pem`, rapporté par le playbook, sur
chaque nœud (réglage `ca`). Rspamd peut aussi tourner sur le nœud même (`rspamd = 127.0.0.1:11333`).

La configuration fournie ne laisse rien sortir : empreintes, listes DNS, SPF, DKIM, DMARC et vérifications de liens sont
coupés. Aucun port sortant n'est à ouvrir pour la note.

**Ce que l'observation mesure.** Chaque message est noté deux fois : profil complet (ce que ton Rspamd a d'allumé) et
profil réduit (sans ce que PMG regarde déjà). La note réduite, avec celle du petit modèle s'il tourne, donne le second
avis : la plus haute des deux, 1,9 au plus. Les messages que PMG laissait passer et que ce second avis pousse à son
niveau sont tous gardés 14 jours et tous à relire ; le rapport les compte avec leur marge, sans conclure.

Avec les réglages fournis, le profil complet est déjà presque le profil réduit : l'écart entre les deux n'apprend alors
rien, et Rspamd est mesuré sans SPF, DKIM, DMARC, listes ni empreintes.

**Le certificat** du trajet dure 365 jours. L'observateur avertit 30 jours avant dans son journal ; relancer le playbook le
refait, puis il faut recopier `fluid-ng-pmg-ml-rspamd-ca.pem` sur chaque nœud.

## 2. Chaque nœud PMG

Depuis la racine du projet, copié dans `/opt/fluid-ng-pmg-ml` :

```bash
useradd --system --home-dir /var/lib/fluid-ng-pmg-ml-observe --shell /usr/sbin/nologin fluid-ng-pmg-ml-observe
install -d -o fluid-ng-pmg-ml-observe -g fluid-ng-pmg-ml-observe -m 700 /var/spool/fluid-ng-pmg-ml-observe /var/lib/fluid-ng-pmg-ml-observe
install -m 644 observe/fluid-ng-pmg-ml-observe.ini /etc/fluid-ng-pmg-ml-observe.ini      # adresse de la VM, seuils, réseaux internes
install -m 644 observe/fluid-ng-pmg-ml-observe.service /etc/systemd/system/
install -m 755 deploy/fluid-ng-pmg-ml-check /usr/local/bin/fluid-ng-pmg-ml-check
[ -e /etc/fluid-ng-pmg-ml.conf ] || echo 'mode=off' > /etc/fluid-ng-pmg-ml.conf    # off : fluid-ng-pmg-ml pas installé
systemctl daemon-reload && systemctl enable --now fluid-ng-pmg-ml-observe
/usr/local/bin/fluid-ng-pmg-ml-check v1 /chemin/test.eml              # doit afficher v1 puis OK
```

Puis active `custom_check` dans `/etc/pmg/pmg.conf` (section 4 du README principal), **après** l'avoir fait sur tous les nœuds du cluster.

Règle `seuil_pmg` sur le score à partir duquel PMG agit chez toi.

## 3. Exploiter

```bash
cd /opt/fluid-ng-pmg-ml/observe
sudo -u fluid-ng-pmg-ml-observe python3 pmg_observe.py review -n 30
sudo -u fluid-ng-pmg-ml-observe python3 pmg_observe.py report > /tmp/observation.md
```

- **`review`** montre des désaccords au hasard, sans dire quel moteur a dit quoi, pour ne pas t'influencer.
- **`report`** donne le spam gagné ou perdu et les faux positifs créés ou évités. Vise 50 mails relus de chaque côté.
- Plusieurs nœuds : relis sur chacun, puis `report --db noeud1.db noeud2.db`.
- `export DOSSIER` sort les mails relus en `.eml`, à importer dans `fluid-ng-pmg-ml` avec `--own`.

## 4. Entraîner le Bayes de Rspamd

Sans lui, la comparaison est défavorable à Rspamd. Attends de l'avoir entraîné avant de conclure.

```bash
python -m pmgml export bayes --days 90          # corpus trié par fluid-ng-pmg-ml
# copier bayes/ sur la VM, puis sur la VM :
rspamc -h 127.0.0.1:11334 learn_spam bayes/spam
rspamc -h 127.0.0.1:11334 learn_ham  bayes/ham
```

- Il faut au moins 200 spams **et** 200 hams réellement appris. Prévois une marge : Rspamd saute les mails trop courts ou déjà bien classés (sur 253 spams d'essai, 242 appris).
- Pour vérifier : `redis-cli hmget RS learns_spam learns_ham`. En 3.8.1, `rspamc stat` affichait 0 alors que l'apprentissage fonctionnait.
- Supprime `bayes/` ensuite : ce sont des mails en clair.
- L'auto-apprentissage est coupé dans la configuration fournie.

## 5. Décider

Je regarderais ces trois points après un mois :

| Critère | Pour migrer |
| --- | --- |
| Faux positifs | pas plus que PMG |
| Spam attrapé | nettement plus, sur les mails relus |
| Fragilité | l'intervalle à 95 % confirme, pas seulement la moyenne |

## Arrêter

`systemctl disable --now fluid-ng-pmg-ml-observe && rm -r /var/spool/fluid-ng-pmg-ml-observe`. Sans ce dossier, le script ne copie plus rien.

## Données gardées

- Expéditeur, destinataire, sujet et scores : 45 jours.
- Contenu : les désaccords et les messages que le second avis ferait basculer, 14 jours. Effacé dès que les moteurs
  sont d'accord et que rien ne bascule.
- Base en mode 600, réglable dans `/etc/fluid-ng-pmg-ml-observe.ini`. À mentionner dans ton registre RGPD si tu héberges des clients.

## Limites

- Greylisting, limites de débit et réseau de neurones de Rspamd sont coupés : ils n'ont pas de sens en observation.
- L'expéditeur d'enveloppe vient du journal Postfix. S'il manque, SPF et DMARC sont faussés ; le rapport indique la proportion. Le filtrage *before queue* de PMG peut augmenter ce cas.
- Si `fluid-ng-pmg-ml` est en mode `active`, ses points sont déjà dans le score de PMG.
- Si Rspamd est arrêté, jusqu'à 2 000 à 4 000 copies attendent, puis les suivantes sont ignorées. Au-delà d'une heure, une copie est comptée sans note.
- Une erreur commune à tous les moteurs ne se voit pas.
- Essayé avec Rspamd 2.7 (Ubuntu 22.04), dont le trajet HTTPS et le profil réduit, et un journal PMG simulé. Pas essayé
  sur un PMG réel, ni avec Rspamd 4.3.5 (à faire avant toute observation). Le playbook n'a pas été joué.
