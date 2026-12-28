# fluid-ng-pmg-ml

English | [Français](README-fr.md)

A module for Proxmox Mail Gateway (PMG): a small anti-spam model that runs on the CPU. It adds 0 to 1.9 points to the SpamAssassin score and never replaces it: PMG's rule acts from 3 points, so the model never classifies a message on its own.

- **Model**: hashed words (TF-IDF logistic regression), then LightGBM on 56 structural features (deceptive links, Reply-To, hidden text, attachments…). Same principle as [SpamML](https://github.com/coworkinc/spamml), independent code.
- **Measured cost** (2 cores, SpamAssassin corpus): 2 ms per message (median), 5 ms at the 95th percentile, about 25 ms including the client, 175 MB of RAM.
- **Privacy**: the model holds only hashed weights. The daemon has no network access.

An independent project by Fluid-NG, neither published nor supported by Proxmox Server Solutions GmbH. "Proxmox" is a
trademark of its owner. The Python module is named `pmgml`.

The command output, the reports and the comments in the code are in French for now.

## 1. Install, on the training machine

```bash
apt install python3-venv libgomp1 p7zip-full bzip2 curl
python3 -m venv venv && . venv/bin/activate
pip install --require-hashes -r requirements-train.txt
```

No GPU needed. Do not train on the gateway itself.

## 2. Build the corpus

### Your own mail (essential)

```bash
python -m pmgml import /path/verified-spam --label spam --source quarantaine --own
python -m pmgml import /path/Maildir       --label ham  --source boites      --own
```

Accepts a folder of `.eml` files, a Maildir, an mbox or a single file. The PMG quarantine is in `/var/spool/pmg/spam/` on each node.

The rules that decide the result:

- **Check the quarantine.** Unsorted, it teaches the model SpamAssassin's mistakes.
- **Add the spam that got through.** That is what brings something new.
- **Vary the ham**: invoices, notifications, wanted newsletters, login codes, business conversations.
- **Do not import "Sent" folders.**
- **Same period** for spam and ham, otherwise the model learns the year.
- **Modified subject**: PMG's `SPAM:` prefix is removed automatically. If you use another one, adapt `RE_TAGSUBJ` in `pmgml/mail.py`.

Volume: at least 500 of each, 5,000 to 10,000 as a target. It takes about 15,000 hams to keep 2,000 to 3,000 of them for setting the thresholds; below that, the 0.1% rate is approximate.

### Public corpora (as a complement)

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

| Source | Terms |
| --- | --- |
| untroubled.org (Bruce Guenter) | no restriction, attribution requested |
| SpamAssassin public corpus | public corpus |

Removed in 0.4.0: the three CSV files of the Zenodo record 8339691 (CEAS_08, Nazario, TREC_07). The record publishes them
under CC BY 4.0, but the licence of the original corpora could not be read: NIST writes that the TREC 2006 and 2007 corpora
are no longer distributed because of personal data, and the TREC agreements limit use to research, without redistribution;
no licence was found for CEAS 2008; Nazario's original site did not answer. The `import-csv` command remains, for a file
whose rights you know.

`phishing_pot` is left out on purpose: its CC BY-NC licence excludes commercial use.

Your own messages weigh 5 times more than public ones. An imported CSV only feeds the word model, because it has no MIME structure.

## 3. Train

```bash
python -m pmgml train --out model
cat model/rapport.md
```

- **Split by time**: 65% of the messages to learn, the next 15% to set the thresholds, the most recent 20% to test.
- **Campaigns already seen** are left out of the test, so as not to inflate the result.
- **`audit.csv`** lists the doubtful labels. Process them, then train again:

```bash
python -m pmgml show 37272e68b5f35879
python -m pmgml relabel 37272e68b5f35879 spam   # or ham, or drop
```

Before activating it, look at the "1,9" row of the report, column "borne haute 95 %" (95% upper bound).

| Score | Meaning |
| --- | --- |
| 0 | nothing to report, SpamAssassin decides alone |
| 1 to 1.9 | between 1% and 0.1% of false positives targeted |
| 1.9 | beyond the 0.1% threshold |

## 4. Deploy on PMG

To be done on **every node** of the cluster, before turning the option on.

```bash
apt install python3-venv libgomp1
mkdir -p /opt/fluid-ng-pmg-ml && cp -r pmgml model requirements-run.txt /opt/fluid-ng-pmg-ml/
python3 -m venv /opt/fluid-ng-pmg-ml/venv
/opt/fluid-ng-pmg-ml/venv/bin/pip install --require-hashes -r /opt/fluid-ng-pmg-ml/requirements-run.txt
install -m 755 deploy/fluid-ng-pmg-ml-check /usr/local/bin/fluid-ng-pmg-ml-check
install -m 644 deploy/fluid-ng-pmg-ml.service /etc/systemd/system/
echo 'mode=shadow' > /etc/fluid-ng-pmg-ml.conf
systemctl daemon-reload && systemctl enable --now fluid-ng-pmg-ml
/usr/local/bin/fluid-ng-pmg-ml-check v1 /path/test.eml    # must print v1 then OK
```

In `/etc/pmg/pmg.conf`, section `admin`:

```
section: admin
	custom_check 1
	custom_check_path /usr/local/bin/fluid-ng-pmg-ml-check
```

Then `systemctl restart pmg-smtp-filter`.

### Watch first, then activate

In `shadow` mode, the script records everything and influences nothing:

```bash
journalctl -t fluid-ng-pmg-ml -f
```

After one or two weeks without a bad surprise, write `mode=active` in `/etc/fluid-ng-pmg-ml.conf`. It takes effect at once, without a restart. To go back: `mode=shadow`.

### New model

See section 5. By hand: copy the folder to `/opt/fluid-ng-pmg-ml/model`, then `systemctl reload fluid-ng-pmg-ml`. An unreadable model is refused and the old one stays in service.

## 5. User reports (Zimbra)

PMG remains the only anti-spam. Zimbra is only a sensor: at each "spam" or "not spam" click, it sends a copy of the message to a dedicated account. According to its code (`SpamHandler.java`), this depends only on the two addresses below, not on Zimbra's own anti-spam, which stays off.

**A click never trains anything directly.**

### Set up Zimbra

**First, stop Zimbra's nightly job.** Its crontab runs `zmtrainsa` every evening: it trains Zimbra's own anti-spam from the
two report accounts, then `zmtrainsa --cleanup` **empties them**, before `collect` has read them. On each MTA server, as
the `zimbra` user:

```bash
zmlocalconfig -e zmtrainsa_cleanup_host=false    # no more emptying
crontab -e                                       # comment out the two zmtrainsa lines
```

After each Zimbra upgrade, check both: `zmlocalconfig zmtrainsa_cleanup_host` and `crontab -l | grep zmtrainsa`.

Then, as the `zimbra` user:

```bash
SECRET="pmgml-$(openssl rand -hex 8)"; echo "$SECRET"
zmprov ca signal-spam@example.com 'PASSWORD_1' zimbraHideInGal TRUE
zmprov ca signal-ham@example.com  'PASSWORD_2' zimbraHideInGal TRUE
# write down the current values before changing them
zmprov gacf | grep -E 'zimbraSpamIs(Not)?SpamAccount|zimbraSpamTrainingSubjectPrefix'
zmprov mcf zimbraSpamIsSpamAccount signal-spam@example.com \
           zimbraSpamIsNotSpamAccount signal-ham@example.com \
           zimbraSpamTrainingSubjectPrefix "$SECRET"
```

- The prefix is a **secret**: without it, anyone could write to these accounts and poison the training.
- Check with a "spam" click: `Sent SpamReport` must appear in `mailbox.log`.
- Ask users to report **message by message**.

### Collect and sort

```bash
install -m 600 deploy/fluid-ng-pmg-ml-collect.ini /etc/fluid-ng-pmg-ml-collect.ini   # then fill it in
python -m pmgml collect
python -m pmgml triage
python -m pmgml review
```

| State of a campaign | Effect |
| --- | --- |
| Spam: 3 people in 2 domains | learned |
| Spam or ham: 1 reliable user, alone | to review, at the top of the list; never learned alone |
| Ham: 3 people in 2 domains | learned, with a lower weight |
| Newsletter or list reported as spam | to review, never automatic |
| Conflicting opinions | to review |
| A single "not spam" | to review: possible false positive |
| Below the quorum | waits 30 days, then expires |

**Reliable**: at least 80% of confirmed opinions, as a statistical lower bound. That takes about 16 settled opinions without a mistake. Only those confirmed by you or by quorum count. `python -m pmgml trust` shows the ranking.

A reliable opinion decides nothing. On a small site with a single domain, where the quorum will never be reached, the
normal way is `review`; you can also set `RELIABLE_ALONE = True` in `pmgml/reports.py`, knowing that a single hijacked
account is then enough to have something learned.

If all your users are in a single domain, set `QUORUM_DOMAINS` to 1 in `pmgml/reports.py`.

The names of those who voted are erased 90 days later, once the case is settled (`VOTE_DAYS`). Reliability is therefore
judged on the opinions of the last 90 days.

### Reference hams

```bash
python -m pmgml reference /path/verified-hams
```

At least 200, 1,000 recommended, checked by hand and varied: invoices, login codes, wanted newsletters, customers. They are **never learned**.

### Put into service

`promote` refuses a model that hits more reference hams than the current one. Tolerance: 0.1% at the high threshold (1.9) and 1% at the low threshold (1). If refused, nothing changes.

```bash
python -m pmgml train --days 90 --out model.new
python -m pmgml promote --new model.new --current model
python -m pmgml promote --rollback        # go back to the previous one
```

### Automate

```cron
30 2 * * *  /opt/fluid-ng-pmg-ml/deploy/cycle.sh nuit
0  4 * * 0  NODES="fluid-ng-pmg-ml-push@pmg1 fluid-ng-pmg-ml-push@pmg2" /opt/fluid-ng-pmg-ml/deploy/cycle.sh semaine
```

The weekly cycle (`semaine`; `nuit` is the nightly one) also purges your own messages older than 90 days, except the reference hams. It expects the full repository and its `venv` in `/opt/fluid-ng-pmg-ml` on the training machine.

The training machine reads hostile mail: it does **not have root** on the gateways. On each node:

```bash
useradd --system --create-home --shell /bin/sh fluid-ng-pmg-ml-push
install -d -o fluid-ng-pmg-ml-push -m 755 /opt/fluid-ng-pmg-ml/model
install -m 755 deploy/fluid-ng-pmg-ml-receive /usr/local/bin/
install -m 644 deploy/fluid-ng-pmg-ml-reload.path deploy/fluid-ng-pmg-ml-reload.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now fluid-ng-pmg-ml-reload.path
```

Then, in the `authorized_keys` of `fluid-ng-pmg-ml-push`, a single line, the public key of the training machine:

```
restrict,command="/usr/local/bin/fluid-ng-pmg-ml-receive" ssh-ed25519 AAAA... fluid-ng-pmg-ml
```

## 6. Compare with Rspamd

See [observe/README.md](observe/README.md) (in French): Rspamd scores a copy of the traffic, PMG keeps deciding alone.

## Behaviour with PMG

Checked in the `pmg-api` code (master branch, December 2026):

- The score is **added** to SpamAssassin's.
- The default quarantine rule acts **from 3 points**. Hence the 1.9 cap, applied by the daemon and again by the script.
- SpamAssassin only runs if the total before it is below 5; a ClamAV heuristic detection also counts in that total.
- There is **only one** custom check slot. The script provided handles both `fluid-ng-pmg-ml` and the copy for observation.
- The script also runs on outgoing messages.

If the daemon is stopped, too slow (3 s) or failing, the script answers `OK`: the message follows its normal course.

## GDPR

- `corpus.db` holds messages in clear, and the names of the users who report: file in mode 600, to be kept on an encrypted disk and out of long-term backups.
- Purge of your own messages imported more than 90 days ago: `python -m pmgml purge --days 90`. Put it in cron.
- For customers' mail, settle the legal basis and the data processing agreement before collecting.

## Limits

- The model reads neither SPF, nor DKIM, nor blocklists, nor the content of images and PDFs. SpamAssassin remains necessary.
- List and reply headers can be forged. A spammer can lower their score, but never below 0.
- Collection from Zimbra was tested with simulated reports in the format of `SpamHandler.java`, not on a real server.

## Tests

```bash
pip install --require-hashes -r requirements-test.txt && python -m pytest tests
```

`test_hostile[mime]` bounds a computing time: it fails on an old processor (1.3 s for 0.7 s on a 2016 Xeon).

Not tried: a real PMG, a real Zimbra, the playbook, `fluid-ng-pmg-ml-receive` and the `.path` unit under systemd.

## Licence

Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>. AGPL-3.0-or-later, text in `LICENSE`.
