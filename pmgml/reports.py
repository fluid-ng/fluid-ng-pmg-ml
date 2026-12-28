# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signalements Zimbra : collecte, tri par campagne, révision.

Un signalement n'entraîne jamais rien directement. Il devient un candidat, et
n'entre dans le corpus que sur quorum, vote d'un utilisateur fiable ou décision
manuelle.
"""
import email
import email.policy
import hashlib
import imaplib
import math
import re
import sqlite3
import ssl
import sys
import time
import zlib
from collections import defaultdict

from .mail import parse
from .store import LABELS, groups, signature

QUORUM_USERS = 3      # personnes différentes, pour « spam » comme pour « sain »...
QUORUM_DOMAINS = 2    # ... dans au moins tant de domaines
TRUST_MIN = 0.80      # borne basse de la part de signalements confirmés
# Éteint d'origine : une personne fiable, seule, fait remonter le dossier à trier, sans décider. À n'allumer que
# sur un petit site d'un seul domaine, où le quorum n'arrivera jamais (la voie normale reste « review »).
RELIABLE_ALONE = False
EXPIRE_DAYS = 30
VOTE_DAYS = 90        # au-delà, les noms des votants d'un dossier tranché sont effacés

SCHEMA = """
CREATE TABLE IF NOT EXISTS cand(id TEXT PRIMARY KEY, added INT, sig BLOB, data BLOB,
    decision TEXT, par TEXT);
CREATE TABLE IF NOT EXISTS vote(id TEXT, user TEXT, kind TEXT, ts INT, PRIMARY KEY(id, user));
"""


def init(st):
    st.db.executescript(SCHEMA)
    if "prev" not in [r[1] for r in st.db.execute("PRAGMA table_info(cand)")]:
        st.db.execute("ALTER TABLE cand ADD COLUMN prev TEXT")     # décision d'avant réouverture


def reopen(st, i, kind, orig, m, now):
    """Rouvre un dossier tranché quand un avis contraire arrive, ou après expiration.

    Ce qui a été appris reste en place jusqu'à la nouvelle décision : un avis seul ne
    défait rien, il remet le dossier devant l'administrateur.
    """
    row = st.db.execute("SELECT decision, par FROM cand WHERE id=?", (i,)).fetchone()
    if not row or row[0] is None:
        return
    decision = row[0]
    contrary = decision in LABELS and kind != decision
    if contrary or decision == "expiré":
        st.db.execute("UPDATE cand SET decision=NULL, par=NULL, prev=?, added=?, sig=?, data=? WHERE id=?",
                      (decision if contrary else None, now, signature(m), zlib.compress(orig), i))


def parse_report(raw: bytes, prefix: str):
    """Rend (utilisateur, 'spam'|'ham', mail d'origine) ou None si ce n'est pas un rapport valable.

    Format produit par com.zimbra.cs.service.util.SpamHandler. Le préfixe du sujet
    (zimbraSpamTrainingSubjectPrefix) sert de secret : sans lui, n'importe qui
    pourrait écrire à la boîte et empoisonner l'apprentissage.
    """
    m = email.message_from_bytes(raw, policy=email.policy.compat32)
    subject = re.sub(r"\r?\n[ \t]+", " ", str(m.get("Subject", "")))
    if not prefix or not subject.startswith(prefix + " ") or not m.is_multipart():
        return None
    parts = m.get_payload()
    if len(parts) < 2 or parts[1].get_content_type() != "message/rfc822":
        return None
    info = (parts[0].get_payload(decode=True) or b"").decode("utf-8", "replace")
    f = dict(re.findall(r"^([A-Za-z-]+):[ \t]*(.*?)\r?$", info, re.M))
    user, kind = f.get("Classified-By", "").strip().lower(), f.get("Classified-As", "").strip().lower()
    if "@" not in user or kind not in LABELS:
        return None
    inner = original_bytes(raw, m.get_boundary())
    return (user, kind, inner) if inner else None


def original_bytes(raw: bytes, boundary) -> bytes:
    """Le mail signalé, tel qu'il est arrivé : octets repris du rapport, jamais re-sérialisés.

    Le re-sérialiser (as_bytes) échoue sur certains messages malformés, qu'un spammeur
    peut fabriquer à dessein.
    """
    if not boundary:
        return b""
    parts = re.split(rb"(?m)^--" + re.escape(boundary.encode("ascii", "replace")) + rb"(?:--)?[ \t]*\r?$\n?", raw)
    if len(parts) < 3:
        return b""
    head_body = re.split(rb"\r?\n\r?\n", parts[2], maxsplit=1)
    if len(head_body) != 2:
        return b""
    # Le saut de ligne avant le séparateur appartient au séparateur.
    return re.sub(rb"\r?\n\Z", b"", head_body[1])


def add_report(st, raw, prefix):
    r = parse_report(raw, prefix)
    if not r:
        return "rejeté"
    user, kind, orig = r
    m = parse(orig)
    key = "\0".join([m.from_addr, m.subject, m.text, *sorted(m.attachments)])
    i = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]
    now = int(time.time())
    st.db.execute("INSERT OR IGNORE INTO cand(id, added, sig, data) VALUES(?,?,?,?)",
                  (i, now, signature(m), zlib.compress(orig)))
    reopen(st, i, kind, orig, m, now)
    # Le dernier avis d'un utilisateur remplace le précédent.
    st.db.execute("INSERT OR REPLACE INTO vote VALUES(?,?,?,?)", (i, user, kind, now))
    return kind


def collect(st, host, accounts, prefix, delete=False, factory=None):
    """accounts : [(login, mot de passe)]. Marque lu (ou supprime) après écriture en base."""
    n = defaultdict(int)
    for login, pw in accounts:
        c = factory(host) if factory else imaplib.IMAP4_SSL(host, ssl_context=ssl.create_default_context(),
                                                           timeout=60)
        try:
            c.login(login, pw)
            # Zimbra peut ranger lui-même un rapport dans Junk : on relève les deux.
            for box in ("INBOX", "Junk"):
                if c.select(box)[0] != "OK":
                    continue
                for uid in c.uid("SEARCH", None, "UNSEEN")[1][0].split():
                    data = c.uid("FETCH", uid, "(BODY.PEEK[])")[1]
                    raw = next((d[1] for d in data if isinstance(d, tuple)), None)
                    if raw is None:
                        continue
                    # Un rapport illisible ne doit jamais arrêter la relève des autres. Il est
                    # marqué lu et gardé, pour que l'administrateur puisse l'examiner.
                    try:
                        result = add_report(st, raw, prefix)
                        st.db.commit()
                    except (sqlite3.Error, OSError):
                        raise                    # base pleine ou occupée : rien n'est marqué lu
                    except Exception as e:
                        st.db.rollback()
                        print("rapport illisible :", type(e).__name__, file=sys.stderr)
                        result = "illisible"
                    n[result] += 1
                    drop = delete and result != "illisible"
                    c.uid("STORE", uid, "+FLAGS", r"(\Seen \Deleted)" if drop else r"(\Seen)")
                if delete:
                    c.expunge()
        finally:
            try:
                c.logout()
            except Exception:
                pass
    return dict(n)


def trust(st):
    """Fiabilité par utilisateur : borne basse de Wilson sur les avis déjà tranchés.

    Les décisions prises sur la seule foi d'un utilisateur fiable ne comptent pas,
    sinon il se confirmerait lui-même.
    """
    ok, tot = defaultdict(int), defaultdict(int)
    for u, k, d in st.db.execute("""SELECT user, kind, decision FROM vote JOIN cand USING(id)
            WHERE par IN ('manuel','quorum') AND decision IN ('spam','ham')"""):
        tot[u] += 1
        ok[u] += k == d
    out, z = {}, 1.96
    for u, n in tot.items():
        p = ok[u] / n
        out[u] = ((p + z*z/(2*n) - z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))) / (1 + z*z/n), ok[u], n)
    return out


def campaigns(st):
    """Campagnes en attente. Les groupes sont recalculés à chaque passage."""
    rows = st.db.execute("SELECT id, sig, added FROM cand WHERE decision IS NULL ORDER BY id").fetchall()
    g = defaultdict(list)
    for r, k in zip(rows, groups([r[1] for r in rows], rows)):
        g[k].append(r)
    votes = defaultdict(dict)
    for i, u, k in st.db.execute("SELECT id, user, kind FROM vote"):
        votes[i][u] = k
    tr = trust(st)
    out = []
    for members in g.values():
        who = {"spam": set(), "ham": set()}
        for i, _, _ in members:
            for u, k in votes[i].items():
                who[k].add(u)
        ids = [r[0] for r in members]
        m = parse(zlib.decompress(st.db.execute("SELECT data FROM cand WHERE id=?", (ids[0],)).fetchone()[0]))
        sp, ha = who["spam"], who["ham"]
        reliable = lambda s: any(tr.get(u, (0,))[0] >= TRUST_MIN for u in s)
        listed = bool(m.headers["list-unsubscribe"] or m.headers["list-id"])
        verdict, by, why = None, None, "en attente du quorum"
        def full(s):
            return len(s) >= QUORUM_USERS and len({u.split("@")[1] for u in s}) >= QUORUM_DOMAINS
        if sp and ha:
            why = "avis opposés"
        elif sp and listed:
            why = "newsletter ou liste"
        elif sp and full(sp):
            verdict, by = "spam", "quorum"
        elif sp and RELIABLE_ALONE and reliable(sp):
            verdict, by = "spam", "fiable"
        elif ha and full(ha):
            verdict, by = "ham", "quorum"
        elif ha and RELIABLE_ALONE and reliable(ha):
            verdict, by = "ham", "fiable"
        elif reliable(sp | ha):
            why = "avis d'une personne fiable"
        elif ha:
            why = "faux positif possible"
        out.append(dict(ids=ids, spam=sp, ham=ha, verdict=verdict, par=by, why=why, msg=m, trusted=reliable(sp | ha),
                        added=max(r[2] for r in members)))
    # À revoir en premier : ce que beaucoup de gens signalent, et les faux positifs possibles.
    out.sort(key=lambda c: (c["why"] == "en attente du quorum", not c["trusted"], -len(c["spam"] | c["ham"]), c["ids"][0]))
    return out


def decide(st, ids, verdict, par):
    for i in ids:
        if verdict in LABELS:
            raw = zlib.decompress(st.db.execute("SELECT data FROM cand WHERE id=?", (i,)).fetchone()[0])
            st.add(parse(raw), raw, LABELS[verdict], f"zimbra-{par}", True)
        # Le contenu quitte la file dès la décision ; il ne reste que l'avis, pour la fiabilité.
        if verdict == "ignoré":
            st.db.execute("DELETE FROM msg WHERE id=?", (i,))      # « ne rien apprendre » désapprend aussi
        st.db.execute("UPDATE cand SET decision=?, par=?, prev=NULL, data=NULL, sig=NULL WHERE id=?",
                      (verdict, par, i))
    st.db.commit()


def forget_voters(st, now=None):
    """Efface les avis anciens des dossiers tranchés : la fiabilité se juge sur les récents."""
    limit = (now or time.time()) - VOTE_DAYS * 86400
    n = st.db.execute("DELETE FROM vote WHERE ts<? AND id IN (SELECT id FROM cand WHERE decision IS NOT NULL)",
                      (limit,)).rowcount
    st.db.commit()
    return n


def triage(st):
    forget_voters(st)
    n = defaultdict(int)
    limit = time.time() - EXPIRE_DAYS * 86400
    for c in campaigns(st):
        if c["verdict"]:
            decide(st, c["ids"], c["verdict"], c["par"])
            n[f"{c['verdict']} ({c['par']})"] += 1
        elif c["added"] < limit:
            for i in c["ids"]:
                prev = st.db.execute("SELECT prev FROM cand WHERE id=?", (i,)).fetchone()[0]
                if prev:                         # réouvert sans suite : l'ancienne décision tient
                    st.db.execute("UPDATE cand SET decision=?, par='délai', prev=NULL, data=NULL, sig=NULL "
                                  "WHERE id=?", (prev, i))
                    st.db.commit()
                else:
                    decide(st, [i], "expiré", "délai")
            n["expiré"] += 1
        else:
            n[c["why"]] += 1
    return dict(n)
