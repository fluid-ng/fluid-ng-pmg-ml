#!/usr/bin/env python3
# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare PMG, Rspamd et fluid-ng-pmg-ml sur le trafic réel, sans influencer un seul mail.

fluid-ng-pmg-ml-check dépose une copie de chaque mail dans un dossier. Ce service la
fait noter par Rspamd, retrouve le score de PMG dans le journal, et ne garde le
contenu que si les moteurs sont en désaccord. Bibliothèque standard uniquement.
"""
import argparse
import configparser
import email
import email.policy
import http.client
import ipaddress
import json
import math
import os
import random
import re
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import zlib
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from email.header import decode_header, make_header

SETTLE = 8          # secondes laissées aux journaux avant de noter
MAX_AGE = 3600      # au-delà, une copie jamais notée est abandonnée
MAX_RAW = 2_000_000
CAP = 1.9           # le second avis, plafonné sous le niveau 3 de PMG
# Profil réduit : ce que PMG regarde déjà est coupé, pour mesurer ce que le second avis ajoute vraiment.
REDUCED = json.dumps({"groups_disabled": ["rbl", "surbl", "spf", "dkim", "dmarc", "arc", "policies", "hfilter", "fuzzy"],
                      "symbols_disabled": ["RDNS_NONE", "RDNS_DNSFAIL", "ONCE_RECEIVED_STRICT", "RCVD_NO_TLS_LAST"]})

SCHEMA = """
CREATE TABLE IF NOT EXISTS obs(id TEXT PRIMARY KEY, ts INT, rcpt TEXT, env INT,
  sender TEXT, subject TEXT, r_score REAL, r_action TEXT, r_symbols TEXT,
  ml REAL, pmg REAL, hits TEXT, raw BLOB, verdict TEXT);
CREATE TABLE IF NOT EXISTS envfrom(qid TEXT PRIMARY KEY, sender TEXT, ts INT);
CREATE TABLE IF NOT EXISTS sa(id TEXT PRIMARY KEY, score REAL, hits TEXT, ts INT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS obs_ts ON obs(ts);
"""
ADDED = ("rr_score REAL", "rr_symbols TEXT", "pmg_true REAL", "pmg_off INT")     # profil réduit, note PMG non coupée, somme qui ne colle pas
RE_HIT = re.compile(r"([A-Za-z0-9_]+)\((-?\d+(?:\.\d+)?(?:e-?\d+)?)\)")

RE_SA = re.compile(r"^([0-9A-Fa-f]+): SA score=(-?[\d.]+)/\S+ .*?hits=(.*)$")
RE_QMGR = re.compile(r"^([0-9A-Za-z]+): from=<([^>]*)>, size=")
RE_FROM = re.compile(r"^from (\S+) \((.*?)\[(?:IPv6:)?([0-9A-Fa-f.:]+)\]")
RE_ID = re.compile(r"\bid ([0-9A-Za-z]+)")
RE_FOR = re.compile(r"\bfor <([^>\s]+)>")


class Conf:
    def __init__(self, path):
        c = configparser.ConfigParser(interpolation=None)
        if not c.read(path):
            sys.exit(f"configuration absente : {path}")
        s = c["observe"]
        self.url = s["rspamd"]                                  # hôte:port, ou https://hôte:port
        self.ca = s.get("ca", "").strip() or None              # autorité du certificat, s'il est à nous
        check_path(self.url)
        if self.ca:                                            # une erreur claire, au démarrage
            try:
                ssl.create_default_context(cafile=self.ca)
            except (OSError, ssl.SSLError) as e:
                sys.exit(f"ca : autorité illisible ({self.ca}) : {type(e).__name__}")
        self.spool = s.get("spool", "/var/spool/fluid-ng-pmg-ml-observe")
        self.db = s.get("db", "/var/lib/fluid-ng-pmg-ml-observe/obs.db")
        self.t_pmg = s.getfloat("seuil_pmg", 3)
        self.t_rspamd = s.getfloat("seuil_rspamd", 6)
        self.t_ml = s.getfloat("seuil_ml", 1.9)
        # Note Rspamd (profil réduit) à partir de laquelle le second avis vaut 1 point, puis 1,9.
        self.low = s.getfloat("avis_bas", 6)
        self.high = max(s.getfloat("avis_haut", 15), self.low + 0.1)
        self.workers = max(1, s.getint("paralleles", 8))
        self.days = s.getint("jours", 45)
        self.raw_days = s.getint("jours_contenu", 14)
        self.nets = [ipaddress.ip_network(x.strip()) for x in
                     s.get("internes", "127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16").split(",")]


def check_path(url):
    """Les messages entiers ne passent jamais en clair sur le réseau : Rspamd local, ou HTTPS."""
    if url.startswith("https://"):
        return
    host = url.rsplit(":", 1)[0].strip("[]")
    try:
        local = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        local = False
    if not local:
        sys.exit("rspamd : en clair seulement sur cette machine (127.0.0.1:11333) ; sinon https://hôte:port")


CERT_WARN_DAYS = 30


def certificate_problem(cf, now=None):
    """Une phrase si le certificat de Rspamd est refusé ou près de sa fin ; None sinon, ou s'il ne répond pas."""
    if not cf.url.startswith("https://"):
        return None
    host, _, port = cf.url[8:].rstrip("/").rpartition(":")
    try:
        context = ssl.create_default_context(cafile=cf.ca)
        with socket.create_connection((host.strip("[]"), int(port)), timeout=10) as s:
            with context.wrap_socket(s, server_hostname=host.strip("[]")) as tls:
                end = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
    except ssl.SSLCertVerificationError as e:
        return f"certificat de Rspamd refusé ({e.verify_message}) : plus aucun message n'est noté"
    except (OSError, ValueError):
        return None                                            # injoignable : le reste le dit déjà
    days = int((end - (now or time.time())) // 86400)
    if days < CERT_WARN_DAYS:
        return f"certificat de Rspamd : expire dans {days} jours. Relancer le playbook, puis recopier l'autorité sur les nœuds"
    return None


def connect(path):
    new = not os.path.exists(path)
    db = sqlite3.connect(path, timeout=30)
    if new:
        os.chmod(path, 0o600)
    db.execute("PRAGMA secure_delete=ON")
    db.executescript(SCHEMA)
    for table, columns in (("obs", ADDED), ("sa", ("true REAL", "off INT"))):
        have = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        for column in columns:
            if column.split()[0] not in have:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column}")
    return db


def dec(v):
    try:
        v = str(make_header(decode_header(str(v or "")[:2000])))
    except Exception:
        v = str(v or "")[:2000]
    return "".join(c if c.isprintable() else " " for c in v).strip()


def received(raw):
    """Dernier saut avant PMG, lu dans le Received du haut (écrit par PMG, donc fiable)."""
    m = email.message_from_bytes(raw, policy=email.policy.compat32)
    r = re.sub(r"\s+", " ", str(m.get("Received", "")))
    out = {"helo": "", "host": "", "ip": "", "qid": "", "rcpt": ""}
    f = RE_FROM.match(r)
    if f:
        out.update(helo=f.group(1), host=f.group(2).strip(), ip=f.group(3))
    if q := RE_ID.search(r):
        out["qid"] = q.group(1)
    if t := RE_FOR.search(r):
        out["rcpt"] = t.group(1)
    return m, out


def ask_rspamd(url, raw, hop, sender, timeout=30, settings=None, ca=None):
    h = {"Queue-Id": hop["qid"] or "obs"}
    if settings:
        h["Settings"] = settings
    for k, v in (("IP", hop["ip"]), ("Helo", hop["helo"]), ("Rcpt", hop["rcpt"]), ("From", sender),
                 ("Hostname", "" if hop["host"] == "unknown" else hop["host"])):
        v = "".join(c for c in (v or "") if 32 < ord(c) < 127)      # pas d'injection d'en-tête HTTP
        if v:
            h[k] = v
    if url.startswith("https://"):
        c = http.client.HTTPSConnection(url[8:].rstrip("/"), timeout=timeout,
                                        context=ssl.create_default_context(cafile=ca))
    else:
        c = http.client.HTTPConnection(url, timeout=timeout)
    try:
        c.request("POST", "/checkv2", raw, h)
        r = c.getresponse()
        body = r.read()
        if r.status != 200:
            raise OSError(f"HTTP {r.status}")
        d = json.loads(body)
    finally:
        c.close()
    if "score" not in d:
        raise OSError("réponse sans score")
    sym = sorted(((s.get("score", 0), n) for n, s in d.get("symbols", {}).items() if s.get("score")),
                 key=lambda x: -abs(x[0]))                   # toutes : on doit pouvoir expliquer chaque note
    return d["score"], d["action"], ", ".join(f"{n}({s:g})" for s, n in sym)


def read_journal(db, lines=None):
    """Relève les scores PMG et les expéditeurs d'enveloppe depuis le dernier passage."""
    if lines is None:
        cur = db.execute("SELECT v FROM meta WHERE k='cursor'").fetchone()
        cmd = ["journalctl", "-o", "json", "--no-pager", "-t", "pmg-smtp-filter", "-t", "postfix/qmgr"]
        cmd += ["--after-cursor", cur[0]] if cur else ["--since", "-15min"]
        p = subprocess.run(cmd, capture_output=True, timeout=120)
        if p.returncode and cur:                       # curseur périmé après rotation
            db.execute("DELETE FROM meta WHERE k='cursor'")
            return
        lines = p.stdout.splitlines()
    now, last = int(time.time()), None
    for ln in lines:
        try:
            e = json.loads(ln)
            msg = e.get("MESSAGE") or ""
            last = e.get("__CURSOR", last)
        except ValueError:
            continue
        if not isinstance(msg, str):
            msg = bytes(msg).decode("utf-8", "replace") if isinstance(msg, list) else ""
        if a := RE_SA.match(msg):
            db.execute("INSERT OR REPLACE INTO sa(id,score,hits,ts,true,off) VALUES(?,?,?,?,?,?)",
                       (a[1], float(a[2]), a[3][:1000], now, true_score(float(a[2]), a[3]), unexplained(float(a[2]), a[3])))
        elif a := RE_QMGR.match(msg):
            db.execute("INSERT OR REPLACE INTO envfrom VALUES(?,?,?)", (a[1], a[2], now))
    if last:
        db.execute("INSERT OR REPLACE INTO meta VALUES('cursor',?)", (last,))
    db.commit()


def true_score(logged, hits):
    """La note de PMG avant troncature à l'entier, et sans notre propre avis.

    PMG additionne les points, coupe à l'entier, et n'écrit que l'entier : 1,6 s'écrit 1, et
    1,6 + 1,9 atteint pourtant son niveau 3. On refait la somme des points de « hits= » (liste
    entière), sans CustomCheck, qui est notre avis quand il est actif. Sans points lisibles, la
    note écrite reste.
    """
    found = RE_HIT.findall(hits)
    if not found:
        return logged
    return round(sum(float(v) for name, v in found if name != "CustomCheck"), 3)


def unexplained(logged, hits):
    """La somme de tous les points ne redonne pas la note écrite : une règle nous échappe."""
    # Arrondie avant la coupe : 0,1 + 0,2 + 0,7 donne 0,999… en flottants.
    return max(int(round(sum(float(v) for _, v in RE_HIT.findall(hits)), 3)), 0) != logged


def verdicts(cf, pmg, r, ml):
    return {"pmg": None if pmg is None else pmg >= cf.t_pmg,
            "rspamd": None if r is None else r >= cf.t_rspamd,
            "ml": None if ml is None else ml >= cf.t_ml}


def opinion(cf, reduced, ml):
    """Le second avis : la plus haute des deux notes, pas leur somme, plafonnée à 1,9."""
    points = 0.0
    if reduced is not None and reduced >= cf.low:
        points = 1 + (CAP - 1) * min((reduced - cf.low) / (cf.high - cf.low), 1)
    return min(max(points, ml or 0.0), CAP)


def flips(cf, pmg, reduced, ml):
    """PMG laissait passer, et le second avis fait atteindre son niveau."""
    return pmg is not None and pmg < cf.t_pmg <= pmg + opinion(cf, reduced, ml)


def disagree(v):
    s = {x for x in v.values() if x is not None}
    return len(s) > 1


def load(cf, p, now):
    """Lit une copie en attente. None si elle est trop récente ou illisible."""
    try:
        age = now - os.stat(p).st_mtime
        if age < SETTLE:
            return None
        with open(p, "rb") as fh:
            raw = fh.read(MAX_RAW)
    except OSError:
        return None
    ml = None
    try:
        with open(p[:-4] + ".ml") as fh:
            ml = float(fh.read(32))
    except (OSError, ValueError):
        pass
    m, hop = received(raw)
    try:
        inside = any(ipaddress.ip_address(hop["ip"]) in n for n in cf.nets)
    except ValueError:
        inside = False
    return age, raw, ml, m, hop, inside


def forget(p):
    for x in (p, p[:-4] + ".ml"):
        try:
            os.unlink(x)
        except OSError:
            pass


def process(cf, db, now=None):
    """Note les copies en attente, plusieurs à la fois. Rend (notés, reportés)."""
    now = now or time.time()
    names = sorted(f for f in os.listdir(cf.spool) if f.endswith(".eml") and not f.startswith("."))
    done = kept = 0

    def ask(job):
        try:
            return (*ask_rspamd(cf.url, job[2], job[5], job[6], ca=cf.ca),
                    *ask_rspamd(cf.url, job[2], job[5], job[6], settings=REDUCED, ca=cf.ca)[::2])
        except (OSError, http.client.HTTPException, ValueError) as x:
            return x

    with ThreadPoolExecutor(cf.workers) as pool:
        for k in range(0, len(names), cf.workers * 4):     # par lots : mémoire bornée
            jobs = []
            for f in names[k:k + cf.workers * 4]:
                p = os.path.join(cf.spool, f)
                got = load(cf, p, now)
                if not got:
                    continue
                age, raw, ml, m, hop, inside = got
                if inside:                                 # sortant ou interne : hors sujet
                    forget(p)
                    continue
                e = db.execute("SELECT sender FROM envfrom WHERE qid=?", (hop["qid"],)).fetchone()
                jobs.append((p, age, raw, ml, m, hop, e[0] if e else "", bool(e)))
            down = False
            for (p, age, raw, ml, m, hop, _, env), r in zip(jobs, pool.map(ask, jobs)):
                if isinstance(r, Exception):
                    down |= isinstance(r, ConnectionError)
                    if age < MAX_AGE:
                        kept += 1
                        continue
                    r = (None, "erreur", "", None, "")
                db.execute("""INSERT OR REPLACE INTO obs(id,ts,rcpt,env,sender,subject,r_score,r_action,
                    r_symbols,rr_score,rr_symbols,ml,raw) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                           (os.path.basename(p)[:-4], int(now - age), hop["rcpt"], int(env), dec(m.get("From")),
                            dec(m.get("Subject")), *r, ml, zlib.compress(raw)))
                db.commit()
                forget(p)
                done += 1
            if down:
                break                                      # Rspamd arrêté : on réessaiera
    if kept:
        print(f"rspamd injoignable, {kept} mails reportés", file=sys.stderr, flush=True)
    return done, kept


def join(cf, db, now=None):
    """Rattache le score PMG, puis efface le contenu des mails sur lesquels tous s'accordent."""
    now = now or time.time()
    db.execute("""UPDATE obs SET pmg=(SELECT score FROM sa WHERE sa.id=obs.id),
        hits=(SELECT hits FROM sa WHERE sa.id=obs.id), pmg_true=(SELECT true FROM sa WHERE sa.id=obs.id),
        pmg_off=(SELECT off FROM sa WHERE sa.id=obs.id)
        WHERE pmg IS NULL AND id IN (SELECT id FROM sa)""")
    for i, ts, p, r, ml, rr in db.execute(
            "SELECT id,ts,pmg,r_score,ml,rr_score FROM obs WHERE raw IS NOT NULL AND verdict IS NULL").fetchall():
        true = db.execute("SELECT COALESCE(pmg_true, pmg) FROM obs WHERE id=?", (i,)).fetchone()[0]
        if (p is not None or now - ts > MAX_AGE) and not disagree(verdicts(cf, p, r, ml)) and not flips(cf, true, rr, ml):
            db.execute("UPDATE obs SET raw=NULL WHERE id=?", (i,))
    db.execute("UPDATE obs SET raw=NULL WHERE ts<?", (now - cf.raw_days * 86400,))
    db.execute("DELETE FROM obs WHERE ts<?", (now - cf.days * 86400,))
    for t in ("sa", "envfrom"):
        db.execute(f"DELETE FROM {t} WHERE ts<?", (now - 2 * MAX_AGE,))
    db.commit()


def run(cf):
    db = connect(cf.db)
    print("observation démarrée", flush=True)
    checked = 0
    while True:
        if time.time() - checked > 86400:                      # au démarrage, puis une fois par jour
            checked = time.time()
            if problem := certificate_problem(cf):
                print("attention :", problem, file=sys.stderr, flush=True)
        try:
            read_journal(db)
            process(cf, db)
            join(cf, db)
        except Exception as e:
            print("erreur :", type(e).__name__, e, file=sys.stderr, flush=True)
        time.sleep(5)


# --- Exploitation -----------------------------------------------------------

def cell(v):
    return "".join("?" if v[k] is None else "S" if v[k] else "h" for k in ("pmg", "rspamd", "ml"))


def review(cf, db, n):
    """Relecture à l'aveugle : on ne montre pas qui a dit quoi, pour ne pas t'influencer.

    Tous les messages que le second avis ferait basculer, puis n désaccords tirés au hasard,
    mêlés pour qu'on ne les distingue pas.
    """
    cells = defaultdict(list)
    todo = []
    for i, p, r, ml, rr, true in db.execute(
            "SELECT id,pmg,r_score,ml,rr_score,COALESCE(pmg_true,pmg) FROM obs WHERE raw IS NOT NULL AND verdict IS NULL"):
        v = verdicts(cf, p, r, ml)
        if flips(cf, true, rr, ml):
            todo.append(i)
        elif disagree(v):
            cells[cell(v)].append(i)
    n += len(todo)
    for c in cells.values():                           # part égale de chaque type de désaccord
        random.shuffle(c)
    while len(todo) < n and any(cells.values()):
        for c in cells.values():
            if c and len(todo) < n:
                todo.append(c.pop())
    random.shuffle(todo)
    if not todo:
        return print("aucun désaccord à relire")
    for k, i in enumerate(todo, 1):
        rcpt, sender, subj, raw = db.execute("SELECT rcpt,sender,subject,raw FROM obs WHERE id=?", (i,)).fetchone()
        print(f"\n[{k}/{len(todo)}] À : {dec(rcpt)}\nDe    : {sender}\nSujet : {subj}\n{preview(zlib.decompress(raw))}")
        a = input("s=spam h=ham Entrée=je ne sais pas q=quitter > ").strip().lower()
        if a == "q":
            break
        if a in ("s", "h"):
            db.execute("UPDATE obs SET verdict=? WHERE id=?", ({"s": "spam", "h": "ham"}[a], i))
            db.commit()


def preview(raw, n=500):
    m = email.message_from_bytes(raw, policy=email.policy.compat32)
    for want in ("text/plain", "text/html"):
        for p in m.walk():
            if p.get_content_type() == want and not p.get_filename():
                try:
                    t = (p.get_payload(decode=True) or b"")[:100_000].decode(p.get_content_charset() or "utf-8", "replace")
                except LookupError:
                    t = (p.get_payload(decode=True) or b"")[:100_000].decode("latin-1")
                if want == "text/html":
                    t = re.sub(r"<[^<>]*>", " ", re.sub(r"(?is)<style[^<]*(?:<(?!/style)[^<]*)*</style>", " ", t))
                t = re.sub(r"\s+", " ", t).strip()
                if t:
                    return "".join(c if c.isprintable() else " " for c in t[:n])
    return "(pas de texte)"


def wilson(k, n, z=1.96):
    if not n:
        return 0.0, 1.0
    p, d = k / n, 1 + z * z / n
    c, w = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max((c - w) / d, 0), min((c + w) / d, 1)


def report(cf, dbs):
    rows = []
    for db in dbs:
        for r in db.execute("SELECT id,ts,env,sender,r_score,ml,pmg,hits,r_symbols,verdict,rr_score,"
                            "COALESCE(pmg_true,pmg) FROM obs"):
            rows.append(r)
    if not rows:
        return "# Observation\n\nAucun mail noté.\n"
    d = lambda t: time.strftime("%Y-%m-%d", time.localtime(t))
    n = len(rows)
    scored = [(verdicts(cf, r[6], r[4], r[5]), r) for r in rows]
    names = {"pmg": "PMG", "rspamd": "Rspamd", "ml": "fluid-ng-pmg-ml"}
    used = [k for k in names if any(v[k] is not None for v, _ in scored)]
    out = [f"# Observation du {d(min(r[1] for r in rows))} au {d(max(r[1] for r in rows))}", "",
           f"{n} mails entrants. Seuils : PMG {cf.t_pmg:g}, Rspamd {cf.t_rspamd:g}, fluid-ng-pmg-ml {cf.t_ml:g}.", "",
           "## Volume classé en spam", "", "| Moteur | Notés | Classés spam |", "| --- | --- | --- |"]
    for k in used:
        s = [v[k] for v, _ in scored if v[k] is not None]
        out.append(f"| {names[k]} | {len(s)} | {sum(s)} ({sum(s)/len(s):.1%}) |")
    miss = sum(r[6] is None for r in rows)
    noenv = sum(not r[2] for r in rows)
    if miss:
        out += ["", f"{miss} mails sans score PMG (liste blanche, règle prioritaire ou journal manquant)."]
    if noenv:
        out += ["", f"{noenv} mails sans expéditeur d'enveloppe ({noenv/n:.0%}) : SPF et DMARC de Rspamd y sont faussés."]

    out += ["", "## Désaccords", ""]
    off = sum(db.execute("SELECT count(*) FROM obs WHERE pmg_off").fetchone()[0] for db in dbs)
    out += ["", f"Notes de PMG que la somme des points ne redonne pas : {off} (à peu près zéro attendu ; sinon la "
                "décision finale calculée ici n'est pas fiable)."]
    ref = "pmg" if "pmg" in used else used[0]
    for k in [x for x in used if x != ref]:
        out += [f"### {names[k]} face à {names[ref]}", "",
                "| Situation | Mails | Relus | Vrai spam (estimation à 95 %) |", "| --- | --- | --- | --- |"]
        est = {}
        for a, b, lab in ((True, False, f"spam pour {names[k]} seul"), (False, True, f"spam pour {names[ref]} seul")):
            c = [r for v, r in scored if v[k] is a and v[ref] is b]
            # Pondération : la relecture prend autant de mails dans chaque type de désaccord.
            strata = defaultdict(list)
            for v, r in scored:
                if v[k] is a and v[ref] is b:
                    strata[cell(v), flips(cf, r[11], r[10], r[5])].append(r[9])
            rel = [x for x in (r[9] for r in c) if x]
            ok = bool(c) and all(any(s) for s in strata.values())
            if ok:
                p = sum(len(s) * sum(x == "spam" for x in s) / sum(1 for x in s if x) for s in strata.values()) / len(c)
                lo, hi = wilson(p * len(rel), len(rel))
                est[a] = (len(c), p, len(rel))
                txt = f"{p:.0%} ({lo:.0%} à {hi:.0%})"
            else:
                txt = "à relire" if c else "—"
            out.append(f"| {lab} | {len(c)} | {len(rel)} | {txt} |")
        out.append("")
        if len(est) == 2:
            (n1, p1, r1), (n2, p2, r2) = est[True], est[False]
            more, fp_new, lost, fp_ref = n1 * p1, n1 * (1 - p1), n2 * p2, n2 * (1 - p2)
            out += [f"Sur la période, si {names[k]} remplaçait {names[ref]} :", "",
                    f"- spam attrapé : **{more - lost:+.0f}** ({more:.0f} gagnés, {lost:.0f} perdus)",
                    f"- faux positifs : **{fp_new - fp_ref:+.0f}** ({fp_new:.0f} créés, {fp_ref:.0f} évités)", ""]
            if (r1 < 50 and r1 < n1) or (r2 < 50 and r2 < n2):
                out += [f"> Estimation fragile : {r1} et {r2} mails relus, vise 50 de chaque côté.", ""]
        else:
            out += ["> Relis des mails des deux côtés pour obtenir une estimation.", ""]
    out += flip_section(cf, rows)
    out += ["Les mails sur lesquels tous les moteurs sont d'accord ne sont pas vérifiés : une erreur commune "
            "à tous reste invisible.", ""]

    # Symboles présents dans les erreurs avérées
    for k, idx in (("rspamd", 8), ("pmg", 7)):
        bad = defaultdict(int)
        for v, r in scored:
            if v[k] and r[9] == "ham":
                # seulement les règles qui ont ajouté des points
                for s in {a for a, b in re.findall(r"([A-Za-z0-9_]+)\((-?[\d.]+)", r[idx] or "") if float(b) > 0}:
                    bad[s] += 1
        if bad:
            out += [f"## Règles présentes dans les faux positifs de {names[k]}", ""]
            out += [f"- `{s}` : {c}" for s, c in sorted(bad.items(), key=lambda x: (-x[1], x[0]))[:10]] + [""]
    return "\n".join(out)


def flip_section(cf, rows):
    """La décision finale : PMG plus la note bornée. Des chiffres et leur marge, sans avis."""
    passed = [r for r in rows if r[11] is not None and r[11] < cf.t_pmg]
    flipped = [r for r in passed if flips(cf, r[11], r[10], r[5])]
    seen = [r for r in flipped if r[9]]
    ham, spam = sum(r[9] == "ham" for r in seen), sum(r[9] == "spam" for r in seen)
    out = ["## Ce que le second avis ferait basculer", "",
           "Rspamd est mesuré avec les réglages du serveur. Ceux qui sont fournis coupent déjà SPF, DKIM, DMARC, les listes et",
           "les empreintes : le profil complet y est presque le profil réduit, leur écart n'apprend alors rien.", "",
           f"- messages que PMG laissait passer : {len(passed)}",
           f"- basculés par le second avis : {len(flipped)}, dont relus : {len(seen)}",
           f"- parmi les relus : {spam} indésirables, {ham} sains"]
    if passed and len(seen) == len(flipped):
        lo, hi = wilson(ham, len(passed))
        out.append(f"- sains basculés sur les messages passés : {ham / len(passed):.2%} (à 95 % entre {lo:.2%} et {hi:.2%}) ; "
                   "les indésirables passés inaperçus sont dans le total, le taux sur les seuls sains est un peu plus haut")
    elif flipped:
        out.append("- à relire avant tout chiffre : tous les basculés doivent être jugés")
    return out + [""]


def export(db, out):
    n = 0
    for lab in ("spam", "ham"):
        os.makedirs(os.path.join(out, lab), mode=0o700, exist_ok=True)
        for i, raw in db.execute("SELECT id,raw FROM obs WHERE verdict=? AND raw IS NOT NULL", (lab,)):
            with open(os.path.join(out, lab, re.sub(r"\W", "", i) + ".eml"), "wb") as f:
                f.write(zlib.decompress(raw))
                n += 1
    return n


def main():
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("--config", default="/etc/fluid-ng-pmg-ml-observe.ini")
    s = a.add_subparsers(dest="cmd", required=True)
    s.add_parser("run")
    c = s.add_parser("review", help="relire des désaccords, à l'aveugle")
    c.add_argument("-n", type=int, default=30)
    c = s.add_parser("report", help="rapport Markdown")
    c.add_argument("--db", nargs="*", help="bases de plusieurs nœuds")
    c = s.add_parser("export", help="mails relus, pour fluid-ng-pmg-ml ou Rspamd")
    c.add_argument("out")
    o = a.parse_args()
    cf = Conf(o.config)
    if o.cmd == "run":
        run(cf)
    elif o.cmd == "review":
        review(cf, connect(cf.db), o.n)
    elif o.cmd == "report":
        print(report(cf, [connect(p) for p in (o.db or [cf.db])]))
    elif o.cmd == "export":
        print(export(connect(cf.db), o.out), "mails exportés")


if __name__ == "__main__":
    main()
