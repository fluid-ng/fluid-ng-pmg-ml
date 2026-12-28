# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
import json
import os
import re
import subprocess
import sys
import time

import numpy as np
import pytest

from pmgml.features import FEATURE_NAMES, dense, tokens
from pmgml.mail import parse
from pmgml.model import CAP, Model, to_score
from pmgml.store import Store, groups
from pmgml.train import split, train

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECK = os.path.join(ROOT, "deploy", "fluid-ng-pmg-ml-check")
# Expressions reprises de PMG::Utils::analyze_custom_check
PMG_LINE = re.compile(r"^SCORE: (-?(?:[0-9]+|.[0-9]+|[0-9]+.[0-9]+))$|^OK$")


def mail(i, spam, year=2026):
    rng = np.random.default_rng(i + (10**6 if spam else 0))
    voc = (["gagnez", "gratuit", "cliquez", "offre", "bonus", "crypto", "urgent", "cadeau"] if spam else
           ["réunion", "facture", "serveur", "planning", "projet", "équipe", "contrat", "livraison"])
    body = " ".join(rng.choice(voc + [f"mot{chr(97+k)}x" for k in range(26)], 40))
    d = time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(1767225600 + i * 3600))
    return (f"From: Jean <a{i}@{'promo' if spam else 'client'}{i%9}.fr>\nTo: moi@ex.fr\nDate: {d}\n"
            f"Subject: {voc[i%8]} {i}\nContent-Type: text/plain; charset=utf-8\n\n{body}\n").encode()


@pytest.fixture(scope="session")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("e")
    for lab in ("ham", "spam"):
        os.mkdir(d / lab)
        for i in range(700):
            (d / lab / f"{i}.eml").write_bytes(mail(i, lab == "spam"))
    st = Store(str(d / "c.db"))
    for lab in ("ham", "spam"):
        assert st.import_path(str(d / lab), lab, "test", True)["ajouté"] == 700
    train(st, str(d / "model"), log=lambda *_: None)
    return d, st


@pytest.fixture(scope="session")
def sock(env):
    d, _ = env
    s = str(d / "s.sock")
    p = subprocess.Popen([sys.executable, "-m", "pmgml", "serve", "--model", str(d / "model"), "--socket", s],
                         cwd=ROOT, stdout=subprocess.PIPE, text=True)
    assert "prêt" in p.stdout.readline()
    yield s, p
    p.terminate()
    assert p.wait(5) == 0


def check(f, sock, conf):
    r = subprocess.run([CHECK, "v1", str(f)], capture_output=True, text=True,
                       env={"PMGML_SOCK": sock, "PMGML_CONF": str(conf)})
    out = r.stdout.splitlines()
    assert r.returncode == 0 and len(out) == 2 and out[0] == "v1" and PMG_LINE.match(out[1])
    return out[1]


def test_modes(env, sock, tmp_path):
    d, _ = env
    (d / "n.eml").write_bytes(mail(9001, True))
    (d / "h.eml").write_bytes(mail(9002, False))
    conf = tmp_path / "c"
    assert check(d / "n.eml", sock[0], conf) == "OK"          # sans fichier : shadow
    conf.write_text("mode=shadow\n")
    assert check(d / "n.eml", sock[0], conf) == "OK"
    conf.write_text("mode = active\n")
    s = check(d / "n.eml", sock[0], conf)
    assert s.startswith("SCORE") and 0 < float(s.split()[1]) <= CAP
    assert check(d / "h.eml", sock[0], conf) == "OK"


def test_panne_laisse_passer(env, tmp_path):
    d, _ = env
    c = tmp_path / "c"
    c.write_text("mode=active")
    assert check(d / "ham" / "1.eml", "/nulle/part", c) == "OK"
    assert check("/absent.eml", "/nulle/part", c) == "OK"


def test_rechargement(env, sock, tmp_path):
    sock[1].send_signal(1)
    assert "rechargé" in sock[1].stdout.readline()
    assert check(env[0] / "ham" / "1.eml", sock[0], tmp_path / "c") == "OK"


HOSTILE = {
    "vide": b"", "binaire": bytes(range(256)) * 4000,
    "style": b"Content-Type: text/html\n\n" + b"<style" * 60000,
    "liens": b"Content-Type: text/html\n\n" + b"<a href=" * 60000,
    "comm": b"Content-Type: text/html\n\n" + b"<!--" * 100000,
    "charset": b"Content-Type: text/plain; charset=nimporte\nSubject: =?zz?B?!!?=\n\nabc",
    "points": b"\n" + b"a." * 200000, "arobase": b"From: " + b"a@" * 5000 + b"\n\n" + b"a@" * 100000,
    "chiffres": b"\n" + b"1" * 400000, "url": b"\n" + b"http://[" * 50000,
    "display": b"Content-Type: text/html\n\n<p>" + b"display" * 40000,
    "mime": b"Content-Type: multipart/mixed; boundary=x\n\n" + b"--x\n\na\n" * 50000,
}


@pytest.mark.parametrize("k", HOSTILE)
def test_hostile(env, k):
    m = Model(str(env[0] / "model"))
    t = time.time()
    r = m.score(HOSTILE[k])
    assert 0 <= r["score"] <= CAP
    assert time.time() - t < 5          # large : la proportion est jugée à part, pas la vitesse de la machine


def test_entetes_de_provenance_ignores():
    a = mail(1, True)
    b = b"X-Spam-Level: *****\nX-Proxmox-VInfo: x\nDelivered-To: z@z\nReceived: from a by b; x\n" + a
    ma, mb = parse(a), parse(b)
    assert dense(ma) == dense(mb) and tokens(ma) == tokens(mb)


def test_lien_trompeur():
    m = parse(b'From: x@a.fr\nContent-Type: text/html\n\n<a href="http://evil.ru/x">https://www.ameli.fr</a>')
    f = dense(m)
    assert f["liens_trompeurs"] == 1 and list(f) == FEATURE_NAMES


def test_score_monotone():
    v = [to_score(p, .6, .95) for p in np.linspace(0, 1, 500)]
    assert v == sorted(v) and v[0] == 0 and v[-1] == CAP


def test_split_temporel():
    n = 1000
    y, ts, g = np.arange(n) % 2, np.arange(1, n + 1), np.arange(n)
    g[-1] = 1
    p = split(y, ts, g, np.ones(n, bool))
    assert ts[p == 0].max() < ts[p == 1].min() and ts[p == 1].max() < ts[p == 2].min() and p[-1] == -1


def test_campagnes(tmp_path):
    st = Store(str(tmp_path / "c.db"))
    base = " ".join(f"motnumero{chr(97+i%26)}{chr(97+i//26)}" for i in range(200))
    for i in range(3):
        st.import_path(_w(tmp_path / f"{i}.eml", f"Subject: Promo {i}\n\nBonjour client{i} {base}"), "spam", "a", False)
    st.import_path(_w(tmp_path / "z.eml", "Subject: autre\n\n" + base[::-1]), "ham", "a", False)
    r = list(st.rows())
    g = {x[1]: set() for x in r}
    for x, k in zip(r, groups([x[6] for x in r], r)):
        g[x[1]].add(k)
    assert len(g[1]) == 1 and not g[1] & g[0]


def _w(p, s):
    p.write_text(s)
    return str(p)


def test_corrections_et_purge(tmp_path):
    st = Store(str(tmp_path / "c.db"))
    f = _w(tmp_path / "a.eml", "From: a@b.fr\nSubject: x\n\nbonjour")
    assert st.import_path(f, "spam", "pub", False)["ajouté"] == 1
    assert st.import_path(f, "ham", "moi", True)["conflit"] == 1       # ton étiquette gagne
    assert st.import_path(f, "spam", "pub", False)["doublon"] == 1
    st.db.execute("UPDATE msg SET added=0")
    with pytest.raises(ValueError):
        st.purge()
    assert st.purge(days=30) == 1


def test_csv(tmp_path):
    st = Store(str(tmp_path / "c.db"))
    f = _w(tmp_path / "a.csv", 'sender,subject,body,label\na@b.c,s,"du texte",1\na@b.c,t,"autre",0\n')
    assert st.import_csv(f, "z")["ajouté"] == 2
    assert all(st.load(r[7], r[5]).subject for r in st.rows())


def test_prefixe_pmg_retire():
    assert parse(b"Subject: SPAM: Votre facture\n\nx").subject == "Votre facture"
    assert parse(b"Subject: Spam et courrier\n\nx").subject == "Spam et courrier"


def test_plafond_sous_le_niveau_de_pmg(tmp_path):
    assert CAP == 1.9
    assert to_score(1.0, .5, .9) == CAP and to_score(.9, .5, .9) == CAP
    assert to_score(.5, .5, .9) == 1.0 and to_score(.49, .5, .9) == 0.0


def test_le_script_plafonne_meme_un_demon_trop_genereux(tmp_path):
    import socket
    import threading
    path = str(tmp_path / "d.sock")
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(path)
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        while c.recv(65536):
            pass
        c.sendall(json.dumps({"p": 1, "score": 4.0, "raisons": []}).encode())
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    f = tmp_path / "m.eml"
    f.write_bytes(b"Subject: x\n\nx")
    (tmp_path / "conf").write_text("mode=active\n")
    env = dict(os.environ, PMGML_SOCK=path, PMGML_CONF=str(tmp_path / "conf"), PMGML_OBS=str(tmp_path / "no"))
    out = subprocess.run([CHECK, "v1", str(f)], capture_output=True, text=True, env=env).stdout
    assert out == "v1\nSCORE: 1.90\n"


def test_le_modele_livre_connait_les_messages_recents(tmp_path):
    """Une campagne d'un genre nouveau, présente seulement dans les derniers messages."""
    st = Store(str(tmp_path / "c.db"))
    voc = ["zorglub", "frobniq", "quxbar", "vroumtec", "plimsoul"]

    def nouveau(i, mots_neufs=voc):
        rng = np.random.default_rng(i)
        d = time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(1767225600 + i * 3600))
        mots = " ".join(rng.choice(mots_neufs + [f"mot{chr(97+k)}x" for k in range(26)], 40))
        return (f"From: Jean <n{i}@neuf{i%9}.fr>\nTo: moi@ex.fr\nDate: {d}\nSubject: {(mots_neufs or ['motax'])[i%max(len(mots_neufs),1)]} {i}\n"
                f"Content-Type: text/plain; charset=utf-8\n\n{mots}\n").encode()
    for lab in ("ham", "spam"):
        os.mkdir(tmp_path / lab)
        for i in range(700):
            (tmp_path / lab / f"{i}.eml").write_bytes(mail(i, lab == "spam"))
    for i in range(700, 850):                         # les plus récents des indésirables
        (tmp_path / "spam" / f"{i}.eml").write_bytes(nouveau(i))
    for lab in ("ham", "spam"):
        st.import_path(str(tmp_path / lab), lab, "test", True)
    train(st, str(tmp_path / "m"), log=lambda *_: None)
    m = Model(str(tmp_path / "m"))
    vus = np.median([m.word_logit(parse(nouveau(i))) for i in range(2000, 2050)])
    neutres = np.median([m.word_logit(parse(nouveau(i, []))) for i in range(2000, 2050)])
    assert vus - neutres > 2, f"le genre récent n'est pas appris ({vus:.2f} contre {neutres:.2f})"


def test_les_seuils_suivent_tes_hams_pas_les_publics(tmp_path):
    st = Store(str(tmp_path / "c.db"))
    for name, lab, n, start, own in (("h", "ham", 600, 0, True), ("s", "spam", 600, 0, True),
                                     ("p", "ham", 3000, 5000, False)):
        os.mkdir(tmp_path / name)
        for i in range(start, start + n):
            (tmp_path / name / f"{i}.eml").write_bytes(mail(i, lab == "spam"))
        st.import_path(str(tmp_path / name), lab, name, own)
    train(st, str(tmp_path / "m"), log=lambda *_: None)
    rep = open(tmp_path / "m" / "rapport.md").read()
    n = re.search(r"Seulement (\d+) hams pour régler les seuils", rep)
    assert n and int(n.group(1)) <= 600, "les hams publics comptent comme les tiens"


def test_le_temps_d_analyse_suit_la_taille(env):
    """Huit fois plus de parties MIME : huit fois plus de temps, pas soixante-quatre."""
    m = Model(str(env[0] / "model"))

    def chrono(n):
        raw = b"Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n" + b"--b\nContent-Type: text/plain\n\nabc\n" * n
        best = []
        for _ in range(3):
            t = time.perf_counter()
            m.score(raw)
            best.append(time.perf_counter() - t)
        return min(best)
    assert chrono(32000) / chrono(4000) < 24
