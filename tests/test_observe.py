# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
import http.server
import json
import os
import subprocess
import sys
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "observe"))
import pmg_observe as O

CHECK = os.path.join(ROOT, "deploy", "fluid-ng-pmg-ml-check")


def eml(n, ip="203.0.113.5", extra=b""):
    return (f"Received: from mx.ex.net (mx.ex.net [{ip}])\n\tby pmg (Proxmox) with ESMTPS id Q{n}\n"
            f"\tfor <moi@client.fr>; Fri, 25 Dec 2026 22:00:00 +0100 (CET)\n"
            f"From: a@ex.net\nSubject: s{n}\n").encode() + extra + b"\nbonjour\n"


@pytest.fixture
def rs():
    class H(http.server.BaseHTTPRequestHandler):
        seen, score = [], 1.0

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            H.seen.append(dict(self.headers))
            reduit = "Settings" in self.headers
            b = json.dumps({"score": H.reduced if reduit else H.score, "action": "x", "symbols": H.symbols}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    H.port = s.server_port
    H.symbols = {"A": {"score": 7}, "B": {"score": -1}}
    H.reduced = 0
    yield H
    s.shutdown()


@pytest.fixture
def env(tmp_path, rs):
    (tmp_path / "spool").mkdir()
    (tmp_path / "c.ini").write_text(f"[observe]\nrspamd=127.0.0.1:{rs.port}\nspool={tmp_path}/spool\ndb={tmp_path}/o.db\n")
    cf = O.Conf(str(tmp_path / "c.ini"))
    return cf, O.connect(cf.db), tmp_path


def put(t, i, raw):
    (t / "spool" / f"{i}.eml").write_bytes(raw)


def journal(db, *l):
    O.read_journal(db, [json.dumps({"MESSAGE": m, "__CURSOR": "c"}) for m in l])


SOON = lambda: __import__("time").time() + 60


def test_contexte_smtp_transmis(env, rs):
    cf, db, t = env
    put(t, "A1", eml(1))
    journal(db, "Q1: from=<bounce@ex.net>, size=10, nrcpt=1 (queue active)")
    assert O.process(cf, db, SOON()) == (1, 0)
    h = rs.seen[-1]
    assert (h["IP"], h["From"], h["Rcpt"], h["Helo"]) == ("203.0.113.5", "bounce@ex.net", "moi@client.fr", "mx.ex.net")
    assert not os.listdir(cf.spool)


def test_accord_efface_le_contenu(env, rs):
    cf, db, t = env
    put(t, "A1", eml(1))
    put(t, "A2", eml(2))
    journal(db, "A1: SA score=1/5 time=0.1 bayes=0 autolearn=no hits=X(1)",
            "A2: SA score=9/5 time=0.1 bayes=0 autolearn=no hits=X(9)")
    O.process(cf, db, SOON())
    O.join(cf, db)
    assert dict(db.execute("SELECT id, raw IS NOT NULL FROM obs")) == {"A1": 0, "A2": 1}


def test_sortant_ignore(env, rs):
    cf, db, t = env
    n = len(rs.seen)
    put(t, "A1", eml(1, ip="10.1.2.3"))
    assert O.process(cf, db, SOON()) == (0, 0)
    assert len(rs.seen) == n and not os.listdir(cf.spool)


def test_rspamd_arrete_puis_reparti(env, rs):
    cf, db, t = env
    ok, cf.url = cf.url, "127.0.0.1:1"
    put(t, "A1", eml(1))
    assert O.process(cf, db, SOON()) == (0, 1)
    cf.url = ok
    assert O.process(cf, db, SOON()) == (1, 0)


def test_expediteur_hostile(env, rs):
    cf, db, t = env
    O.ask_rspamd(cf.url, b"x", dict(qid="1", ip="1.2.3.4", helo="a\r\nX-Bad: 1", rcpt="", host=""), "é\r\nb")
    assert "X-Bad" not in rs.seen[-1]


def test_estimation_ponderee(env):
    """100 désaccords d'un type, 10 d'un autre, relus en nombre égal : la pondération corrige."""
    cf, db, _ = env
    for k in range(110):
        v = ("ham" if k < 5 else None) if k < 100 else ("spam" if k < 105 else None)
        db.execute("INSERT INTO obs(id,ts,env,sender,r_score,ml,pmg,verdict) VALUES(?,?,1,'',9,?,1,?)",
                   (str(k), 1000, 0 if k < 100 else 4, v))
    r = O.report(cf, [db])
    assert "| spam pour Rspamd seul | 110 | 10 | 9% (" in r


def test_depot(tmp_path):
    sp = tmp_path / "sp"
    sp.mkdir()
    f = tmp_path / "AB12"
    f.write_bytes(eml(1))
    cible = tmp_path / "cible"
    cible.write_text("intact")
    (tmp_path / "c").write_text("mode=off")
    e = {"PMGML_CONF": str(tmp_path / "c"), "PMGML_OBS": str(sp)}
    run = lambda **k: subprocess.run([CHECK, "v1", str(f)], capture_output=True, text=True, env=e | k).stdout
    assert run() == "v1\nOK\n" and os.listdir(sp) == ["AB12.eml"]
    os.unlink(sp / "AB12.eml")
    os.symlink(cible, sp / ".AB12.tmp")                       # piège : lien symbolique
    assert run() == "v1\nOK\n" and cible.read_text() == "intact"
    assert run(PMGML_OBS="/absent") == "v1\nOK\n"


def test_relecture_aveugle(env, monkeypatch, capsys):
    cf, db, t = env
    put(t, "A1", eml(1))
    journal(db, "A1: SA score=9/5 time=0.1 bayes=0 autolearn=no hits=REGLE_X(9)")
    O.process(cf, db, SOON())
    O.join(cf, db)
    monkeypatch.setattr("builtins.input", lambda _: "h")
    O.review(cf, db, 5)
    out = capsys.readouterr().out
    assert "bonjour" in out and "REGLE_X" not in out and "PMG" not in out
    assert db.execute("SELECT verdict FROM obs").fetchone()[0] == "ham"
    assert "`REGLE_X` : 1" in O.report(cf, [db])


def test_seuils_d_origine(tmp_path):
    (tmp_path / "o.ini").write_text("[observe]\nrspamd = 127.0.0.1:11333\n")
    cf = O.Conf(str(tmp_path / "o.ini"))
    assert (cf.t_pmg, cf.t_ml) == (3, 1.9)


def test_toutes_les_regles_sont_gardees(env, rs):
    cf, db, t = env
    rs.symbols = {f"R{i:02}": {"score": 1} for i in range(30)}
    put(t, "A1", eml(1))
    O.process(cf, db, SOON())
    assert db.execute("SELECT r_symbols FROM obs").fetchone()[0].count("R") == 30


def test_profil_reduit_demande_en_plus_du_complet(env, rs):
    cf, db, t = env
    rs.score, rs.reduced = 12, 3
    put(t, "A1", eml(1))
    O.process(cf, db, SOON())
    assert db.execute("SELECT r_score, rr_score FROM obs").fetchone() == (12, 3)
    assert [("Settings" in h) for h in rs.seen[-2:]] == [False, True]
    assert "rbl" in json.loads(rs.seen[-1]["Settings"])["groups_disabled"]


def test_bascule(env):
    cf, _, _ = env
    assert O.opinion(cf, 5.9, None) == 0 and O.opinion(cf, 6, 0.2) == 1 and O.opinion(cf, 40, 1.0) == 1.9
    assert O.flips(cf, 1.5, 15, None) and not O.flips(cf, 1.0, 15, None) and not O.flips(cf, 3.5, 15, 1.9)


def test_les_bascules_sont_gardes_et_tous_relus(env, rs, monkeypatch, capsys):
    cf, db, t = env
    rs.score, rs.reduced = 0, 20                            # seul le profil réduit signale
    for i in range(8):
        put(t, f"A{i}", eml(i))
        journal(db, f"A{i}: SA score=2/5 time=0.1 bayes=0 autolearn=no hits=X(2)")
    O.process(cf, db, SOON())
    O.join(cf, db)
    assert db.execute("SELECT count(*) FROM obs WHERE raw IS NOT NULL").fetchone()[0] == 8
    monkeypatch.setattr("builtins.input", lambda _: "h")
    O.review(cf, db, 0)                                     # aucun désaccord demandé : les bascules quand même
    assert db.execute("SELECT count(*) FROM obs WHERE verdict='ham'").fetchone()[0] == 8
    r = O.report(cf, [db])
    assert "basculés par le second avis : 8, dont relus : 8" in r and "0 indésirables, 8 sains" in r


@pytest.mark.parametrize("url, ok", [("127.0.0.1:11333", True), ("localhost:11333", True), ("https://10.0.0.5:11343", True),
                                     ("10.0.0.5:11333", False), ("rspamd.lan:11333", False), ("http://10.0.0.5:1", False)])
def test_jamais_en_clair_sur_le_reseau(url, ok):
    if ok:
        O.check_path(url)
    else:
        with pytest.raises(SystemExit):
            O.check_path(url)


def test_la_note_de_pmg_est_refaite_avant_la_coupe(env, rs):
    """PMG écrit « SA score=1 » pour une vraie note de 1,6 : avec 1,9 elle atteint son niveau 3."""
    cf, db, t = env
    rs.score, rs.reduced = 0, 20
    long = ",".join(f"REGLE_SANS_POINT_{i}(0)" for i in range(60))
    put(t, "A1", eml(1))
    journal(db, f"A1: SA score=1/5 time=1.234 bayes=undefined autolearn=no hits=RDNS_NONE(0.793),{long},HTML_MESSAGE(0.807)")
    O.process(cf, db, SOON())
    O.join(cf, db)
    assert db.execute("SELECT pmg, pmg_true FROM obs").fetchone() == (1, 1.6)
    assert db.execute("SELECT raw IS NOT NULL FROM obs").fetchone()[0] == 1
    assert "basculés par le second avis : 1," in O.report(cf, [db])


def test_la_vraie_note_ignore_notre_avis():
    assert O.true_score(3, "CustomCheck(1.9),BAYES_00(-1.9),X(3.5)") == 1.6
    assert O.true_score(2, "") == 2


def test_les_notes_inexpliquees_sont_comptees(env, rs):
    cf, db, t = env
    for i, line in enumerate(("score=1/5 hits=A(1.6)", "score=4/5 hits=A(1.6),B_SANS_POINTS", "score=0/5 hits=C(-2)")):
        put(t, f"A{i}", eml(i))
        s, h = line.split(" ")
        journal(db, f"A{i}: SA {s} time=0.1 bayes=0 autolearn=no {h}")
    O.process(cf, db, SOON())
    O.join(cf, db)
    assert "ne redonne pas : 1 " in O.report(cf, [db])


@pytest.mark.parametrize("days, expected", [(365, None), (10, "expire dans")])
def test_certificat_proche_de_sa_fin(tmp_path, days, expected):
    import socket
    import ssl
    key, pem = tmp_path / "k", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days), "-subj", "/CN=127.0.0.1",
                    "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(pem)], check=True,
                   capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pem), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        c, _ = srv.accept()
        try:
            ctx.wrap_socket(c, server_side=True).close()
        except OSError:
            pass
    threading.Thread(target=serve, daemon=True).start()
    (tmp_path / "o.ini").write_text(f"[observe]\nrspamd = https://127.0.0.1:{srv.getsockname()[1]}\nca = {pem}\n")
    problem = O.certificate_problem(O.Conf(str(tmp_path / "o.ini")))
    assert problem is None if expected is None else expected in problem


def test_autorite_absente_dite_au_demarrage(tmp_path):
    (tmp_path / "o.ini").write_text(f"[observe]\nrspamd = https://10.0.0.5:11343\nca = {tmp_path}/absente\n")
    with pytest.raises(SystemExit, match="autorité illisible"):
        O.Conf(str(tmp_path / "o.ini"))


def test_la_somme_est_arrondie_avant_la_coupe():
    assert not O.unexplained(1, "A(0.7),B(0.2),C(0.1)")
