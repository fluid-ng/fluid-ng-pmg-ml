# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
import os
import shutil
from email.message import EmailMessage
from email.mime.message import MIMEMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import email

import pytest
from test_pmgml import mail

from pmgml import reports as R
from pmgml.promote import promote, rollback
from pmgml.store import Store
from pmgml.train import train

PX = "secret-7f3a"


def rapport(orig, user, kind, prefix=PX):
    """Même structure que SpamHandler.sendReport."""
    m = MIMEMultipart("mixed")
    m.attach(MIMEText(f"Classified-By: {user}\r\nClassified-As: {kind}\r\nAction: move\r\n"
                      "Source-Folder: Inbox\r\nDestination-Folder: Junk\r\nDestination-Mailbox: \r\n"))
    p = MIMEMessage(email.message_from_bytes(orig))
    p["Content-Disposition"] = "attachment"
    m.attach(p)
    m["Subject"] = f"{prefix} {user}: {kind}"
    return m.as_bytes()


@pytest.fixture
def st(tmp_path):
    return Store(str(tmp_path / "c.db"))


def vote(st, orig, *who, kind="spam"):
    for u in who:
        assert R.add_report(st, rapport(orig, u, kind), PX) == kind


def corpus(st):
    return st.db.execute("SELECT label, source FROM msg").fetchall()


NEWS = mail(5, True).replace(b"Content-Type", b"List-Unsubscribe: <https://x.fr/u>\nContent-Type")


def test_rapport_falsifie(st):
    o = mail(1, True)
    assert R.add_report(st, rapport(o, "a@x.fr", "spam", "zimbra-spam-report:"), PX) == "rejeté"
    assert R.add_report(st, rapport(o, "a@x.fr", "spam"), "") == "rejeté"
    assert R.add_report(st, o, PX) == "rejeté"
    assert R.add_report(st, rapport(o, "pas une adresse", "spam"), PX) == "rejeté"


def test_un_seul_clic_ne_fait_rien(st):
    vote(st, mail(1, True), "a@x.fr")
    R.triage(st)
    assert corpus(st) == []


def test_meme_client_ne_suffit_pas(st):
    vote(st, mail(1, True), "a@x.fr", "b@x.fr", "c@x.fr", "d@x.fr")
    R.triage(st)
    assert corpus(st) == []


def test_quorum(st):
    vote(st, mail(1, True), "a@x.fr", "b@x.fr", "c@y.fr")
    R.triage(st)
    assert corpus(st) == [(1, "zimbra-quorum")]
    assert st.db.execute("SELECT data FROM cand").fetchone()[0] is None


def test_meme_personne_plusieurs_fois(st):
    vote(st, mail(1, True), *["a@x.fr"] * 5)
    R.triage(st)
    assert corpus(st) == []


def test_newsletter_jamais_automatique(st):
    vote(st, NEWS, *[f"u{i}@d{i}.fr" for i in range(10)])
    assert R.triage(st) == {"newsletter ou liste": 1}
    assert corpus(st) == []


def test_avis_opposes(st):
    vote(st, mail(1, True), "a@x.fr", "b@y.fr", "c@z.fr")
    vote(st, mail(1, True), "d@x.fr", kind="ham")
    assert R.triage(st) == {"avis opposés": 1}


def test_fiabilite(st, monkeypatch):
    monkeypatch.setattr(R, "RELIABLE_ALONE", True)          # le réglage des petits sites
    for i in range(30):                       # bon : toujours juste ; mauvais : une fois sur deux
        vote(st, mail(i, True), "bon@x.fr")
        vote(st, mail(i, True), "mauvais@x.fr", kind="spam" if i % 2 else "ham")
        ids = [r[0] for r in st.db.execute("SELECT id FROM cand WHERE decision IS NULL")]
        R.decide(st, ids, "spam", "manuel")
    t = R.trust(st)
    assert t["bon@x.fr"][0] >= R.TRUST_MIN > t["mauvais@x.fr"][0]
    n = len(corpus(st))
    vote(st, mail(500, True), "mauvais@x.fr")
    R.triage(st)
    assert len(corpus(st)) == n
    vote(st, mail(501, True), "bon@x.fr")
    R.triage(st)
    assert len(corpus(st)) == n + 1
    assert R.trust(st)["bon@x.fr"][2] == 30   # il ne se confirme pas lui-même


@pytest.mark.parametrize("kind", ["spam", "ham"])
def test_une_personne_fiable_seule_n_apprend_rien(st, kind):
    for i in range(30):
        vote(st, mail(i, True), "bon@x.fr", kind=kind)
        R.decide(st, [r[0] for r in st.db.execute("SELECT id FROM cand WHERE decision IS NULL")], kind, "manuel")
    n = len(corpus(st))
    vote(st, mail(600, True), "autre@x.fr", kind=kind)
    vote(st, mail(500, True), "bon@x.fr", kind=kind)
    R.triage(st)
    assert len(corpus(st)) == n
    c = R.campaigns(st)
    assert (c[0]["why"], c[0]["spam"] | c[0]["ham"]) == ("avis d'une personne fiable", {"bon@x.fr"})


def test_expiration(st):
    vote(st, mail(1, True), "a@x.fr")
    st.db.execute("UPDATE cand SET added=1")
    assert R.triage(st) == {"expiré": 1}


class FauxImap:
    boites = {}

    def __init__(self, host):
        pass

    def login(self, u, p):
        self.u = u

    def select(self, b):
        self.m = self.boites.get((self.u, b))
        return ("OK" if self.m is not None else "NO"), []

    def uid(self, cmd, uid, *a):
        if cmd == "SEARCH":
            return "OK", [b" ".join(str(i).encode() for i, (_, vu) in enumerate(self.m) if not vu)]
        if cmd == "FETCH":
            return "OK", [(b"x", self.m[int(uid)][0]), b")"]
        self.m[int(uid)][1] = True

    def expunge(self):
        pass

    def logout(self):
        pass


def test_collecte(st):
    FauxImap.boites = {("s", "INBOX"): [[rapport(mail(1, True), "a@x.fr", "spam"), False], [b"Subject: pub\n\nx", False]],
                       ("h", "INBOX"): [[rapport(mail(2, False), "a@x.fr", "ham"), False]]}
    acc = [("s", "p"), ("h", "p")]
    assert R.collect(st, "z", acc, PX, factory=FauxImap) == {"spam": 1, "rejeté": 1, "ham": 1}
    assert R.collect(st, "z", acc, PX, factory=FauxImap) == {}


def test_mise_en_service(tmp_path):
    st = Store(str(tmp_path / "c.db"))
    for lab in ("ham", "spam", "ref"):
        os.mkdir(tmp_path / lab)
        for i in range(700 if lab != "ref" else 250):
            (tmp_path / lab / f"{i}.eml").write_bytes(mail(i + (5000 if lab == "ref" else 0), lab == "spam"))
    for lab in ("ham", "spam"):
        st.import_path(str(tmp_path / lab), lab, "t", True)
    new, cur = str(tmp_path / "n"), str(tmp_path / "m")
    train(st, new, log=lambda *_: None)
    assert not promote(st, new, cur)[0]                      # pas de référence : refus
    assert st.import_reference(str(tmp_path / "ref")) == 250
    assert promote(st, new, cur)[0] and os.path.exists(cur + "/model.json")

    # Dérive : des utilisateurs classent en spam des mails du même genre que la référence.
    st.db.execute("UPDATE msg SET label=1-label")
    train(st, new, log=lambda *_: None)
    ok, why = promote(st, new, cur)
    assert not ok and "faux positifs" in why
    assert os.path.exists(cur + "/model.json")
    shutil.copytree(cur, cur + ".prev")
    assert rollback(cur) and not rollback(cur)


def test_reference_jamais_apprise(tmp_path):
    st = Store(str(tmp_path / "c.db"))
    for lab in ("ham", "spam"):
        os.mkdir(tmp_path / lab)
        for i in range(600):
            (tmp_path / lab / f"{i}.eml").write_bytes(mail(i, lab == "spam"))
        st.import_path(str(tmp_path / lab), lab, "t", True)
    st.import_reference(str(tmp_path / "ham"))
    with pytest.raises(SystemExit):                           # tous les hams sont réservés
        train(st, str(tmp_path / "m"), log=lambda *_: None)


# Un corps non ASCII dans un multipart sans séparateur : as_bytes() lève UnicodeEncodeError.
MALFORME = (b"From: a@x.example\nSubject: s\nContent-Type: multipart/mixed; boundary=Z\n\n"
            b"caf\xe9 offre du jour venez voir notre catalogue complet\n")


def rapport_brut(orig, user="a@x.fr", kind="spam", b=b"BB"):
    """Le rapport construit octet par octet, l'original tel quel."""
    return (b"Subject: " + PX.encode() + b" x\nContent-Type: multipart/mixed; boundary=" + b +
            b"\n\n--" + b + b"\n\nClassified-By: " + user.encode() + b"\nClassified-As: " + kind.encode() +
            b"\n\n--" + b + b"\nContent-Type: message/rfc822\n\n" + orig + b"\n--" + b + b"--\n")


def test_original_malforme_repris_octet_pour_octet():
    assert R.parse_report(rapport_brut(MALFORME), PX) == ("a@x.fr", "spam", MALFORME)


def test_original_de_zimbra_inchange(st):
    o = mail(1, True)
    assert R.parse_report(rapport(o, "a@x.fr", "spam"), PX)[2].replace(b"\r\n", b"\n").strip() == o.strip()


def test_un_rapport_illisible_n_arrete_pas_la_releve(st, monkeypatch):
    vrai = R.add_report

    def casse(st, raw, prefix):
        if b"CASSE" in raw:
            raise UnicodeEncodeError("ascii", "x", 0, 1, "boum")
        return vrai(st, raw, prefix)
    monkeypatch.setattr(R, "add_report", casse)
    FauxImap.boites = {("s", "INBOX"): [[b"CASSE", False], [rapport(mail(1, True), "a@x.fr", "spam"), False]]}
    assert R.collect(st, "z", [("s", "p")], PX, factory=FauxImap, delete=True) == {"illisible": 1, "spam": 1}


SPAMMEURS = ["a@x.fr", "b@x.fr", "c@y.fr"]


def test_avis_contraires_rouvrent_le_dossier(st):
    vote(st, mail(1, False), *SPAMMEURS)
    R.triage(st)
    assert corpus(st) == [(1, "zimbra-quorum")]
    vote(st, mail(1, False), "d@x.fr", "e@z.fr", kind="ham")
    assert R.triage(st) == {"avis opposés": 1}
    assert corpus(st) == [(1, "zimbra-quorum")]          # rien n'est défait sans décision
    ids = [r[0] for r in st.db.execute("SELECT id FROM cand WHERE decision IS NULL")]
    assert ids
    R.decide(st, ids, "ham", "manuel")
    assert corpus(st) == [(0, "zimbra-manuel")]


def test_reouvert_sans_suite_garde_la_decision(st):
    vote(st, mail(1, False), *SPAMMEURS)
    R.triage(st)
    vote(st, mail(1, False), "d@x.fr", kind="ham")
    st.db.execute("UPDATE cand SET added=1")
    R.triage(st)
    assert st.db.execute("SELECT decision, data FROM cand").fetchone() == ("spam", None)


def test_apres_expiration_le_dossier_se_rouvre(st):
    vote(st, mail(1, True), "a@x.fr")
    st.db.execute("UPDATE cand SET added=1")
    R.triage(st)
    vote(st, mail(1, True), "b@x.fr", "c@y.fr")
    R.triage(st)
    assert corpus(st) == [(1, "zimbra-quorum")]


def test_ignorer_desapprend(st):
    vote(st, mail(1, False), *SPAMMEURS)
    R.triage(st)
    R.decide(st, [r[0] for r in st.db.execute("SELECT id FROM cand")], "ignoré", "manuel")
    assert corpus(st) == []


def test_sain_meme_exigence_que_spam(st):
    vote(st, mail(1, True), "a@x.fr", "b@x.fr", kind="ham")          # deux comptes, un domaine
    R.triage(st)
    assert corpus(st) == []
    vote(st, mail(1, True), "c@x.fr", kind="ham")                    # trois, toujours un domaine
    R.triage(st)
    assert corpus(st) == []
    vote(st, mail(1, True), "d@y.fr", kind="ham")
    R.triage(st)
    assert corpus(st) == [(0, "zimbra-quorum")]


def test_noms_des_votants_effaces(st):
    vote(st, mail(1, True), *SPAMMEURS)
    R.triage(st)
    vote(st, mail(2, True), "z@x.fr")                                # en attente : gardé
    st.db.execute("UPDATE vote SET ts=ts-? WHERE user!='z@x.fr'", ((R.VOTE_DAYS + 1) * 86400,))
    R.triage(st)
    assert st.db.execute("SELECT user FROM vote").fetchall() == [("z@x.fr",)]
    assert corpus(st) == [(1, "zimbra-quorum")]


def test_une_panne_de_la_base_ne_marque_rien_lu(st, monkeypatch):
    import sqlite3

    def pleine(*a):
        raise sqlite3.OperationalError("database or disk is full")
    monkeypatch.setattr(R, "add_report", pleine)
    FauxImap.boites = {("s", "INBOX"): [[rapport(mail(1, True), "a@x.fr", "spam"), False]]}
    with pytest.raises(sqlite3.OperationalError):
        R.collect(st, "z", [("s", "p")], PX, factory=FauxImap)
    assert FauxImap.boites[("s", "INBOX")][0][1] is False
