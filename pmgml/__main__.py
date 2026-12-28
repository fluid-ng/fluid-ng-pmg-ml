# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
import argparse
import json
import sys
import time


def clean(x):
    return "".join(ch if ch.isprintable() else " " for ch in x)


def review(st, o):
    from .reports import campaigns, decide
    todo = [c for c in campaigns(st) if not c["verdict"] and (o.all or c["why"] != "en attente du quorum")]
    for k, c in enumerate(todo, 1):
        m = c["msg"]
        print(f"\n[{k}/{len(todo)}] {c['why']} — {len(c['spam'])} spam, {len(c['ham'])} non-spam, "
              f"{len(c['ids'])} variante(s)\nDe    : {clean(m.from_name)} <{clean(m.from_addr)}>"
              f"\nSujet : {clean(m.subject)}\n{clean(m.text[:300])}")
        if o.list:
            continue
        r = input("s=spam h=ham i=ignorer définitivement Entrée=plus tard q=quitter > ").strip().lower()
        if r == "q":
            break
        if r in ("s", "h", "i"):
            decide(st, c["ids"], {"s": "spam", "h": "ham", "i": "ignoré"}[r], "manuel")
    if not todo:
        print("rien à revoir")


def main():
    a = argparse.ArgumentParser(prog="pmgml", description="Mini-modèle antispam CPU pour PMG")
    a.add_argument("--db", default="corpus.db")
    s = a.add_subparsers(dest="cmd", required=True)
    c = s.add_parser("import", help="dossier, Maildir, mbox ou .eml")
    c.add_argument("path")
    c.add_argument("--label", choices=["ham", "spam"], required=True)
    c.add_argument("--source", required=True)
    c.add_argument("--own", action="store_true", help="mail issu de TES flux")
    c = s.add_parser("import-csv", help="CSV Zenodo (mots seulement)")
    c.add_argument("path")
    c.add_argument("--source", required=True)
    c.add_argument("--limit", type=int, default=0)
    s.add_parser("stats")
    c = s.add_parser("train")
    c.add_argument("--out", default="model")
    c.add_argument("--days", type=int, help="tes mails des N derniers jours seulement")
    c = s.add_parser("reference", help="hams de contrôle, jamais appris")
    c.add_argument("path")
    c = s.add_parser("collect", help="relever les signalements Zimbra en IMAP")
    c.add_argument("--config", default="/etc/fluid-ng-pmg-ml-collect.ini")
    s.add_parser("triage", help="appliquer quorum et fiabilité")
    c = s.add_parser("review", help="trancher les cas douteux")
    c.add_argument("--list", action="store_true", help="afficher sans demander")
    c.add_argument("--all", action="store_true", help="inclure ceux qui attendent le quorum")
    c = s.add_parser("export", help="tes mails triés, en .eml, pour entraîner Rspamd")
    c.add_argument("out")
    c.add_argument("--days", type=int, default=90)
    s.add_parser("trust", help="fiabilité par utilisateur")
    c = s.add_parser("promote", help="mettre en service si les faux positifs n'augmentent pas")
    c.add_argument("--new", default="model.new")
    c.add_argument("--current", default="model")
    c.add_argument("--rollback", action="store_true")
    c = s.add_parser("score")
    c.add_argument("files", nargs="+")
    c.add_argument("--model", default="model")
    c = s.add_parser("show", help="voir un message de audit.csv")
    c.add_argument("id")
    c = s.add_parser("relabel")
    c.add_argument("id")
    c.add_argument("label", choices=["ham", "spam", "drop"])
    c = s.add_parser("purge")
    c.add_argument("--days", type=int, help="tes mails importés il y a plus de N jours")
    c.add_argument("--source")
    c = s.add_parser("serve")
    c.add_argument("--model", default="model")
    c.add_argument("--socket", default="/run/fluid-ng-pmg-ml/fluid-ng-pmg-ml.sock")
    o = a.parse_args()

    if o.cmd == "serve":
        from .daemon import serve
        return serve(o.model, o.socket)
    if o.cmd == "score":
        from .model import Model
        m = Model(o.model)
        for f in o.files:
            print(f, json.dumps(m.score(open(f, "rb").read()), ensure_ascii=False))
        return
    from .store import LABELS, Store
    st = Store(o.db)
    if o.cmd == "import":
        print(st.import_path(o.path, o.label, o.source, o.own))
    elif o.cmd == "import-csv":
        print(st.import_csv(o.path, o.source, o.limit))
    elif o.cmd == "stats":
        d = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t)) if t else "?"
        for src, own, lab, n, lo, hi in st.stats():
            print(f"{'moi   ' if own else 'public'} {src:24} {['ham', 'spam'][lab]:5}{n:8}  {d(lo)} → {d(hi)}")
    elif o.cmd == "train":
        from .train import train
        train(st, o.out, days=o.days)
    elif o.cmd == "reference":
        print(st.import_reference(o.path), "ajoutés")
    elif o.cmd == "collect":
        import configparser
        import os
        from .reports import collect
        if os.stat(o.config).st_mode & 0o077:
            sys.exit(f"{o.config} contient des mots de passe : chmod 600")
        cf = configparser.ConfigParser(interpolation=None)
        cf.read(o.config)
        z = cf["zimbra"]
        print(collect(st, z["host"], [(z["spam_user"], z["spam_password"]), (z["ham_user"], z["ham_password"])],
                      z["prefix"], z.getboolean("delete", False)))
    elif o.cmd == "triage":
        from .reports import triage
        print(triage(st))
    elif o.cmd == "export":
        print(st.export(o.out, o.days), "exportés")
    elif o.cmd == "review":
        review(st, o)
    elif o.cmd == "trust":
        from .reports import TRUST_MIN, trust
        for u, (lo, ok, n) in sorted(trust(st).items(), key=lambda x: -x[1][0]):
            print(f"{'fiable' if lo >= TRUST_MIN else '      '} {u:40} {ok}/{n} confirmés")
    elif o.cmd == "promote":
        from .promote import promote, rollback
        if o.rollback:
            sys.exit(0 if rollback(o.current) else "pas de modèle précédent")
        ok, why = promote(st, o.new, o.current)
        print("mis en service :" if ok else "REFUSÉ :", why)
        sys.exit(0 if ok else 3)
    elif o.cmd == "show":
        r = st.db.execute("SELECT label,source,text_only,data FROM msg WHERE id=?", (o.id,)).fetchone()
        if not r:
            sys.exit("inconnu")
        m = st.load(r[3], r[2])
        print(f"{['ham', 'spam'][r[0]]} / {r[1]}\nDe    : {clean(m.from_name)} <{clean(m.from_addr)}>"
              f"\nSujet : {clean(m.subject)}\n\n{clean(m.text[:1500])}")
    elif o.cmd == "relabel":
        if o.label == "drop":
            n = st.db.execute("DELETE FROM msg WHERE id=?", (o.id,)).rowcount
        else:
            n = st.db.execute("UPDATE msg SET label=? WHERE id=?", (LABELS[o.label], o.id)).rowcount
        st.db.commit()
        print(n, "modifié")
    elif o.cmd == "purge":
        if o.days is None and not o.source:
            sys.exit("préciser --days ou --source")
        print(st.purge(o.days, o.source), "supprimés")


main()
