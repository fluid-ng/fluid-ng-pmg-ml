# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Contrôle avant mise en service, sur des hams de référence jamais appris."""
import os
import shutil
import zlib

from .model import STRONG, WEAK, Model

MIN_REF = 200


def measure(st, d):
    m = Model(d)
    s = [m.score(zlib.decompress(b))["score"] for (b,) in st.db.execute("SELECT data FROM ref")]
    return sum(x >= WEAK for x in s), sum(x >= STRONG for x in s), len(s), m.meta


def promote(st, new, cur):
    weak, strong, n, meta = measure(st, new)
    if n < MIN_REF:
        return False, f"{n} hams de référence, il en faut au moins {MIN_REF}"
    if not meta["own_data"]:
        return False, "modèle entraîné sans assez de mails à toi"
    # Sans modèle en place : 0,1 % au seuil fort, 1 % au seuil faible.
    b_weak, b_strong = int(n * .01), int(n * .001)
    txt = f"fort : {strong}/{n}, faible : {weak}/{n}"
    if os.path.exists(os.path.join(cur, "model.json")):
        try:
            c_weak, c_strong, _, _ = measure(st, cur)
            b_weak, b_strong = max(b_weak, c_weak), max(b_strong, c_strong)
            txt += f" (actuel : {c_strong} et {c_weak})"
        except RuntimeError:
            txt += " (actuel incompatible)"
    if strong > b_strong or weak > b_weak:
        return False, "trop de faux positifs, " + txt
    if os.path.exists(cur):
        shutil.rmtree(cur + ".prev", ignore_errors=True)
        os.rename(cur, cur + ".prev")
    os.rename(new, cur)
    return True, txt


def rollback(cur):
    if not os.path.exists(cur + ".prev"):
        return False
    os.rename(cur, cur + ".bad")
    os.rename(cur + ".prev", cur)
    shutil.rmtree(cur + ".bad")
    return True
