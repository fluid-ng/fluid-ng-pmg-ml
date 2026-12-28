# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entraînement : régression logistique sur mots hachés, puis LightGBM.

Découpage temporel : on apprend sur le passé, on règle les seuils sur la période
suivante, on teste sur la plus récente.
"""
import csv
import json
import math
import os
import time

import lightgbm as lgb
import numpy as np
from scipy import sparse
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold

from . import __version__
from .features import DIM, FEATURE_NAMES, FEATURES_VERSION, dense, tokens
from .model import STRONG, WEAK, to_score
from .store import groups

OWN_WEIGHT = 5.0
MAX_PER_GROUP = 20
MIN_OWN = 500


def wilson_high(k, n, z=1.96):
    if not n:
        return 1.0
    p = k / n
    return (p + z*z/(2*n) + z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))) / (1 + z*z/n)


def split(y, ts, grp, pool):
    """0 = apprentissage, 1 = réglage, 2 = test. Par classe, dans l'ordre du temps."""
    part = np.zeros(len(y), int)
    for c in (0, 1):
        idx = np.flatnonzero(pool & (y == c) & (ts > 0))
        idx = idx[np.argsort(ts[idx], kind="stable")]
        n = len(idx)
        part[idx[int(n * .65):int(n * .80)]] = 1
        part[idx[int(n * .80):]] = 2
    # Une campagne déjà vue ne doit pas compter comme un succès : on l'écarte.
    past = set(grp[part == 0])
    for k in (1, 2):
        dup = np.array([part[i] == k and grp[i] in past for i in range(len(y))])
        past |= set(grp[part == k])
        part[dup] = -1
    return part


def train(store, out, log=print, days=None):
    t0 = time.time()
    ids, y, src, own, ts, tonly, sigs = [], [], [], [], [], [], []
    data, indices, indptr, D = [], [], [0], []
    for i, lab, s, o, t, to, sig, blob in store.rows(days):
        m = store.load(blob, to)
        c = tokens(m)
        indices.append(np.fromiter(c.keys(), np.int32, len(c)))
        data.append(1 + np.log(np.fromiter(c.values(), np.float32, len(c))))
        indptr.append(indptr[-1] + len(c))
        D.append(list(dense(m).values()))
        for lst, v in zip((ids, y, src, own, ts, tonly, sigs), (i, lab, s, o, t, to, sig)):
            lst.append(v)
    if not ids or len(set(y)) < 2:
        raise SystemExit("Il faut des spams ET des hams dans le corpus.")
    y, own, ts, tonly = map(np.array, (y, own, ts, tonly))
    own, tonly, D = own.astype(bool), tonly.astype(bool), np.array(D, float)
    X0 = sparse.csr_matrix((np.concatenate(data), np.concatenate(indices), indptr), shape=(len(ids), DIM))
    X0.sort_indices()
    ref = [r[0] for r in store.db.execute("SELECT sig FROM ref")]
    allg = groups(sigs + ref, ids + ref)
    grp, refg = allg[:len(ids)], set(allg[len(ids):])
    is_ref = np.array([g in refg for g in grp])       # jamais appris, ni mesuré ici
    log(f"{len(ids)} messages analysés en {time.time()-t0:.0f} s")

    warn = []
    enough = all((own & (y == c)).sum() >= MIN_OWN for c in (0, 1))
    pool = own if enough else ~tonly
    if not enough:
        warn.append(f"Moins de {MIN_OWN} spams et {MIN_OWN} hams à toi : mesures faites sur les corpus "
                    "publics. **Elles ne disent rien de ton trafic. Ne pas activer.**")
    part = split(y, ts, grp, pool & ~is_ref)
    part[is_ref] = -1

    def capped(mask):
        seen, keep = {}, np.zeros(len(y), bool)
        for i in np.argsort(-ts, kind="stable"):     # garde les plus récents d'une campagne
            if mask[i]:
                k = (grp[i], y[i])
                seen[k] = seen.get(k, 0) + 1
                keep[i] = seen[k] <= MAX_PER_GROUP
        return np.flatnonzero(keep)
    tr, va, te = capped(part == 0), np.flatnonzero(part == 1), np.flatnonzero(part == 2)
    for nm, ix in (("apprentissage", tr), ("réglage", va), ("test", te)):
        log(f"  {nm}: {(y[ix]==1).sum()} spams, {(y[ix]==0).sum()} hams")
        if len(set(y[ix])) < 2:
            raise SystemExit(f"Une classe manque dans la partie {nm} : ajouter des mails datés.")

    base = np.where(own, OWN_WEIGHT, 1.0)
    # Un « sain » obtenu par les seuls clics pèse moins : c'est la porte qu'un attaquant vise.
    base[own & (y == 0) & np.array([s in ("zimbra-quorum", "zimbra-fiable") for s in src])] = 1.0
    names = FEATURE_NAMES + ["mots"]
    params = dict(objective="binary", num_leaves=31, learning_rate=.05, min_data_in_leaf=20,
                  feature_fraction=.7, bagging_fraction=.8, bagging_freq=1, lambda_l2=1,
                  verbosity=-1, seed=1, deterministic=True, force_row_wise=True)

    def lr():
        return LogisticRegression(C=10, solver="liblinear", max_iter=300)

    def learn(tr):
        """Apprend sur les messages tr ; rend les poids et les notes de tous les messages."""
        w = base.copy()
        for c in (0, 1):                              # classes à poids égal
            w[tr[y[tr] == c]] /= w[tr[y[tr] == c]].sum() / (len(tr) / 2)
        df = np.asarray((X0[tr] > 0).sum(axis=0)).ravel()
        idf = (np.log((1 + len(tr)) / (1 + df)) + 1).astype(np.float32)
        idf[df < 2] = 0                               # jeton vu une fois : inutile et identifiant
        X = X0 @ sparse.diags(idf)
        nr = np.sqrt(np.asarray(X.multiply(X).sum(axis=1)).ravel())
        X = (sparse.diags(1 / np.where(nr > 0, nr, 1)) @ X).tocsr()
        wl = np.zeros(len(y))
        for a, b in GroupKFold(5).split(tr, groups=grp[tr]):
            wl[tr[b]] = lr().fit(X[tr[a]], y[tr[a]], sample_weight=w[tr[a]]).decision_function(X[tr[b]])
        final = lr().fit(X[tr], y[tr], sample_weight=w[tr])
        rest = np.setdiff1d(np.arange(len(y)), tr)
        if len(rest):                                 # la passe finale apprend sur tout
            wl[rest] = final.decision_function(X[rest])
        full = np.column_stack([D, wl])

        def fit(ix):
            return lgb.train(params, lgb.Dataset(full[ix], y[ix], weight=w[ix], feature_name=names), 300)
        tt = tr[~tonly[tr]]                           # un CSV n'a pas de structure : mots seulement
        if len(set(y[tt])) < 2:
            raise SystemExit("Il faut des mails bruts (pas seulement des CSV) dans les deux classes.")
        gbm = fit(tt)
        return idf, final, wl, full, fit, tt, gbm

    def thresholds(p_ham):
        hv = np.sort(p_ham)[::-1]
        n = len(hv)
        low = float(max(np.nextafter(hv[int(n * .01)], 1), .5))
        high = float(max(np.nextafter(hv[int(n * .001)], 1), .9, low + 1e-6))
        high = min(high, 1 - 1e-7)
        return min(low, high - 1e-8), high

    def out_of_fold(full, fit, tt, p):
        oof = p.copy()
        if len(tt) > 200:
            for a, b in GroupKFold(5).split(tt, groups=grp[tt]):
                if len(set(y[tt[a]])) == 2:
                    oof[tt[b]] = fit(tt[a]).predict(full[tt[b]])
        return oof

    # Passe de mesure : passé pour apprendre, puis réglage, puis le plus récent pour tester.
    _, _, wl, full, _, _, gbm = learn(tr)
    log(f"modèle de mesure prêt ({time.time()-t0:.0f} s)")
    p = gbm.predict(full)
    t_low, t_high = thresholds(p[va[y[va] == 0]])
    # Mesure faite, le modèle livré apprend sur tout : le plus récent compte aussi.
    every = capped((part >= 0) | ((part == -1) & ~is_ref))
    idf, final, _, lfull, lfit, ltt, lgbm = learn(every)
    lp = lgbm.predict(lfull)
    oof = out_of_fold(lfull, lfit, ltt, lp)
    ham = ltt[(y[ltt] == 0) & pool[ltt]]           # les sains du pool : les tiens, quand il y en a assez
    live_low, live_high = thresholds(oof[ham])
    n_h = len(ham)
    if n_h < 3000:
        warn.append(f"Seulement {n_h} hams pour régler les seuils : 0,1 % de faux positifs "
                    "n'est pas mesurable. Vise 3 000 ou plus.")

    # Étiquettes douteuses : score hors pli très opposé à l'étiquette, sur tes mails.
    chk = np.flatnonzero(~tonly & (own if own.any() else True))
    chk = chk[np.abs(oof[chk] - y[chk]) > .8]
    chk = chk[np.argsort(-np.abs(oof[chk] - y[chk]))]

    os.makedirs(out, exist_ok=True)
    np.savez_compressed(os.path.join(out, "words.npz"), w=final.coef_[0].astype(np.float32),
                        idf=idf, b=np.float64(final.intercept_[0]))
    lgbm.save_model(os.path.join(out, "trees.txt"))
    with open(os.path.join(out, "audit.csv"), "w", newline="") as f:
        cw = csv.writer(f)
        cw.writerow(["id", "etiquette", "proba_spam", "source"])
        cw.writerows([ids[i], ["ham", "spam"][y[i]], f"{oof[i]:.3f}", src[i]] for i in chk)

    s = np.array([to_score(v, t_low, t_high) for v in p[te]])
    yt = y[te]
    lines = []
    for lo, lab in ((WEAK, "≥ 1 (indice)"), (STRONG, "1,9 (fort)")):
        hit = s >= lo
        fp, nh, tp, ns = (hit & (yt == 0)).sum(), (yt == 0).sum(), (hit & (yt == 1)).sum(), (yt == 1).sum()
        lines.append(f"| {lab} | {tp/ns:.1%} ({tp}/{ns}) | {fp/nh:.2%} ({fp}/{nh}) | {wilson_high(fp, nh):.2%} |")

    def recall_at(sc, fpr):
        h = np.sort(sc[te[yt == 0]])[::-1]
        return (sc[te[yt == 1]] > h[int(len(h) * fpr)]).mean()
    gain = sorted(zip(gbm.feature_importance("gain"), names), reverse=True)
    tot = sum(g for g, _ in gain) or 1
    meta = dict(version=__version__, features_version=FEATURES_VERSION, features=FEATURE_NAMES,
                t_low=live_low, t_high=live_high, trained=time.strftime("%Y-%m-%d %H:%M"),
                own_data=bool(enough))
    with open(os.path.join(out, "model.json"), "w") as f:
        json.dump(meta, f, indent=1)
    log(f"modèle livré appris sur {len(every)} messages ({time.time()-t0:.0f} s)")
    d = lambda ix: time.strftime("%Y-%m-%d", time.gmtime(ts[ix].min()))
    rep = [f"# Rapport d'entraînement — {meta['trained']}", ""]
    rep += [f"> ⚠️ {x}\n" for x in warn]
    rep += [f"Test : {(yt==1).sum()} spams (depuis le {d(te[yt==1])}) et {(yt==0).sum()} hams "
            f"(depuis le {d(te[yt==0])}), tous plus récents que l'apprentissage, "
            f"campagnes déjà vues écartées ({(part==-1).sum()} messages).", "",
            f"Ces chiffres viennent d'un modèle appris sur le passé seul. Le modèle livré est ensuite réappris sur "
            f"{len(every)} messages, avec des seuils tirés de prédictions hors pli. Ces prédictions mêlent les dates : "
            "le taux réel de ham touché peut être plus haut.", "",
            "| Score PMG ajouté | Spam attrapé | Ham touché | Ham touché, borne haute 95 % |",
            "| --- | --- | --- | --- |", *lines, "",
            "## Apport des arbres", "",
            "| Modèle | Spam attrapé à 0,5 % de ham touché |", "| --- | --- |",
            f"| Mots seuls | {recall_at(wl, .005):.1%} |", f"| Mots + arbres | {recall_at(p, .005):.1%} |", "",
            "## Variables les plus utiles", "", *[f"- {n} : {g/tot:.1%}" for g, n in gain[:12]], "",
            f"## Étiquettes à revoir", "", f"{len(chk)} messages dans `audit.csv`."]
    with open(os.path.join(out, "rapport.md"), "w") as f:
        f.write("\n".join(rep) + "\n")
    log(f"terminé en {time.time()-t0:.0f} s → {out}/rapport.md")
    return meta
