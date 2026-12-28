# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Inférence : numpy + lightgbm uniquement."""
import json
import math
import os

import lightgbm as lgb
import numpy as np

from .features import DIM, FEATURE_NAMES, FEATURES_VERSION, dense, tokens
from .mail import Msg, parse

# La règle de PMG met en quarantaine dès 3 points : le modèle reste sous 2, pour ne jamais
# classer un message à lui seul.
CAP = 1.9
STRONG = CAP            # au-delà du seuil fort ; WEAK à partir du seuil faible
WEAK = 1.0


def logit(p):
    p = min(max(float(p), 1e-7), 1 - 1e-7)
    return math.log(p / (1 - p))


def to_score(p, t_low, t_high, cap=CAP):
    """0 sous t_low ; de 1 à cap entre t_low et t_high ; cap au-dessus."""
    x, a, b = logit(p), logit(t_low), logit(t_high)
    if x < a:
        return 0.0
    if x >= b:
        return cap
    return round(WEAK + (cap - WEAK) * (x - a) / (b - a), 2)


class Model:
    def __init__(self, d):
        with open(os.path.join(d, "model.json")) as f:
            self.meta = json.load(f)
        if self.meta["features_version"] != FEATURES_VERSION or self.meta["features"] != FEATURE_NAMES:
            raise RuntimeError("modèle entraîné avec d'autres variables : réentraîner")
        z = np.load(os.path.join(d, "words.npz"), allow_pickle=False)
        self.w, self.idf, self.b = z["w"], z["idf"], float(z["b"])
        assert self.w.shape == (DIM,)
        self.gbm = lgb.Booster(model_file=os.path.join(d, "trees.txt"))

    def word_logit(self, m: Msg) -> float:
        c = tokens(m)
        if not c:
            return self.b
        idx = np.fromiter(c.keys(), np.int64, len(c))
        x = (1 + np.log(np.fromiter(c.values(), np.float64, len(c)))) * self.idf[idx]
        return float(x @ self.w[idx] / (np.linalg.norm(x) or 1) + self.b)

    def score(self, raw: bytes) -> dict:
        m = parse(raw)
        wl = self.word_logit(m)
        X = np.array([[*dense(m).values(), wl]])
        c = self.gbm.predict(X, num_threads=1, pred_contrib=True)[0]
        p = 1 / (1 + math.exp(-max(min(c.sum(), 30), -30)))
        names = FEATURE_NAMES + ["mots"]
        top = [names[i] for i in np.argsort(-c[:-1])[:3] if c[i] > 0.1]
        return {"p": round(p, 5), "score": to_score(p, self.meta["t_low"], self.meta["t_high"]),
                "raisons": top}
