# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Corpus dans un fichier SQLite : dédoublonnage, étiquettes, purge."""
import csv
import hashlib
import json
import mailbox
import os
import sqlite3
import sys
import time
import zlib

import numpy as np

from .features import words
from .mail import Msg, from_fields, parse

LABELS = {"ham": 0, "spam": 1}
BANDS, ROWS = 4, 5
_rng = np.random.default_rng(20261225)
_A = _rng.integers(1, 2**31 - 1, BANDS * ROWS, dtype=np.uint64) | np.uint64(1)
_B = _rng.integers(0, 2**31 - 1, BANDS * ROWS, dtype=np.uint64)
_P = np.uint64(2**31 - 1)


def signature(m: Msg) -> bytes:
    """MinHash : repère les variantes d'une même campagne."""
    w = words(m.subject + " " + m.text, 800)
    if len(w) < 8:
        return b""
    sh = np.array(list({zlib.crc32(" ".join(w[i:i + 3]).encode()) for i in range(len(w) - 2)}),
                  dtype=np.uint64) % _P
    return ((sh[:, None] * _A + _B) % _P).min(axis=0).astype(np.uint32).tobytes()


class Store:
    def __init__(self, path):
        new = not os.path.exists(path)
        self.db = sqlite3.connect(path)
        if new:
            os.chmod(path, 0o600)
        self.db.execute("PRAGMA secure_delete=ON")
        self.db.execute("""CREATE TABLE IF NOT EXISTS msg(
            id TEXT PRIMARY KEY, label INT, source TEXT, own INT, ts INT, added INT,
            text_only INT, sig BLOB, data BLOB)""")
        self.db.execute("CREATE TABLE IF NOT EXISTS ref(id TEXT PRIMARY KEY, added INT, sig BLOB, data BLOB)")
        from .reports import init
        init(self)

    def add(self, m: Msg, blob: bytes, label, source, own, text_only=False, ts=0) -> str:
        key = "\0".join([m.from_addr, m.subject, m.text, *sorted(m.attachments)])
        i = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]
        old = self.db.execute("SELECT label, own FROM msg WHERE id=?", (i,)).fetchone()
        if old and (old[1] > own or old[0] == label):
            return "doublon"
        self.db.execute("INSERT OR REPLACE INTO msg VALUES(?,?,?,?,?,?,?,?,?)",
                        (i, label, source, int(own), ts or m.ts, int(time.time()), int(text_only),
                         signature(m), zlib.compress(blob)))
        return "conflit" if old else "ajouté"

    def import_path(self, path, label, source, own):
        n = {"ajouté": 0, "doublon": 0, "conflit": 0, "ignoré": 0}
        for raw in iter_raw(path):
            try:
                m = parse(raw)
                ok = m.from_addr or m.subject
                n[self.add(m, raw, LABELS[label], source, own) if ok else "ignoré"] += 1
            except Exception as e:
                n["ignoré"] += 1
                print("ignoré :", type(e).__name__, file=sys.stderr)
        self.db.commit()
        return n

    def import_reference(self, path):
        """Hams de contrôle : jamais appris, servent à accepter ou refuser un modèle."""
        n = 0
        for raw in iter_raw(path):
            m = parse(raw)
            if m.from_addr or m.subject:
                i = hashlib.sha256(raw).hexdigest()[:16]
                n += self.db.execute("INSERT OR IGNORE INTO ref VALUES(?,?,?,?)",
                                     (i, int(time.time()), signature(m), zlib.compress(raw))).rowcount
        self.db.commit()
        return n

    def import_csv(self, path, source, limit=0):
        """CSV Zenodo 8339691 : subject, body, label (1 = indésirable) et parfois sender."""
        csv.field_size_limit(50_000_000)
        n = {"ajouté": 0, "doublon": 0, "conflit": 0, "ignoré": 0}
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(x.replace("\0", "") for x in f):
                lab = (row.get("label") or "").strip()
                if lab not in ("0", "1", "0.0", "1.0") or not row.get("body"):
                    n["ignoré"] += 1
                    continue
                d = {"subject": row.get("subject") or "", "body": row["body"], "sender": row.get("sender") or ""}
                n[self.add(from_fields(**d), json.dumps(d).encode(), int(lab[0]), source, False, True)] += 1
                if limit and n["ajouté"] >= limit:
                    break
        self.db.commit()
        return n

    def load(self, blob, text_only) -> Msg:
        b = zlib.decompress(blob)
        return from_fields(**json.loads(b)) if text_only else parse(b)

    def rows(self, days=None):
        """days : ne garde de tes mails que les N derniers jours (les publics restent)."""
        since = int(time.time() - days * 86400) if days else 0
        yield from self.db.execute(
            """SELECT id,label,source,own,ts,text_only,sig,data FROM msg
               WHERE own=0 OR (CASE WHEN ts>0 THEN ts ELSE added END) >= ? ORDER BY id""", (since,))

    def export(self, out, days):
        n = 0
        for lab in LABELS:
            os.makedirs(os.path.join(out, lab), mode=0o700, exist_ok=True)
        for i, lab, _, own, _, text_only, _, blob in self.rows(days):
            if own and not text_only:
                with open(os.path.join(out, ("ham", "spam")[lab], i + ".eml"), "wb") as f:
                    f.write(zlib.decompress(blob))
                    n += 1
        return n

    def stats(self):
        return self.db.execute("""SELECT source, own, label, count(*), min(nullif(ts,0)), max(ts)
            FROM msg GROUP BY 1,2,3 ORDER BY 2 DESC,1,3""").fetchall()

    def purge(self, days=None, source=None):
        if days is None and source is None:
            raise ValueError("préciser une durée ou une source")
        q, a = "DELETE FROM msg WHERE 1", []
        if days is not None:                 # rétention : ne vise que tes propres mails
            q, a = q + " AND own=1 AND added<?", a + [int(time.time() - days * 86400)]
        if source is not None:
            q, a = q + " AND source=?", a + [source]
        n = self.db.execute(q, a).rowcount
        if days is not None:
            n += self.db.execute("DELETE FROM cand WHERE decision IS NULL AND added<?", a[:1]).rowcount
            self.db.execute("DELETE FROM vote WHERE id NOT IN (SELECT id FROM cand)")
        self.db.commit()
        self.db.execute("VACUUM")
        return n


def iter_raw(path):
    if os.path.isfile(path):
        with open(path, "rb") as f:
            head = f.read(5)
        if head == b"From " and not path.endswith((".eml", ".txt")):
            for k in (mb := mailbox.mbox(path, create=False)).keys():
                yield mb.get_bytes(k)
            return
        yield open(path, "rb").read(5_000_000)
        return
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(root, f)
            if f.startswith(".") or f.endswith((".json", ".7z", ".bz2")) or os.path.islink(p):
                continue
            with open(p, "rb") as fh:
                yield fh.read(5_000_000)


def groups(sigs, ids):
    """Union-find sur les bandes MinHash. Renvoie un numéro de groupe par message."""
    parent = list(range(len(ids)))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    seen = {}
    for i, s in enumerate(sigs):
        if not s:
            continue
        for b in range(BANDS):
            k = (b, s[b * ROWS * 4:(b + 1) * ROWS * 4])
            j = seen.setdefault(k, i)
            if j != i:
                parent[find(i)] = find(j)
    return np.array([find(i) for i in range(len(ids))])
