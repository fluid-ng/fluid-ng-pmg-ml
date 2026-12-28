# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
import importlib.machinery
import importlib.util
import io
import os
import re
import tarfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def receveur():
    loader = importlib.machinery.SourceFileLoader("recv", os.path.join(ROOT, "deploy", "fluid-ng-pmg-ml-receive"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("recv", loader))
    loader.exec_module(mod)
    return mod


def archive(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data, kind in entries:
            m = tarfile.TarInfo(name)
            m.type = kind
            m.size = len(data) if kind == tarfile.REGTYPE else 0
            m.linkname = "cible" if kind == tarfile.SYMTYPE else ""
            tar.addfile(m, io.BytesIO(data))
    return out.getvalue()


BON = [(n, b"x" + n.encode(), tarfile.REGTYPE) for n in ("words.npz", "trees.txt", "model.json")]


def test_modele_recu(tmp_path):
    receveur().receive(archive(BON), str(tmp_path))
    assert sorted(os.listdir(tmp_path)) == ["model.json", "trees.txt", "words.npz"]


@pytest.mark.parametrize("entries", [
    BON[:2],
    BON + [("../evasion", b"x", tarfile.REGTYPE)],
    BON + [("autre", b"x", tarfile.REGTYPE)],
    BON[:2] + [("model.json", b"", tarfile.SYMTYPE)],
    BON + [BON[0]],
])
def test_tout_le_reste_est_refuse(tmp_path, entries):
    with pytest.raises(ValueError):
        receveur().receive(archive(entries), str(tmp_path))
    assert os.listdir(tmp_path) == []


def test_le_cycle_n_entre_jamais_en_root():
    s = open(os.path.join(ROOT, "deploy", "cycle.sh")).read()
    assert "root@" not in re.sub(r"(?m)^.*refusé.*$", "", s)
    assert "rsync" not in s and "systemctl" not in s


def test_le_total_est_borne(tmp_path):
    r = receveur()
    r.MAX = 100
    big = [(n, b"x" * 40, tarfile.REGTYPE) for n in r.NAMES]
    with pytest.raises(ValueError):
        r.receive(archive(big), str(tmp_path))
    assert os.listdir(tmp_path) == []
