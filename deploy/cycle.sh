#!/bin/bash
# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
# Chaque nuit : cycle.sh nuit      Chaque semaine : cycle.sh semaine
# NODES="fluid-ng-pmg-ml-push@pmg1 fluid-ng-pmg-ml-push@pmg2" pour déployer après acceptation.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=venv/bin/python
exec 9>.cycle.lock; flock -n 9 || { echo "déjà en cours"; exit 0; }
case "${1:-}" in
  nuit)
    $PY -m pmgml collect
    $PY -m pmgml triage ;;
  semaine)
    $PY -m pmgml purge --days 90
    rm -rf model.new
    $PY -m pmgml train --days 90 --out model.new
    $PY -m pmgml promote --new model.new --current model   # s'arrête ici si refusé
    for n in ${NODES:-}; do
      case "$n" in root@*) echo "refusé : $n, utiliser le compte fluid-ng-pmg-ml-push" >&2; exit 2 ;; esac
      # La clé de ce compte n'exécute que fluid-ng-pmg-ml-receive : ni terminal, ni autre commande.
      tar -C model -cf - words.npz trees.txt model.json | ssh -o BatchMode=yes "$n"
    done ;;
  *) echo "usage : $0 nuit|semaine" >&2; exit 2 ;;
esac
