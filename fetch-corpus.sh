#!/bin/bash
# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
# Télécharge les corpus publics utilisables commercialement. Besoin de : curl, 7z, tar, bzip2
set -euo pipefail
D="${1:-corpus}"
SOMMES="$(cd "$(dirname "$0")" && pwd)/corpus.sha256"
mkdir -p "$D"; cd "$D"
get() {
  [ -s "$2" ] || { curl -fL --retry 3 -A fluid-ng-pmg-ml-fetch -o "$2.part" "$1" && mv "$2.part" "$2"; } ||
    { echo "téléchargement échoué : $1" >&2; exit 1; }
  verifie "$2"
}
# L'empreinte SHA-256 de chaque fichier doit être celle relevée le 2026-12-28 : sinon on s'arrête.
verifie() {
  local f="${1##*/}" attendu
  attendu=$(awk -v f="$f" '$2 == f {print $1}' "$SOMMES")
  [ -n "$attendu" ] || { echo "pas de somme pour $f" >&2; exit 1; }
  echo "$attendu  $1" | sha256sum -c --quiet - || { echo "somme fausse : $1 (effacer le fichier, puis relever la somme à neuf)" >&2; exit 1; }
}

# Spam récent (untroubled.org, sans restriction, attribution demandée). Les mois clos seulement : le mois
# en cours change chaque jour et son empreinte avec lui.
mkdir -p untroubled
for f in 2024 2025 2026-{01..11}; do
  get "https://untroubled.org/spam/$f.7z" "$f.7z"
  7z x -y -aoa "-ountroubled/$f" "$f.7z" >/dev/null
done

# Ham et spam bruts, anciens (SpamAssassin)
mkdir -p sa
for f in 20030228_easy_ham 20030228_easy_ham_2 20030228_hard_ham 20030228_spam 20050311_spam_2; do
  get "https://spamassassin.apache.org/old/publiccorpus/$f.tar.bz2" "$f.tar.bz2"
  mkdir -p "sa/$f"; tar -xjf "$f.tar.bz2" -C "sa/$f" --no-same-owner
done
find sa -name cmds -delete

