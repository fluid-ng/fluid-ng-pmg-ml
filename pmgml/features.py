# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Jetons hachés (modèle de mots) et variables structurelles (arbres).

Aucune variable ne lit Received, Delivered-To, X-Spam-* ou X-Proxmox-* : ces
en-têtes diffèrent entre une quarantaine et une boîte utilisateur, et le modèle
apprendrait la provenance du mail au lieu du spam.
"""
import math
import re
import zlib
from collections import Counter
from urllib.parse import urlsplit

from .mail import Msg

FEATURES_VERSION = 1
DIM = 1 << 20
MAX_WORDS = 1500

RE_WORD = re.compile(r"[^\W_]+(?:['’][^\W_]+)?|[€$£%!]", re.U)
RE_URLISH = re.compile(r"(?:https?://|www\.)\S+|[^\s@]{1,64}@\S+", re.I)
RE_NUM = re.compile(r"\d+")
RE_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
RE_MONEY = re.compile(r"[€$£]\s?\d|\d\s?(?:€|\$|£|eur\b|usd\b)", re.I)
RE_PHONE = re.compile(r"(?:\+|\b0)\d(?:[ .\-]?\d{2}){4}\b")
RE_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
RE_HIDDEN = re.compile(r"display\s{0,3}:\s{0,3}none|font-size\s{0,3}:\s{0,3}0|opacity\s{0,3}:\s{0,3}0(?![.\d])"
                       r"|visibility\s{0,3}:\s{0,3}hidden", re.I)
RE_DOMTXT = re.compile(r"\b((?:[a-z0-9-]{1,63}\.){1,4}[a-z]{2,12})\b", re.I)
RE_CYR = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
RE_LAT = re.compile(r"[a-z]", re.I)
RE_ZW = re.compile(r"[\u200b-\u200f\u2060\ufeff\u00ad\u034f]")
RE_EMOJI = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")

SLD2 = {"co", "com", "org", "net", "gov", "gouv", "ac", "edu", "asso", "or", "ne"}
FREEMAIL = {"gmail.com", "outlook.com", "outlook.fr", "hotmail.com", "hotmail.fr", "live.fr",
            "live.com", "yahoo.com", "yahoo.fr", "orange.fr", "wanadoo.fr", "free.fr", "sfr.fr",
            "laposte.net", "gmx.com", "gmx.fr", "icloud.com", "aol.com", "proton.me",
            "protonmail.com", "mail.ru", "bbox.fr"}
SHORT = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly",
         "rb.gy", "t.ly", "s.id", "shorturl.at", "lnkd.in", "urlz.fr", "qrco.de"}
EXT_BAD = (".exe", ".js", ".jse", ".vbs", ".vbe", ".scr", ".bat", ".cmd", ".lnk", ".iso", ".img",
           ".hta", ".wsf", ".ps1", ".msi", ".jar", ".one", ".vhd", ".xll")
EXT_ARC = (".zip", ".rar", ".7z", ".gz", ".tar", ".ace", ".cab")
URGENT = ("urgent", "immédiat", "dernier rappel", "dernière relance", "suspendu", "bloqué", "expire",
          "sous 24", "sous 48", "immediately", "suspended", "final notice", "within 24",
          "action required", "action requise", "verify your", "confirmer votre", "vérifier votre",
          "mettre à jour vos", "mise à jour de vos")
COMMERCIAL = ("cliquez ici", "click here", "offre exclusive", "profitez", "gratuit", "sans engagement",
              "limited time", "unsubscribe", "se désabonner", "désinscri", "devis", "prospect",
              "rendez-vous", "free", "guarantee", "garanti", "éligible", "félicitations",
              "congratulations", "winner", "gagné")
CREDENTIAL = ("mot de passe", "password", "identifiant", "carte bancaire", "credit card", "votre compte",
              "your account", "webmail", "connexion", "log in", "sign in", "carte vitale", "ameli",
              "impots", "colis", "amende", "antai", "remboursement", "refund", "virement", "iban")


def reg_domain(host: str) -> str:
    p = host.lower().strip(".").split(".")
    if len(p) >= 3 and p[-2] in SLD2 and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _h(tok: str) -> int:
    return zlib.crc32(tok.encode("utf-8", "replace")) & (DIM - 1)


def words(s: str, limit=MAX_WORDS):
    s = RE_ZW.sub("", RE_URLISH.sub(" _lien_ ", s[:40_000])).lower()
    out = []
    for m in RE_WORD.finditer(s):
        out.append(RE_NUM.sub("0", m.group())[:30])
        if len(out) >= limit:
            break
    return out


def tokens(m: Msg) -> Counter:
    c = Counter()
    for pre, ws in (("s:", words(m.subject, 60)), ("b:", words(m.text)), ("f:", words(m.from_name, 12))):
        for w in ws:
            c[_h(pre + w)] += 1
        for a, b in zip(ws, ws[1:]):
            c[_h(pre + a + " " + b)] += 1
    for w in set(words(m.subject + " " + m.text, 600)):
        if len(w) > 5:                      # morceaux : fautes volontaires, mots inconnus
            for i in range(len(w) - 3):
                c[_h("4:" + w[i:i + 4])] += 1
    return c


def _count(low, terms):
    return sum(1 for t in terms if t in low)


def dense(m: Msg) -> dict:
    fdom = m.from_addr.rsplit("@", 1)[-1] if "@" in m.from_addr else ""
    freg, floc = reg_domain(fdom), m.from_addr.split("@")[0]
    rreg = reg_domain(m.reply_to.rsplit("@", 1)[-1]) if "@" in m.reply_to else ""
    subj, text, low = m.subject, m.text, (m.subject + " " + m.text[:20_000]).lower()
    urls = [(u, t, _host(u)) for u, t in m.links if u[:4].lower() == "http"]
    hosts = [h for _, _, h in urls if h]
    regs = {reg_domain(h) for h in hosts}
    letters = [ch for ch in subj if ch.isalpha()]
    mismatch = 0
    for _, shown, h in urls:
        d = RE_DOMTXT.search(shown)
        if d and h and reg_domain(d.group(1)) != reg_domain(h):
            mismatch += 1
    mixed = sum(1 for w in (subj + " " + text[:20_000]).split()
                if RE_CYR.search(w) and RE_LAT.search(w))
    msgid = m.headers.get("message-id", "")
    mdom = reg_domain(msgid.rsplit("@", 1)[-1].strip("<> \t\r\n")) if "@" in msgid else ""
    nameaddr = re.search(r"@([\w.-]{3,100})", m.from_name)
    ext = [a for a in m.attachments]
    hl = m.html.lower()
    n_img = hl.count("<img")
    lt = len(text)
    return {
        "from_absent": float(not fdom),
        "from_freemail": float(freg in FREEMAIL),
        "from_dom_len": len(fdom),
        "from_dom_chiffres": sum(c.isdigit() for c in fdom),
        "from_dom_tirets": fdom.count("-"),
        "from_dom_niveaux": fdom.count("."),
        "from_loc_chiffres": sum(c.isdigit() for c in floc),
        "from_loc_len": len(floc),
        "from_nom_vide": float(not m.from_name),
        "from_nom_autre_adresse": float(bool(nameaddr and reg_domain(nameaddr.group(1)) != freg)),
        "replyto_autre_domaine": float(bool(rreg and rreg != freg)),
        "replyto_freemail": float(rreg in FREEMAIL and freg not in FREEMAIL),
        "msgid_absent": float(not mdom),
        "msgid_autre_domaine": float(bool(mdom and mdom != freg)),
        "date_absente": float(not m.headers.get("date")),
        "destinataires": min(m.n_to, 50),
        "desabo_entete": float(bool(m.headers.get("list-unsubscribe"))),
        "desabo_un_clic": float(bool(m.headers.get("list-unsubscribe-post"))),
        "liste": float(bool(m.headers.get("list-id"))),
        "reponse": float(bool(m.headers.get("in-reply-to") or m.headers.get("references"))),
        "faux_re": float(bool(re.match(r"\s*(re|fwd?|tr)\s?:", subj, re.I))
                         and not (m.headers.get("in-reply-to") or m.headers.get("references"))),
        "sujet_len": len(subj),
        "sujet_maj": sum(c.isupper() for c in letters) / max(len(letters), 1),
        "sujet_excl": subj.count("!") + subj.count("?"),
        "sujet_chiffres": sum(c.isdigit() for c in subj),
        "sujet_emoji": len(RE_EMOJI.findall(subj)),
        "texte_len": math.log1p(lt),
        "html_len": math.log1p(len(m.html)),
        "html_par_texte": len(m.html) / max(lt, 1) if m.html else 0.0,
        "images": min(n_img, 100),
        "image_sans_texte": float(n_img > 0 and lt < 200),
        "formulaire": float("<form" in hl),
        "texte_cache": min(len(RE_HIDDEN.findall(m.html)), 50),
        "car_invisibles": min(len(RE_ZW.findall(subj + text)), 200),
        "alphabets_melanges": min(mixed, 50),
        "liens": min(len(urls), 200),
        "liens_domaines": min(len(regs), 50),
        "liens_hors_expediteur": sum(reg_domain(h) != freg for h in hosts) / max(len(hosts), 1),
        "liens_ip": sum(bool(RE_IP.match(h)) for h in hosts),
        "liens_raccourcis": sum(reg_domain(h) in SHORT for h in hosts),
        "liens_punycode": sum("xn--" in h for h in hosts),
        "liens_trompeurs": min(mismatch, 50),
        "liens_len_max": max((len(u) for u, _, _ in urls), default=0),
        "liens_http_clair": sum(u[:5].lower() == "http:" for u, _, _ in urls) / max(len(urls), 1),
        "liens_niveaux_max": max((h.count(".") for h in hosts), default=0),
        "pj": min(len(ext), 20),
        "pj_dangereuse": sum(a.endswith(EXT_BAD) for a in ext),
        "pj_archive": sum(a.endswith(EXT_ARC) for a in ext),
        "pj_html": sum(a.endswith((".html", ".htm", ".shtml", ".svg")) for a in ext),
        "pj_pdf": sum(a.endswith(".pdf") for a in ext),
        "montants": min(len(RE_MONEY.findall(low)), 30),
        "telephones": min(len(RE_PHONE.findall(low)), 10),
        "crypto_adresse": float(bool(RE_BTC.search(text[:20_000]))),
        "mots_urgence": _count(low, URGENT),
        "mots_commerce": _count(low, COMMERCIAL),
        "mots_identifiants": _count(low, CREDENTIAL),
    }


FEATURE_NAMES = list(dense(Msg()))
