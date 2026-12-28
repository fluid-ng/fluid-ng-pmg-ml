# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Analyse d'un mail brut. Tout est borné et linéaire : l'entrée est hostile."""
import email
import email.policy
import html as htmllib
import re
import time
from dataclasses import dataclass, field
from email.header import decode_header
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

MAX_RAW = 2_000_000
MAX_TEXT = 60_000
MAX_HTML = 200_000
MAX_PARTS = 100

RE_TAG = re.compile(r"<[^<>]*>")
RE_A = re.compile(r"<a\s[^<>]*>", re.I)
RE_HREF = re.compile(r"""href\s{0,5}=\s{0,5}["']?([^"'\s>]{1,2000})""", re.I)
RE_URL = re.compile(r"https?://[^\s<>\"')\]]{3,2000}", re.I)
RE_TAGSUBJ = re.compile(r"^(?:\s{0,5}SPAM\s{0,5}:)+\s*")   # préfixe par défaut de PMG
RE_WS = re.compile(r"\s+")


@dataclass
class Msg:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    n_to: int = 0
    text: str = ""
    html: str = ""
    links: list = field(default_factory=list)        # (url, texte affiché)
    attachments: list = field(default_factory=list)  # noms de fichiers
    headers: dict = field(default_factory=dict)
    ts: int = 0


def _decode(value) -> str:
    out = []
    try:
        for part, cs in decode_header(str(value)[:4000]):
            if isinstance(part, bytes):
                try:
                    part = part.decode(cs or "utf-8", "replace")
                except LookupError:
                    part = part.decode("latin-1")
            out.append(part)
    except Exception:
        return str(value)[:4000]
    return RE_WS.sub(" ", "".join(out)).strip()


def _drop_blocks(s: str) -> str:
    """Retire <style>, <script> et commentaires sans regex quadratique."""
    for start, end in (("<!--", "-->"), ("<style", "</style"), ("<script", "</script")):
        low, out, i = s.lower(), [], 0
        if len(low) != len(s):       # certains caractères changent de longueur
            low = s
        while True:
            j = low.find(start, i)
            if j < 0:
                out.append(s[i:])
                break
            out.append(s[i:j])
            k = low.find(end, j + len(start))
            if k < 0:
                break
            i = k + len(end)
        s = " ".join(out)
    return s


def html_to_text(s: str) -> str:
    return RE_WS.sub(" ", htmllib.unescape(RE_TAG.sub(" ", _drop_blocks(s)))).strip()


def _ts(m) -> int:
    """Date de réception : le Received du haut, car Date est falsifiable."""
    now = time.time()
    cands = [str(r).rsplit(";", 1)[-1] for r in (m.get_all("Received") or [])[:1]]
    cands.append(str(m.get("Date", "")))
    for c in cands:
        try:
            t = parsedate_to_datetime(c.strip()).timestamp()
            if 6e8 < t < now + 86400:
                return int(t)
        except Exception:
            continue
    return 0


def parse(raw: bytes) -> Msg:
    raw = raw[:MAX_RAW]
    if raw.startswith(b"From "):
        raw = raw.split(b"\n", 1)[-1]
    m = email.message_from_bytes(raw, policy=email.policy.compat32)
    r = Msg(subject=RE_TAGSUBJ.sub("", _decode(m.get("Subject", ""))), ts=_ts(m))
    name, addr = parseaddr(str(m.get("From", ""))[:2000])
    r.from_name, r.from_addr = _decode(name), addr.lower()
    r.reply_to = parseaddr(str(m.get("Reply-To", ""))[:2000])[1].lower()
    to = [str(v)[:20000] for h in ("To", "Cc") for v in (m.get_all(h) or [])]
    r.n_to = sum(1 for _, a in getaddresses(to) if "@" in a)
    for h in ("Message-ID", "List-Unsubscribe", "List-Unsubscribe-Post", "List-Id",
              "In-Reply-To", "References", "Date", "MIME-Version", "X-Mailer", "User-Agent"):
        r.headers[h.lower()] = str(m.get(h, "") or "")[:2000]

    texts, htmls = [], []
    for i, p in enumerate(m.walk()):
        if i >= MAX_PARTS:
            break
        if p.is_multipart():
            continue
        try:
            fn = p.get_filename()
        except Exception:
            fn = "?"
        ct = p.get_content_type()
        if fn or p.get_content_disposition() == "attachment":
            r.attachments.append(_decode(fn or "").lower()[:200])
            continue
        if ct not in ("text/plain", "text/html"):
            continue
        try:
            data = p.get_payload(decode=True) or b""
        except Exception:
            continue
        cap = MAX_TEXT if ct == "text/plain" else MAX_HTML
        try:
            s = data[:cap * 4].decode(p.get_content_charset() or "utf-8", "replace")
        except (LookupError, ValueError):
            s = data[:cap * 4].decode("latin-1")
        (texts if ct == "text/plain" else htmls).append(s[:cap])

    r.html = "\n".join(htmls)[:MAX_HTML]
    plain = RE_WS.sub(" ", " ".join(texts)).strip()
    # Le HTML est ce que voit le destinataire : il prime, sauf s'il est vide.
    r.text = (html_to_text(r.html) or plain)[:MAX_TEXT]
    if r.html:
        clean = _drop_blocks(r.html)
        for a in RE_A.finditer(clean):
            h = RE_HREF.search(a.group())
            if h:
                shown = clean[a.end():a.end() + 400]
                cut = shown.lower().find("</a")
                shown = html_to_text(shown[:cut] if cut >= 0 else shown)
                r.links.append((htmllib.unescape(h.group(1)), shown[:200]))
            if len(r.links) >= 300:
                break
    if not r.links:
        r.links = [(u.group(), "") for _, u in zip(range(300), RE_URL.finditer(plain))]
    return r


def from_fields(subject="", body="", sender="") -> Msg:
    """Corpus CSV : seulement du texte, sans structure MIME."""
    name, addr = parseaddr(sender or "")
    body = body or ""
    text = html_to_text(body[:MAX_HTML]) if "</" in body else RE_WS.sub(" ", body[:MAX_TEXT])
    return Msg(subject=RE_WS.sub(" ", subject or "")[:4000], from_name=name,
               from_addr=addr.lower(), text=text[:MAX_TEXT])
