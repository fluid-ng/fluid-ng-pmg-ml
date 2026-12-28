# Copyright (C) 2026 Christophe BAILLON <cb@eyona.com> and <dev@fluid-ng.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Démon : garde le modèle en mémoire et note les mails reçus sur un socket Unix."""
import json
import os
import signal
import socketserver
import sys
import threading

from .mail import MAX_RAW
from .model import Model


def serve(model_dir, sock):
    state = {"m": Model(model_dir)}
    state["m"].score(b"Subject: x\n\nx")

    class H(socketserver.StreamRequestHandler):
        timeout = 5

        def handle(self):
            try:
                raw = self.rfile.read(MAX_RAW)
                r = state["m"].score(raw)
            except Exception as e:
                print("erreur :", type(e).__name__, e, file=sys.stderr, flush=True)
                r = {"erreur": type(e).__name__}
            try:
                self.wfile.write(json.dumps(r).encode())
            except OSError:
                pass

    class S(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        request_queue_size = 128

    def reload(*_):
        try:
            state["m"] = Model(model_dir)
            print("modèle rechargé", flush=True)
        except Exception as e:
            print("rechargement refusé, ancien modèle conservé :", e, file=sys.stderr, flush=True)

    if os.path.exists(sock):
        os.unlink(sock)
    with S(sock, H) as s:
        os.chmod(sock, 0o660)
        signal.signal(signal.SIGHUP, reload)
        signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=s.shutdown).start())
        print("prêt :", state["m"].meta["trained"], flush=True)
        s.serve_forever()
