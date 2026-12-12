#!/usr/bin/env python3
"""Punte stdin/stdout <-> TCP, pentru redirecționările `guestfwd=...-cmd:` ale QEMU.

QEMU pornește câte un proces pe conexiune. Folosire: fwd.py <gazdă> <port>
Laboratorul DJENNER o folosește doar către serviciul local `llm` (ADR-0010).
"""
import os
import selectors
import socket
import sys

host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), timeout=10)
except OSError:
    sys.exit(1)
s.settimeout(None)
sel = selectors.DefaultSelector()
sel.register(0, selectors.EVENT_READ)
sel.register(s, selectors.EVENT_READ)
open_in = True
while True:
    for key, _ in sel.select():
        if key.fileobj == 0:
            data = os.read(0, 65536)
            if not data:
                sel.unregister(0)
                open_in = False
                s.shutdown(socket.SHUT_WR)
            else:
                s.sendall(data)
        else:
            data = s.recv(65536)
            if not data:
                sys.exit(0)
            os.write(1, data)
