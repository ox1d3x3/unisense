#!/usr/bin/env python3
"""load.py serve <port> | load.py down|up <address> <port> <connections> <seconds>: prints Mbit/s (tests/freebsd/lowping.sh)"""
import socket
import sys
import threading
import time

BLOCK = b'\0' * 65536


def serve(port):
    s = socket.create_server(('', port), backlog=64)

    def one(c):
        try:
            if c.recv(1) == b'd':
                while True:
                    c.sendall(BLOCK)
            while c.recv(65536):
                pass
        except OSError:
            pass
        c.close()
    while True:
        threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()


def load(kind, address, port, n, secs):
    count, end = [0] * n, time.monotonic() + secs

    def one(i):
        try:
            c = socket.create_connection((address, port), 10)
            c.settimeout(5)
            c.sendall(kind[:1].encode())
            while time.monotonic() < end:
                count[i] += len(c.recv(65536)) if kind == 'down' else c.send(BLOCK[:16384])
            c.close()
        except OSError as e:
            print(e, file=sys.stderr)
    t = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    [x.start() for x in t]
    time.sleep(2)
    a, at = sum(count), time.monotonic()
    [x.join() for x in t]
    print('%.1f' % ((sum(count) - a) * 8e-6 / (time.monotonic() - at)))


if sys.argv[1] == 'serve':
    serve(int(sys.argv[2]))
load(sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5]))
