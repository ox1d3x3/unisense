#!/usr/bin/env python3
"""
    A slow line with a modem that keeps a long queue, for tests/freebsd/lowping.sh

    modem.py <tun of the firewall> <tun of the Internet> <Mbit/s down> <Mbit/s up> <queue in ms> <delay in ms>

    Each way is one plain queue (first in, first out) that drops what does not fit: what makes the ping of a
    home jump as soon as somebody downloads.
"""
import collections
import os
import sys
import threading
import time


def way(src, dst, mbit, queue, delay):
    rate, due, lock, line = mbit * 125000, 0.0, threading.Condition(), collections.deque()

    def send():
        while True:
            with lock:
                while not line:
                    lock.wait()
                at, pkt = line.popleft()
            wait = at - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            try:
                os.write(dst, pkt)
            except OSError:
                pass

    threading.Thread(target=send, daemon=True).start()
    while True:
        pkt = os.read(src, 65536)
        now = time.monotonic()
        start = max(now, due)
        if start - now > queue:
            continue
        due = start + len(pkt) / rate
        with lock:
            line.append((due + delay, pkt))
            lock.notify()


wan, inet = (os.open('/dev/' + x, os.O_RDWR) for x in sys.argv[1:3])
down, up, queue, delay = (float(x) for x in sys.argv[3:7])
print('modem up', flush=True)
threading.Thread(target=way, args=(inet, wan, down, queue / 1000, delay / 1000), daemon=True).start()
way(wan, inet, up, queue / 1000, delay / 1000)
