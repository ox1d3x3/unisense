#!/usr/bin/env python3
"""UniSense's QR codes (www/js/unisense/qr.js), read back with a decoder that knows nothing of them (ZXing).
Every size from 1 to 13, a real Wi-Fi code with characters that need escaping, and one that is too long.

    python3 tests/test-qr.py        (needs node, numpy and zxing-cpp)
"""
import json
import re
import subprocess
import sys
from pathlib import Path

import numpy as np
import zxingcpp

JS = Path(__file__).resolve().parents[1] / 'misc/theme-unisense/src/opnsense/www/js/unisense/qr.js'
ROOM = [14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331]      # bytes at level M, from the standard
texts = [('size %d, full' % (i + 1), ''.join(chr(33 + (i * 7 + k * 5) % 90) for k in range(n))) for i, n in enumerate(ROOM)]
texts += [('size %d, one byte over the smaller one' % (i + 2), 'x' * (n + 1)) for i, n in enumerate(ROOM[:-1])]
texts += [('a Wi-Fi network', 'WIFI:T:WPA;S:Mo\\;s \\"Café\\";P:p\\\\a\\,ss\\:word 1;;')]
run = 'global.window = {}; require(process.argv[1]); console.log(JSON.stringify(JSON.parse(process.argv[2]).map(window.UniSense.qr)))'
svgs = json.loads(subprocess.run(['node', '-e', run, str(JS), json.dumps([x for _, x in texts] + ['y' * 332])], capture_output=True, text=True, check=True).stdout)
ok = bad = 0
for (name, text), svg in zip(texts, svgs):
    n = int(re.search(r'viewBox="0 0 (\d+)', svg).group(1))
    img = np.full((n, n), 255, np.uint8)
    for c, r, w in re.findall(r'M(\d+) (\d+)h(\d+)v1', svg):
        img[int(r), int(c):int(c) + int(w)] = 0
    read = zxingcpp.read_barcodes(np.kron(img, np.ones((4, 4), np.uint8)))
    got = read[0].text if read else ''
    if got == text and read[0].ec_level == 'M':
        ok += 1
        print('  ok  ', name, '(%d x %d)' % (n - 8, n - 8))
    else:
        bad += 1
        print('  FAIL', name, repr(got)[:80])
if svgs[-1] == '':
    ok += 1
    print('  ok   too long: none')
else:
    bad += 1
    print('  FAIL too long')
print('%d passed, %d failed' % (ok, bad))
sys.exit(1 if bad else 0)
