/*
 * UniSense for OPNsense — QR codes for sharing a Wi-Fi network
 * (c) ox1d3x3 — BSD 2-Clause License
 *
 * UniSense.qr(text) -> SVG markup (byte mode, error correction M, up to 330 bytes: a Wi-Fi name and
 * password with every character escaped fit). Made in the browser: a password never leaves this page.
 */
(function () {
    'use strict';

    // per version (from 1): [error correction bytes per block, blocks, data bytes each, blocks, data bytes each]
    var M = [[10, 1, 16], [16, 1, 28], [26, 1, 44], [18, 2, 32], [24, 2, 43], [16, 4, 27], [18, 4, 31], [22, 2, 38, 2, 39], [22, 3, 36, 2, 37],
        [26, 4, 43, 1, 44], [30, 1, 50, 4, 51], [22, 6, 36, 2, 37], [22, 8, 37, 1, 38]];
    var ALIGN = [[], [18], [22], [26], [30], [34], [22, 38], [24, 42], [26, 46], [28, 50], [30, 54], [32, 58], [34, 62]];

    var EXP = [], LOG = [];
    (function () {
        for (var i = 0, x = 1; i < 255; i++) {
            EXP[i] = x;
            LOG[x] = i;
            x = x << 1 ^ (x > 127 ? 0x11d : 0);
        }
    })();

    function mul(a, b) {
        return a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0;
    }

    function correction(data, n) {
        var gen = [1], i, j;
        for (i = 0; i < n; i++) {
            var next = gen.concat(0);
            for (j = 0; j < gen.length; j++) {
                next[j + 1] ^= mul(gen[j], EXP[i]);
            }
            gen = next;
        }
        var rest = data.concat(new Array(n).fill(0));
        for (i = 0; i < data.length; i++) {
            var f = rest[i];
            for (j = 0; j < gen.length; j++) {
                rest[i + j] ^= mul(gen[j], f);
            }
        }
        return rest.slice(data.length);
    }

    /* the data bytes and their error correction, in the order they are drawn */
    function codewords(bytes, v) {
        var b = M[v - 1], blocks = [], total = b[1] * b[2] + (b[3] || 0) * (b[4] || 0);
        var bits = [];
        function put(value, n) {
            for (var i = n - 1; i >= 0; i--) {
                bits.push(value >> i & 1);
            }
        }
        put(4, 4);
        put(bytes.length, v < 10 ? 8 : 16);
        bytes.forEach(function (x) { put(x, 8); });
        put(0, Math.min(4, total * 8 - bits.length));
        while (bits.length % 8) {
            bits.push(0);
        }
        var data = [], i, j;
        for (i = 0; i < bits.length; i += 8) {
            data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
        }
        for (i = 0; data.length < total; i++) {
            data.push(i % 2 ? 0x11 : 0xec);
        }
        for (i = 1; i < b.length; i += 2) {
            for (j = 0; j < b[i]; j++) {
                var d = data.splice(0, b[i + 1]);
                blocks.push([d, correction(d, b[0])]);
            }
        }
        var out = [];
        [0, 1].forEach(function (part) {
            var most = Math.max.apply(null, blocks.map(function (x) { return x[part].length; }));
            for (i = 0; i < most; i++) {
                blocks.forEach(function (x) {
                    if (i < x[part].length) {
                        out.push(x[part][i]);
                    }
                });
            }
        });
        return out;
    }

    function bch(value, poly, n) {
        var x = value << n, top = 1 << n;
        for (var i = 31; i >= n; i--) {
            if (x & 1 << i) {
                x ^= poly << i - n;
            }
        }
        return value << n | x & top - 1;
    }

    var MASKS = [
        function (r, c) { return (r + c) % 2 === 0; }, function (r) { return r % 2 === 0; }, function (r, c) { return c % 3 === 0; },
        function (r, c) { return (r + c) % 3 === 0; }, function (r, c) { return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0; },
        function (r, c) { return r * c % 2 + r * c % 3 === 0; }, function (r, c) { return (r * c % 2 + r * c % 3) % 2 === 0; },
        function (r, c) { return ((r + c) % 2 + r * c % 3) % 2 === 0; }];

    function draw(words, v, mask) {
        var n = 17 + 4 * v, m = [], fixed = [], r, c, i;
        for (r = 0; r < n; r++) {
            m.push(new Array(n).fill(0));
            fixed.push(new Array(n).fill(false));
        }
        function set(row, col, on) {
            if (row >= 0 && col >= 0 && row < n && col < n) {
                m[row][col] = on ? 1 : 0;
                fixed[row][col] = true;
            }
        }
        [[0, 0], [0, n - 7], [n - 7, 0]].forEach(function (p) {
            for (r = -1; r < 8; r++) {
                for (c = -1; c < 8; c++) {
                    var in7 = r >= 0 && r < 7 && c >= 0 && c < 7;
                    set(p[0] + r, p[1] + c, in7 && (r % 6 === 0 || c % 6 === 0 || r > 1 && r < 5 && c > 1 && c < 5));
                }
            }
        });
        for (i = 8; i < n - 8; i++) {
            set(6, i, i % 2 === 0);
            set(i, 6, i % 2 === 0);
        }
        var at = v > 1 ? [6].concat(ALIGN[v - 1]) : [], last = at[at.length - 1];
        at.forEach(function (row) {
            at.forEach(function (col) {
                if (row === 6 && (col === 6 || col === last) || row === last && col === 6) {
                    return;
                }
                for (r = -2; r < 3; r++) {
                    for (c = -2; c < 3; c++) {
                        set(row + r, col + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
                    }
                }
            });
        });
        var f = bch(mask, 0x537, 10) ^ 0x5412;            // level M is 00
        for (i = 0; i < 15; i++) {
            var bit = f >> i & 1;
            set(i < 6 ? i : i < 8 ? i + 1 : n - 15 + i, 8, bit);
            set(8, i < 8 ? n - 1 - i : i < 9 ? 7 : 14 - i, bit);
        }
        set(n - 8, 8, 1);
        if (v > 6) {
            var info = bch(v, 0x1f25, 12);
            for (i = 0; i < 18; i++) {
                set(Math.floor(i / 3), n - 11 + i % 3, info >> i & 1);
                set(n - 11 + i % 3, Math.floor(i / 3), info >> i & 1);
            }
        }
        var k = 0, up = true;
        for (c = n - 1; c > 0; c -= 2) {
            if (c === 6) {
                c--;
            }
            for (i = 0; i < n; i++) {
                r = up ? n - 1 - i : i;
                for (var s = 0; s < 2; s++) {
                    if (!fixed[r][c - s]) {
                        var b = k < words.length * 8 ? words[k >> 3] >> 7 - (k & 7) & 1 : 0;
                        m[r][c - s] = b ^ (MASKS[mask](r, c - s) ? 1 : 0);
                        k++;
                    }
                }
            }
            up = !up;
        }
        return m;
    }

    /* the standard's score for how hard a picture is to read: the lowest is used */
    function score(m) {
        var n = m.length, p = 0, dark = 0;
        function line(get) {
            for (var i = 0; i < n; i++) {
                var s = '';
                for (var j = 0; j < n; j++) {
                    s += get(i, j);
                }
                (s.match(/0{5,}|1{5,}/g) || []).forEach(function (x) { p += x.length - 2; });
                for (j = 0; j < n - 10; j++) {
                    var x = s.substr(j, 11);
                    p += x === '10111010000' || x === '00001011101' ? 40 : 0;
                }
            }
        }
        line(function (i, j) { return m[i][j]; });
        line(function (i, j) { return m[j][i]; });
        for (var r = 0; r < n; r++) {
            for (var c = 0; c < n; c++) {
                dark += m[r][c];
                if (r && c && m[r][c] === m[r - 1][c] && m[r][c] === m[r][c - 1] && m[r][c] === m[r - 1][c - 1]) {
                    p += 3;
                }
            }
        }
        return p + 10 * Math.floor(Math.abs(dark * 20 - n * n * 10) / (n * n));
    }

    function qr(text) {
        var bytes = Array.prototype.slice.call(new TextEncoder().encode(text));
        var v = 1;
        while (v <= M.length && M[v - 1][1] * M[v - 1][2] + (M[v - 1][3] || 0) * (M[v - 1][4] || 0) < bytes.length + (v < 10 ? 2 : 3)) {
            v++;
        }
        if (v > M.length) {
            return '';
        }
        var words = codewords(bytes, v);
        var best = MASKS.map(function (x, i) { return draw(words, v, i); })
            .map(function (m) { return [score(m), m]; }).sort(function (a, b) { return a[0] - b[0]; })[0][1];
        var n = best.length, d = '';
        best.forEach(function (row, r) {
            for (var c = 0; c < n; c++) {
                var w = 0;
                while (c + w < n && row[c + w]) {
                    w++;
                }
                if (w) {
                    d += 'M' + (c + 4) + ' ' + (r + 4) + 'h' + w + 'v1h-' + w + 'z';
                    c += w;
                }
            }
        });
        // always black on white, with the white border readers need, in the dark theme too
        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + (n + 8) + ' ' + (n + 8) + '" shape-rendering="crispEdges" role="img" aria-label="QR code">' +
            '<path fill="#fff" d="M0 0h' + (n + 8) + 'v' + (n + 8) + 'H0z"/><path fill="#000" d="' + d + '"/></svg>';
    }

    window.UniSense = window.UniSense || {};
    window.UniSense.qr = qr;
})();
