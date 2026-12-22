<?php

/*
 * Copyright (C) 2026 ox1d3x3
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Dev logs for the PHP setup scripts (run by configd, cron and the installer, as root;
 * never by the web pages). Off, a script pays one failed read of the switch file.
 * On, its output is kept as it goes out and, when it ends, "devlog.py note" records
 * what it was asked, how long it took, its exit code and what it printed.
 *
 *   unisense_devlog('setup_privacy');   first thing in a script
 *   unisense_exit(1);                   instead of exit(1), so the code is recorded
 */

function unisense_devlog($src)
{
    $db = getenv('UNISENSE_DB') ?: '/var/db/unisense';
    $on = @json_decode((string)@file_get_contents($db . '/devlog/on.json'), true);
    if (!is_array($on) || (float)($on['until'] ?? 0) <= time()) {
        return false;
    }
    $GLOBALS['unisense_devlog'] = ['out' => '', 'code' => 0, 't0' => microtime(true)];
    ob_start(function ($buf) {
        $GLOBALS['unisense_devlog']['out'] = substr($GLOBALS['unisense_devlog']['out'] . $buf, -8192);
        return $buf;
    }, 1);
    register_shutdown_function(function () use ($src) {
        while (ob_get_level() > 0) {
            ob_end_flush();
        }
        $st = $GLOBALS['unisense_devlog'];
        $code = $st['code'];
        $text = $st['out'];
        $err = error_get_last();
        if ($err !== null && in_array($err['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR])) {
            $code = 255;
            $text .= "\nPHP fatal: " . $err['message'] . ' (' . basename($err['file']) . ':' . $err['line'] . ')';
        }
        $python = getenv('UNISENSE_DEVLOG_PYTHON') ?: '/usr/local/bin/python3';
        $cmd = [$python, __DIR__ . '/devlog.py', 'note', $src, (string)$code,
            sprintf('%.1f', (microtime(true) - $st['t0']) * 1000), $text];
        foreach (array_slice($GLOBALS['argv'] ?? [], 1, 6) as $a) {
            $cmd[] = (string)$a;
        }
        exec(implode(' ', array_map('escapeshellarg', $cmd)) . ' >/dev/null 2>&1');
    });
    return true;
}

function unisense_exit($code)
{
    if (isset($GLOBALS['unisense_devlog'])) {
        $GLOBALS['unisense_devlog']['code'] = (int)$code;
    }
    exit((int)$code);
}
