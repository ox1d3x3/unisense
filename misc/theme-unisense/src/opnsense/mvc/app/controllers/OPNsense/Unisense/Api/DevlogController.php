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

namespace OPNsense\Unisense\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * UniSense dev logs: a recorder for troubleshooting, on for 1, 6 or 24 hours.
 * The tools record themselves (scripts/unisense/devlog.py); this controller
 * turns it on and off, passes the browser's events on and hands out the
 * export. Everything goes through configd: the GUI can run as a user that
 * cannot open the recorder's folder (System: Settings: Administration).
 * @package OPNsense\Unisense
 */
class DevlogController extends ApiControllerBase
{
    const BATCH_MAX = 200;
    const CHUNK = 3000;             // configd reads one 4 KB message per call
    const CALLS_MAX = 40;           // a batch is 200 events at most; most carry a few

    private function answer($raw)
    {
        $out = json_decode(trim((string)$raw), true);
        if (!is_array($out)) {
            return ['ok' => false, 'error' => trim((string)$raw) === '' ? 'no answer from configd (try: service configd restart)' : 'unexpected answer from configd'];
        }
        return $out;
    }

    /** on or off: every page asks (at most every two minutes per tab) */
    public function stateAction()
    {
        return $this->answer((new Backend())->configdRun('unisense devlog state', false, 20));
    }

    public function statusAction()
    {
        return $this->answer((new Backend())->configdRun('unisense devlog status', false, 30));
    }

    public function startAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        $hours = (string)$this->request->getPost('hours', null, '');
        if (!in_array($hours, ['1', '6', '24'], true)) {
            return ['ok' => false, 'error' => 'hours must be 1, 6 or 24'];
        }
        return $this->answer((new Backend())->configdpRun('unisense devlog start', [$hours], false, 30));
    }

    public function stopAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        return $this->answer((new Backend())->configdRun('unisense devlog stop', false, 30));
    }

    public function clearAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        return $this->answer((new Backend())->configdRun('unisense devlog clear', false, 30));
    }

    public function exportAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        $anon = (string)$this->request->getPost('anon', null, '1') === '0' ? '0' : '1';
        // built in the background (a long recording can take minutes); the page follows status()['job']
        return $this->answer((new Backend())->configdpRun('unisense devlog export_start', [$anon], false, 30));
    }

    /** how much space the logs may use: 20, 100, 500 or 2000 MB, or 0 for no limit */
    public function sizeAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        $mb = (string)$this->request->getPost('mb', null, '');
        if (!in_array($mb, ['20', '100', '500', '2000', '0'], true)) {
            return ['ok' => false, 'error' => 'size must be 20, 100, 500, 2000 or 0 (no limit)'];
        }
        return $this->answer((new Backend())->configdpRun('unisense devlog size', [$mb], false, 30));
    }

    /** the archive export made: /api/unisense/devlog/download/<name> */
    public function downloadAction($name = '')
    {
        $name = (string)$name;
        if (!preg_match('/^unisense-devlog-\d{8}-\d{6}\.tar\.gz$/', $name)) {
            $this->response->setStatusCode(404, 'Not Found');
            return ['ok' => false, 'error' => 'no such export'];
        }
        // in pieces of 4 MB through configd, into a temporary stream (memory up to 8 MB, then a temp file)
        $stream = fopen('php://temp/maxmemory:8388608', 'w+b');
        $offset = 0;
        $size = null;
        do {
            $out = $this->answer((new Backend())->configdpRun('unisense devlog fetch', [$name, (string)$offset], false, 120));
            $data = empty($out['ok']) ? false : base64_decode((string)($out['data'] ?? ''), true);
            if ($data === false || (int)($out['offset'] ?? -1) !== $offset) {
                fclose($stream);
                $this->response->setStatusCode(404, 'Not Found');
                return ['ok' => false, 'error' => $out['error'] ?? 'no such export'];
            }
            fwrite($stream, $data);
            $size = (int)$out['size'];
            $offset = (int)$out['next'];
        } while ($offset < $size && strlen($data) > 0);
        rewind($stream);
        $this->response->setContentType('application/gzip');
        $this->response->setRawHeader('Content-Disposition: attachment; filename=' . $name);
        $this->response->setRawHeader('Content-length: ' . $offset);
        $this->response->setRawHeader('Pragma: no-cache');
        $this->response->setRawHeader('Expires: 0');
        $this->response->setContent($stream, true);      // bytes as they are (like core's backup download)
    }

    private function clip($value, $max)
    {
        $value = is_scalar($value) ? (string)$value : '';
        $value = preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', ' ', $value);
        return mb_strcut($value, 0, $max, 'UTF-8');     // bytes, never half a character
    }

    private static function b64url($text)
    {
        return rtrim(strtr(base64_encode($text), '+/', '-_'), '=');
    }

    /** what the browser saw: script errors, failed or slow API calls, page loads */
    public function clientAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        $events = json_decode((string)$this->request->getPost('events', null, ''), true);
        if (!is_array($events)) {
            return ['ok' => false, 'error' => 'events must be a JSON list'];
        }
        $types = ['error', 'rejection', 'console', 'api', 'page'];
        $rows = [];
        foreach (array_slice($events, 0, self::BATCH_MAX) as $e) {
            if (!is_array($e) || !in_array($e['type'] ?? '', $types, true)) {
                continue;
            }
            $row = ['type' => $e['type']];
            if (isset($e['t']) && is_numeric($e['t'])) {
                $row['t'] = round((float)$e['t'] / 1000, 3);
            }
            // sizes that keep one event well inside one configd message
            foreach (['msg' => 500, 'url' => 200, 'method' => 8, 'where' => 200, 'trace' => 900, 'page' => 200] as $k => $max) {
                if (isset($e[$k]) && $e[$k] !== '') {
                    $v = $this->clip($e[$k], $max * 2);
                    if ($k === 'url' || $k === 'page') {
                        // the path only: query strings can carry search terms and tokens
                        $v = (string)strtok($v, '?#');
                    }
                    $row[$k] = $this->clip($v, $max);
                }
            }
            foreach (['status', 'ms'] as $k) {
                if (isset($e[$k]) && is_numeric($e[$k])) {
                    $row[$k] = round((float)$e[$k], 1);
                }
            }
            // one event must fit one configd message: shorten the trace, then the message
            foreach ([['trace', 300], ['trace', 0], ['msg', 200], ['where', 0]] as [$k, $max]) {
                if (strlen(self::b64url(json_encode([$row], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE))) <= self::CHUNK) {
                    break;
                }
                if ($max === 0) {
                    unset($row[$k]);
                } elseif (isset($row[$k])) {
                    $row[$k] = $this->clip($row[$k], $max);
                }
            }
            $rows[] = $row;
        }
        $kept = 0;
        $calls = 0;
        $on = true;
        $chunk = [];
        $flush = function () use (&$chunk, &$kept, &$calls, &$on) {
            if (!count($chunk) || $calls >= self::CALLS_MAX || !$on) {
                $chunk = [];
                return;
            }
            $calls++;
            $json = json_encode($chunk, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
            $out = $this->answer((new Backend())->configdpRun('unisense devlog client', [self::b64url($json)], false, 20));
            $kept += (int)($out['kept'] ?? 0);
            if (isset($out['on']) && $out['on'] === false) {
                $on = false;
            }
            $chunk = [];
        };
        foreach ($rows as $row) {
            $try = $chunk;
            $try[] = $row;
            $size = strlen(self::b64url(json_encode($try, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)));
            if ($size > self::CHUNK && count($chunk)) {
                $flush();
                $try = [$row];
            }
            $chunk = $try;
        }
        $flush();
        return ['ok' => true, 'on' => $on, 'kept' => $kept];
    }
}
