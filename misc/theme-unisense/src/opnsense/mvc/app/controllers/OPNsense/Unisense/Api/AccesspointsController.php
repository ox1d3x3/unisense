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
use OPNsense\Core\Config;
use OPNsense\Unisense\AccessPoints;

/**
 * OpenWrt access points on the Network Map (scripts/unisense/accesspoints.py): who is connected to
 * which one, and how well. The key an access point gave us is never sent to the browser.
 * @package OPNsense\Unisense
 */
class AccesspointsController extends ApiControllerBase
{
    const MAX = 16;

    private function runJson($action, $params = [])
    {
        $b = new Backend();
        $out = trim((string)(count($params) ? $b->configdpRun($action, $params, false, 60) : $b->configdRun($action, false, 60)));
        $data = json_decode($out, true);
        return is_array($data) ? $data : ['ok' => false, 'error' => 'no response from configd'];
    }

    private function input($key)
    {
        $v = $this->request->getPost($key);
        if ($v === null) {
            $v = json_decode((string)$this->request->getRawBody(), true)[$key] ?? null;
        }
        return is_string($v) ? $v : '';
    }

    /** one locked change, saved once; $fn returns what the caller gets, with 'result' => 'saved' to save */
    private function change($fn, $description)
    {
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $mdl = new AccessPoints();
            $res = $fn($mdl);
            if (($res['result'] ?? '') === 'saved') {
                foreach ($mdl->performValidation() as $msg) {
                    $res = ['result' => 'failed', 'error' => (string)$msg->getMessage()];
                    break;
                }
            }
            if (($res['result'] ?? '') === 'saved') {
                $mdl->serializeToConfig(false, true);
                $cnf->save(['description' => $description]);
            }
        } catch (\Throwable $e) {
            $res = ['result' => 'failed', 'error' => $e->getMessage()];
        }
        $cnf->unlock();
        return $res;
    }

    /** a pairing code ("USAP1." and base64 JSON), as an access point shows it: line breaks do no harm */
    private static function decode($code)
    {
        $code = preg_replace('/\s+/', '', $code);
        if (strlen($code) > 2000 || strpos($code, 'USAP1.') !== 0) {
            return null;
        }
        $d = json_decode((string)base64_decode(substr($code, 6), true), true);
        foreach (['u', 'k', 'f', 'n'] as $k) {
            if (!is_array($d) || !isset($d[$k]) || !is_string($d[$k])) {
                return null;
            }
        }
        $name = trim(preg_replace('/[\x00-\x1f\x7f<>]/', '', $d['n']));
        return ['url' => $d['u'], 'secret' => $d['k'], 'fingerprint' => $d['f'], 'name' => $name === '' ? 'OpenWrt' : mb_substr($name, 0, 64)];
    }

    /** GET: the access points and their Wi-Fi devices (asks them when the last answer is older than 8 s) */
    public function statusAction()
    {
        return $this->runJson('unisense accesspoints status');
    }

    /** POST {code}: connect one; the same address again: its new key */
    public function addAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => 'POST required'];
        }
        $ap = self::decode($this->input('code'));
        if ($ap === null) {
            return ['result' => 'failed', 'reason' => 'code'];
        }
        if (strpos($ap['url'], 'https:') === 0 && $ap['fingerprint'] === '') {
            return ['result' => 'failed', 'reason' => 'code'];
        }
        $before = null;
        $res = $this->change(function ($mdl) use ($ap, &$before) {
            $n = 0;
            foreach ($mdl->aps->ap->iterateItems() as $uuid => $node) {
                $n++;
                if ((string)$node->url === $ap['url']) {
                    $before = ['secret' => (string)$node->secret, 'fingerprint' => (string)$node->fingerprint];
                    $node->secret = $ap['secret'];
                    $node->fingerprint = $ap['fingerprint'];
                    return ['result' => 'saved', 'uuid' => $uuid, 'again' => true];
                }
            }
            if ($n >= self::MAX) {
                return ['result' => 'failed', 'error' => sprintf('Up to %d access points.', self::MAX)];
            }
            $node = $mdl->aps->ap->Add();
            $node->setNodes($ap);
            return ['result' => 'saved', 'uuid' => $node->getAttributes()['uuid'], 'again' => false];
        }, 'UniSense: connected access point ' . $ap['name']);
        if ($res['result'] !== 'saved') {
            return $res;
        }
        // does it answer, with this key? If not, nothing of it stays
        $uuid = $res['uuid'];
        $status = $this->runJson('unisense accesspoints test', [$uuid]);
        $mine = null;
        foreach ($status['aps'] ?? [] as $a) {
            if (($a['id'] ?? '') === $uuid) {
                $mine = $a;
            }
        }
        if ($mine !== null && !empty($mine['ok'])) {
            return ['result' => 'saved', 'uuid' => $uuid, 'again' => $res['again'], 'status' => $status];
        }
        $this->change(function ($mdl) use ($uuid, $before) {
            foreach ($mdl->aps->ap->iterateItems() as $id => $node) {
                if ($id === $uuid && $before !== null) {
                    $node->secret = $before['secret'];
                    $node->fingerprint = $before['fingerprint'];
                }
            }
            if ($before === null) {
                $mdl->aps->ap->del($uuid);
            }
            return ['result' => 'saved'];
        }, 'UniSense: access point ' . $ap['name'] . ' did not answer');
        return ['result' => 'failed', 'reason' => 'answer', 'url' => $ap['url'], 'error' => (string)($mine['error'] ?? $status['error'] ?? '')];
    }

    /** POST {name} */
    public function renameAction($uuid = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => 'POST required'];
        }
        $name = trim($this->input('name'));
        return $this->change(function ($mdl) use ($uuid, $name) {
            foreach ($mdl->aps->ap->iterateItems() as $id => $node) {
                if ($id === $uuid) {
                    $node->name = $name;
                    return ['result' => 'saved'];
                }
            }
            return ['result' => 'failed', 'error' => 'unknown access point'];
        }, 'UniSense: renamed an access point');
    }

    /** POST: disconnect one; the names it was given are taken back when it answers */
    public function delAction($uuid = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => 'POST required'];
        }
        $known = false;
        foreach ((new AccessPoints())->aps->ap->iterateItems() as $id => $node) {
            $known = $known || $id === $uuid;
        }
        if (!$known) {
            return ['result' => 'failed', 'error' => 'unknown access point'];
        }
        $this->runJson('unisense accesspoints leave', [$uuid]);
        return $this->change(function ($mdl) use ($uuid) {
            return ['result' => $mdl->aps->ap->del($uuid) ? 'saved' : 'failed'];
        }, 'UniSense: disconnected an access point');
    }
}
