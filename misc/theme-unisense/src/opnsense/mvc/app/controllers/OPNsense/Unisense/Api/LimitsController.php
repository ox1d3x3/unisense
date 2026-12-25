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
use OPNsense\Unisense\Limits;

/**
 * Speed limits of devices and Wi-Fi networks (model: Limits.php, work: scripts/unisense/limits.py).
 * Used by the Wi-Fi page and the Network Map.
 * @package OPNsense\Unisense
 */
class LimitsController extends ApiControllerBase
{
    private function runJson($action, $timeout = 180)
    {
        $data = json_decode(trim((string)(new Backend())->configdRun($action, false, $timeout)), true);
        return is_array($data) ? $data : ['ok' => false, 'error' => 'no response from configd'];
    }

    private function input($key)
    {
        $v = $this->request->getPost($key);
        return $v ?? json_decode((string)$this->request->getRawBody(), true)[$key] ?? null;
    }

    /** GET: {limits: [{kind, who, down, up, n}]}; n: addresses it counts for now */
    public function getAction()
    {
        return $this->runJson('unisense limits status', 30);
    }

    /** POST {kind: device|wifi, who, down, up, name}: Mbit/s, 0 for no limit that way; both 0 takes it away */
    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $in = [];
        foreach (['kind', 'who', 'down', 'up', 'name'] as $k) {
            $in[$k] = $this->input($k);
        }
        $res = $this->save($in);
        return $res['ok'] ? $this->runJson('unisense limits apply') : $res;
    }

    private function save($in)
    {
        $speeds = [];
        foreach (['down', 'up'] as $k) {
            $v = is_int($in[$k]) || (is_string($in[$k]) && ctype_digit($in[$k])) ? (int)$in[$k] : -1;
            if ($v < 0 || $v > Limits::NO_LIMIT) {
                return ['ok' => false, 'error' => 'Use a number from 1 to 4000 Mbit/s, or no limit.'];
            }
            $speeds[] = $v;
        }
        $who = is_string($in['who']) ? $in['who'] : '';
        if ($in['kind'] === 'device') {
            $who = strtolower($who);
        }
        if ($in['kind'] === 'device' ? !preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/D', $who) : ($in['kind'] !== 'wifi' || $who === '' || strlen($who) > 32)) {
            return ['ok' => false, 'error' => 'Choose a device or a Wi-Fi network.'];
        }
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $mdl = new Limits();
            $error = $mdl->put($in['kind'], $who, $speeds[0], $speeds[1]);
            if ($error === '') {
                $r = $mdl->syncAndSave(is_string($in['name']) && $in['name'] !== '' ? [$who => $in['name']] : [], false, 'UniSense: speed limit changed');
                $error = implode(' ', $r['errors']);
            }
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['ok' => false, 'error' => $e->getMessage()];
        }
        return $error === '' ? ['ok' => true] : ['ok' => false, 'error' => $error];
    }
}
