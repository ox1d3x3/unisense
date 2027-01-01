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
use OPNsense\Unisense\LowPing;

/**
 * The line test (scripts/unisense/linetest.py) and the low-ping mode (model: LowPing.php, work: lowping.py)
 * @package OPNsense\Unisense
 */
class LinetestController extends ApiControllerBase
{
    private function runJson($action, $timeout = 60)
    {
        $data = json_decode(trim((string)(new Backend())->configdRun($action, false, $timeout)), true);
        return is_array($data) ? $data : ['ok' => false, 'error' => 'no response from configd'];
    }

    private function input($key)
    {
        $v = $this->request->getPost($key);
        return $v ?? json_decode((string)$this->request->getRawBody(), true)[$key] ?? null;
    }

    /** GET: the test that runs and the last ones */
    public function statusAction()
    {
        return $this->runJson('unisense linetest status');
    }

    /** GET: the low-ping mode, the interface it is for, and what the line carried at most today */
    public function modeAction()
    {
        $res = $this->runJson('unisense lowping status');
        if (!empty($res['wan']['key'])) {
            $res['others'] = LowPing::others($res['wan']['key']);
            $res['found'] = LowPing::found($res['wan']['key']);
            $res['waiting'] = (new LowPing())->waiting();
        }
        return $res;
    }

    public function startAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense linetest start') : ['ok' => false, 'error' => 'POST required'];
    }

    public function stopAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense linetest stop') : ['ok' => false, 'error' => 'POST required'];
    }

    /** POST {on: 0|1, down, up, replace: 0|1}: kbit/s; replace: the person's own rules wait meanwhile. Switched off again at once when the Internet does not answer with it */
    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $on = in_array($this->input('on'), [1, '1', true, 'true'], true);
        $speeds = [];
        foreach (['down', 'up'] as $k) {
            $v = $this->input($k);
            $speeds[] = is_int($v) || (is_string($v) && ctype_digit($v) && strlen($v) < 10) ? (int)$v : 0;
        }
        $wan = $this->runJson('unisense lowping status')['wan']['key'] ?? '';
        if ($on && $wan === '') {
            return ['ok' => false, 'error' => 'no-internet'];
        }
        $replace = in_array($this->input('replace'), [1, '1', true, 'true'], true);
        if ($on && !$replace && LowPing::others($wan)) {
            return ['ok' => false, 'error' => 'others'];
        }
        $res = $this->change($on, $speeds, $wan, $replace);
        if (!$on || $res['ok'] || empty($res['undo'])) {
            return $res;
        }
        $back = $this->change(false, [0, 0], $wan);
        return ['ok' => false, 'error' => $res['error'], 'undone' => $back['ok']];
    }

    private function change($on, $speeds, $wan, $replace = false)
    {
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $errors = (new LowPing())->put($on, $speeds[0], $speeds[1], $wan, $replace);
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['ok' => false, 'error' => $e->getMessage()];
        }
        return count($errors) ? ['ok' => false, 'error' => implode(' ', $errors)] : $this->runJson('unisense lowping apply', 120);
    }
}
