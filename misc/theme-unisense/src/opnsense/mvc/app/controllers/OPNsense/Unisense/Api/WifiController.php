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
use OPNsense\Unisense\Profiles;

/**
 * Lobby: Wi-Fi. The access points keep their own settings; scripts/unisense/wifi.py reads and changes
 * them there. This has a privilege of its own: seeing the Network Map does not include it.
 * @package OPNsense\Unisense
 */
class WifiController extends ApiControllerBase
{
    const POST_REQUIRED = ['ok' => false, 'error' => 'POST required'];

    private function runJson($action, $params = [], $timeout = 60)
    {
        $b = new Backend();
        $out = trim((string)(count($params) ? $b->configdpRun($action, $params, false, $timeout) : $b->configdRun($action, false, $timeout)));
        $data = json_decode($out, true);
        return is_array($data) ? $data : ['ok' => false, 'error' => 'no response from configd'];
    }

    private function input($key)
    {
        $v = $this->request->getPost($key);
        if ($v === null) {
            $v = json_decode((string)$this->request->getRawBody(), true)[$key] ?? null;
        }
        return $v;
    }

    private function word($key)
    {
        $v = $this->input($key);
        return is_string($v) ? $v : '';
    }

    /** GET: access points, Wi-Fi devices with their names, and the page's own settings */
    public function statusAction()
    {
        return $this->runJson('unisense wifi status');
    }

    /** GET: the Wi-Fi settings of the access points that may be managed, without passwords */
    public function settingsAction()
    {
        return $this->runJson('unisense wifi get');
    }

    /** GET: how the last change is doing */
    public function checkAction()
    {
        return $this->runJson('unisense wifi check');
    }

    /** GET history/<mac>/<hours>, load/<hours>, log */
    public function historyAction($mac = '', $hours = '24')
    {
        return $this->runJson('unisense wifi history', [(string)$mac, (string)(int)$hours]);
    }

    public function loadAction($hours = '24')
    {
        return $this->runJson('unisense wifi load', [(string)(int)$hours]);
    }

    public function logAction()
    {
        return $this->runJson('unisense wifi log');
    }

    /**
     * POST {aps: {uuid: {rev, ops}}}. It can hold a Wi-Fi password, so it goes to the script in a file
     * only this user and root can read, never on configd's command line, which is logged.
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return self::POST_REQUIRED;
        }
        $aps = $this->input('aps');
        $json = is_array($aps) ? json_encode(['aps' => $aps]) : false;
        if ($json === false || !count($aps) || strlen($json) > 200000) {
            return ['ok' => false, 'error' => 'nothing to change'];
        }
        $file = tempnam('/tmp', 'unisense-wifi-');
        if ($file === false) {
            return ['ok' => false, 'error' => 'no space'];
        }
        try {
            chmod($file, 0600);
            if (file_put_contents($file, $json) !== strlen($json)) {
                return ['ok' => false, 'error' => 'no space'];
            }
            return $this->runJson('unisense wifi apply', [$file]);
        } finally {
            if (file_exists($file)) {
                unlink($file);
            }
        }
    }

    /** POST {ap, net}: one password, for "Show" and "Share" */
    public function keyAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi key', [$this->word('ap'), $this->word('net')]) : self::POST_REQUIRED;
    }

    /** POST {ap, do}: find (its lights blink), dark, lights, wifi (restarts only that), log (its last lines) */
    public function toolAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi tool', [$this->word('ap'), $this->word('do')]) : self::POST_REQUIRED;
    }

    /** GET: new versions of UniWRT and OpenWrt, as far as the access points know */
    public function updatesAction()
    {
        return $this->runJson('unisense wifi updates');
    }

    /** POST {ap, do}: status, check (look again), start (install the new UniWRT) */
    public function updateAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi update', [$this->word('ap'), $this->word('do')]) : self::POST_REQUIRED;
    }

    /** POST {ap}: its settings in one file (with Wi-Fi passwords), handed on and not kept here */
    public function backupAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi backup', [$this->word('ap')], 90) : self::POST_REQUIRED;
    }

    /** POST {mac}: disconnects a device once */
    public function kickAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi kick', [$this->word('mac')]) : self::POST_REQUIRED;
    }

    /** POST {mac}: why is this device slow? It listens and pings for a few seconds */
    public function whyAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi why', [$this->word('mac')]) : self::POST_REQUIRED;
    }

    /**
     * POST {ssid, days, on, off, hours, until, from}: when this network is on. days ("12345", 1 is Monday) with
     * on and off ("07:00"), and/or an end: hours from now, or until (seconds since 1970). Nothing of it: always.
     * from: the network's name so far (it is being renamed, both keep the times until "from" is cleared)
     */
    public function timesAction()
    {
        if (!$this->request->isPost()) {
            return self::POST_REQUIRED;
        }
        $in = [];
        foreach (['ssid', 'days', 'on', 'off', 'from'] as $k) {
            $in[$k] = $this->word($k);
        }
        foreach (['hours', 'until'] as $k) {
            $v = $this->input($k);
            $in[$k] = is_int($v) && $v > 0 ? $v : 0;
        }
        $r = $this->saveTimes($in);
        if ($r['ok'] && $this->input('wait') !== true) {        // wait: the page switches it itself, right after this
            (new Backend())->configdRun('unisense profiles tick', true);
        }
        return $r;
    }

    private function saveTimes($in)
    {
        if ($in['ssid'] === '' || $in['hours'] > 24 * 366) {
            return ['ok' => false, 'error' => 'nothing to change'];
        }
        $weekly = $in['on'] !== '' || $in['off'] !== '';
        if ($weekly && ($in['on'] === '' || $in['off'] === '' || $in['days'] === '')) {
            return ['ok' => false, 'error' => $in['days'] === '' ? 'Choose at least one day.' : 'Choose both times.'];
        }
        $until = $in['hours'] ? time() + $in['hours'] * 3600 : $in['until'];
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $aps = new AccessPoints();
            $row = null;
            $from = null;
            foreach ($aps->times->time->iterateItems() as $uuid => $node) {
                if ((string)$node->ssid === $in['ssid']) {
                    $row = $node;
                } elseif ($in['from'] !== '' && (string)$node->ssid === $in['from']) {
                    $from = $node;
                }
            }
            if ($from !== null) {
                $weekly = (string)$from->on !== '';
                $in = array_merge($in, ['days' => (string)$from->days, 'on' => (string)$from->on, 'off' => (string)$from->off]);
                $until = (int)(string)$from->until;
            } elseif ($in['from'] !== '') {
                $cnf->unlock();
                return ['ok' => true];          // it had no times
            }
            if (!$weekly && !$until) {
                if ($row !== null) {
                    $aps->times->time->del($row->getAttributes()['uuid']);
                }
            } else {
                $row = $row ?? $aps->times->time->add();
                $row->ssid = $in['ssid'];
                $row->days = $weekly ? $in['days'] : '';
                $row->on = $weekly ? $in['on'] : '';
                $row->off = $weekly ? $in['off'] : '';
                $row->until = $until ? (string)$until : '';
            }
            foreach ($aps->performValidation() as $msg) {
                if (strpos($msg->getField(), 'times.') !== false) {
                    $cnf->unlock();
                    return ['ok' => false, 'error' => $msg->getMessage()];
                }
            }
            $aps->serializeToConfig(false, true);
            $cnf->save(['description' => 'UniSense: when a Wi-Fi network is on']);
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['ok' => false, 'error' => $e->getMessage()];
        }
        return ['ok' => true, 'until' => $until];
    }

    /**
     * POST {ap, dark_from, dark_to, restart_day, restart_at}: its lights off between two times ("22:00", "07:00"), and
     * a restart once a week (day 1 is Monday). Empty ones: not any more
     */
    public function careAction()
    {
        if (!$this->request->isPost()) {
            return self::POST_REQUIRED;
        }
        $in = [];
        foreach (['dark_from', 'dark_to', 'restart_day', 'restart_at'] as $k) {
            $in[$k] = $this->word($k);
        }
        if (($in['dark_from'] === '') !== ($in['dark_to'] === '') || ($in['restart_day'] === '') !== ($in['restart_at'] === '')) {
            return ['ok' => false, 'error' => 'Choose both times.'];
        }
        if ($in['dark_from'] !== '' && $in['dark_from'] === $in['dark_to']) {
            return ['ok' => false, 'error' => 'Choose two different times.'];
        }
        $uuid = $this->word('ap');
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $aps = new AccessPoints();
            $row = null;
            foreach ($aps->aps->ap->iterateItems() as $id => $node) {
                $row = $id === $uuid ? $node : $row;
            }
            if ($row === null) {
                $cnf->unlock();
                return ['ok' => false, 'error' => 'unknown access point'];
            }
            foreach ($in as $k => $v) {
                $row->$k = $v;
            }
            foreach ($aps->performValidation() as $msg) {
                if (preg_match('/\\.(dark_from|dark_to|restart_day|restart_at)$/', $msg->getField())) {
                    $cnf->unlock();
                    return ['ok' => false, 'error' => $msg->getMessage()];
                }
            }
            $aps->serializeToConfig(false, true);
            $cnf->save(['description' => 'UniSense: lights and restart of an access point']);
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['ok' => false, 'error' => $e->getMessage()];
        }
        (new Backend())->configdRun('unisense profiles tick', true);
        return ['ok' => true];
    }

    /** POST {ap, radio}: other networks nearby (the radio leaves its channel for a moment) */
    public function scanAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi scan', [$this->word('ap'), $this->word('radio')], 90) : self::POST_REQUIRED;
    }

    /** POST {ap} */
    public function rebootAction()
    {
        return $this->request->isPost() ? $this->runJson('unisense wifi reboot', [$this->word('ap')]) : self::POST_REQUIRED;
    }

    /** POST {wifi_block, history, roam, ev_wifi}: the ones that are given, as "1" or "0" */
    public function optionsAction()
    {
        if (!$this->request->isPost()) {
            return self::POST_REQUIRED;
        }
        $set = [];
        foreach (['wifi_block', 'history', 'roam', 'ev_wifi'] as $k) {
            $v = $this->input($k);
            if ($v !== null) {
                $set[$k] = in_array($v, ['1', 1, true], true) ? '1' : '0';
            }
        }
        if (!count($set)) {
            return ['ok' => false, 'error' => 'nothing to change'];
        }
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $aps = new AccessPoints();
            $profiles = new Profiles();
            foreach ($set as $k => $v) {
                if ($k === 'ev_wifi') {
                    $profiles->$k = $v;
                } else {
                    $aps->$k = $v;
                }
            }
            $aps->serializeToConfig(false, true);
            if (isset($set['ev_wifi'])) {
                $profiles->serializeToConfig(false, true);
            }
            $cnf->save(['description' => 'UniSense: Wi-Fi page settings']);
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['ok' => false, 'error' => $e->getMessage()];
        }
        (new Backend())->configdRun('unisense profiles tick', true);
        return ['ok' => true];
    }
}
