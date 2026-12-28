<?php

/*
 * Copyright (C) 2026 Ox1d3x3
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
use OPNsense\Unisense\Shield;

/**
 * UniSense Shield: country blocking, threat lists, blocks and alerts
 * (configd: "unisense shield ...", firewall rules: models/OPNsense/Unisense/Shield.php)
 * @package OPNsense\Unisense
 */
class ShieldController extends ApiControllerBase
{
    const FIELDS = ['enabled', 'countries', 'feeds', 'allowlist', 'vtkey', 'abuseipdbkey', 'autolookup', 'ids', 'ids_mute'];

    private function runJson($action, $timeout = 60)
    {
        $out = trim((new Backend())->configdRun($action, false, $timeout));
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['ok' => false, 'error' => $out === '' ? 'no response from configd' : substr($out, 0, 300)];
        }
        return $data;
    }

    private function settings($mdl = null)
    {
        $mdl = $mdl ?? new Shield();
        $list = function ($v) {
            return array_values(array_filter(explode(',', (string)$v), 'strlen'));
        };
        return [
            'enabled' => (string)$mdl->enabled === '1',
            'countries' => $list($mdl->countries),
            'feeds' => $list($mdl->feeds),
            'allowlist' => $list($mdl->allowlist),
            // keys are never sent back to the browser
            'vtkey' => (string)$mdl->vtkey !== '',
            'abuseipdbkey' => (string)$mdl->abuseipdbkey !== '',
            // look alert addresses up by themselves when a key is set (the manual check always does)
            'autolookup' => (string)$mdl->autolookup !== '0',
            // Suricata's alerts: mine | all | off, and the rules not to hear about
            'ids' => (string)$mdl->ids ?: 'mine',
            'ids_mute' => $list($mdl->ids_mute),
        ];
    }

    /**
     * save settings, update the firewall rules, reload pf, refill the tables
     * @param callable $change function (array $settings): array $settings
     */
    private function change($change, $description)
    {
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $mdl = new Shield();
            $before = $this->settings($mdl);
            $new = $change($before);
            $set = [];
            foreach (self::FIELDS as $f) {
                if (!array_key_exists($f, $new)) {
                    continue;
                }
                $v = $new[$f];
                if (in_array($f, ['vtkey', 'abuseipdbkey'])) {
                    if (!is_string($v)) {
                        continue;     // true/false from settings(): unchanged
                    }
                    $set[$f] = trim($v);
                } elseif ($f === 'enabled' || $f === 'autolookup') {
                    $set[$f] = !empty($v) && $v !== '0' ? '1' : '0';
                } else {
                    $v = is_array($v) ? $v : explode(',', (string)$v);
                    $v = array_values(array_unique(array_filter(array_map('trim', $v), 'strlen')));
                    if ($f === 'countries') {
                        $v = array_map('strtoupper', $v);
                        sort($v);
                    }
                    $set[$f] = implode(',', $v);
                }
            }
            $mdl->setNodes($set);
            $validations = [];
            foreach ($mdl->performValidation() as $msg) {
                $validations['shield.' . $msg->getField()] = $msg->getMessage();
            }
            if (count($validations)) {
                $cnf->unlock();
                return ['result' => 'failed', 'validations' => $validations];
            }
            $res = $mdl->syncAndSave(false, $description);
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['result' => 'failed', 'error' => $e->getMessage()];
        }
        if (count($res['errors'])) {
            return ['result' => 'failed', 'error' => implode('; ', $res['errors'])];
        }
        $backend = new Backend();
        if (!$res['changed'] && isset($new['ids_only'])) {      // what is shown, not what is blocked: pf is left alone
            return ['result' => 'saved', 'settings' => $this->settings(), 'apply' => null];
        }
        if ($res['changed']) {
            if ($res['aliases']) {
                $backend->configdRun('template reload OPNsense/Filter');
            }
            $backend->configdRun('filter reload');
        }
        $after = $this->settings();
        $apply = $this->runJson('unisense shield apply kill', 300);
        // lists switched on, or a new list chosen: fetch them now (in the background)
        if ($after['enabled'] && (!$before['enabled'] || array_diff($after['feeds'], $before['feeds']))) {
            $backend->configdRun('unisense shield update', true);
        }
        return ['result' => 'saved', 'settings' => $after, 'apply' => $apply];
    }

    /**
     * Q-Feeds and CrowdSec, as their own settings have them (read through their own models,
     * so their defaults apply). Shield only shows them; a switch is saved by the page through
     * the plugin's own API (set, then its Apply), exactly as on the plugin's page.
     */
    public function addonsAction()
    {
        $out = [
            'qfeeds' => ['installed' => false],
            'crowdsec' => ['installed' => false],
        ];
        try {
            if (class_exists('OPNsense\\QFeeds\\Connector')) {
                $q = new \OPNsense\QFeeds\Connector();
                // the key itself never leaves the firewall
                $out['qfeeds'] = ['installed' => true, 'key' => (string)$q->general->apikey !== '',
                    'dns' => (string)$q->general->enable_unbound_bl === '1'];
            }
        } catch (\Throwable $e) {
            $out['qfeeds'] = ['installed' => true, 'error' => $e->getMessage()];
        }
        try {
            if (class_exists('OPNsense\\CrowdSec\\General')) {
                $cs = new \OPNsense\CrowdSec\General();
                $out['crowdsec'] = ['installed' => true, 'bouncer' => (string)$cs->firewall_bouncer_enabled === '1',
                    'agent' => (string)$cs->agent_enabled === '1'];
            }
        } catch (\Throwable $e) {
            $out['crowdsec'] = ['installed' => true, 'error' => $e->getMessage()];
        }
        return $out;
    }

    /**
     * settings + status (lists, table sizes, counters, unseen alerts)
     */
    public function getAction()
    {
        return ['settings' => $this->settings(), 'status' => $this->runJson('unisense shield status', 60)];
    }

    /**
     * POST {enabled, countries[], feeds[], allowlist[], vtkey, abuseipdbkey, autolookup} (any subset)
     * ids (mine|all|off) and ids_mute[]: Suricata's alerts
     */
    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => 'POST required'];
        }
        $in = $this->request->getPost('shield');
        if (!is_array($in)) {
            $in = json_decode($this->request->getRawBody(), true)['shield'] ?? null;
        }
        if (!is_array($in)) {
            return ['result' => 'failed', 'error' => 'nothing to save'];
        }
        return $this->change(function ($s) use ($in) {
            foreach (self::FIELDS as $f) {
                if (array_key_exists($f, $in)) {
                    $s[$f] = $in[$f];
                }
            }
            if (!array_diff(array_keys($in), ['ids', 'ids_mute'])) {
                $s['ids_only'] = true;
            }
            return $s;
        }, 'UniSense Shield: settings saved');
    }

    private function country($cc)
    {
        $cc = strtoupper((string)$cc);
        return preg_match('/^[A-Z]{2}$/', $cc) ? $cc : null;
    }

    /**
     * block one country (Traffic Map); its open connections are ended
     */
    public function blockAction($cc = '')
    {
        if (!$this->request->isPost() || ($cc = $this->country($cc)) === null) {
            return ['result' => 'failed', 'error' => 'POST a two-letter country code'];
        }
        return $this->change(function ($s) use ($cc) {
            $s['countries'][] = $cc;
            return $s;
        }, sprintf('UniSense Shield: blocked country %s', $cc));
    }

    public function unblockAction($cc = '')
    {
        if (!$this->request->isPost() || ($cc = $this->country($cc)) === null) {
            return ['result' => 'failed', 'error' => 'POST a two-letter country code'];
        }
        return $this->change(function ($s) use ($cc) {
            $s['countries'] = array_values(array_diff($s['countries'], [$cc]));
            return $s;
        }, sprintf('UniSense Shield: unblocked country %s', $cc));
    }

    /** a POST field, sent as a form or as a JSON body */
    private function input($key)
    {
        $v = $this->request->getPost($key);
        if ($v === null) {
            $body = json_decode($this->request->getRawBody(), true);
            $v = is_array($body) ? ($body[$key] ?? null) : null;
        }
        return is_scalar($v) ? (string)$v : '';
    }

    private function address($a)
    {
        $a = trim((string)$a);
        $parts = explode('/', $a, 2);
        if (filter_var($parts[0], FILTER_VALIDATE_IP) === false) {
            return null;
        }
        if (count($parts) == 2 && (!ctype_digit($parts[1]) || (int)$parts[1] > 128)) {
            return null;
        }
        return $a;
    }

    /**
     * POST {address, duration: 1h|6h|24h|1mo|restart|forever}: let a flagged address through
     */
    public function allowAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $addr = $this->address($this->input('address'));
        $dur = $this->input('duration');
        if ($addr === null) {
            return ['ok' => false, 'error' => 'invalid address'];
        }
        if ($dur === 'forever') {
            $r = $this->change(function ($s) use ($addr) {
                $s['allowlist'][] = $addr;
                return $s;
            }, sprintf('UniSense Shield: never block %s', $addr));
            // a timed exception for the same address is no longer needed
            (new Backend())->configdpRun('unisense shield unallow', [$addr]);
            return ['ok' => ($r['result'] ?? '') === 'saved'] + $r;
        }
        if (!in_array($dur, ['1h', '6h', '24h', '1mo', 'restart'])) {
            return ['ok' => false, 'error' => 'unknown duration'];
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense shield allow', [$addr, $dur], false, 120)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'no response from configd'];
    }

    /**
     * POST {address}: block it again (timed exception or never-block entry)
     */
    public function unallowAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $addr = $this->address($this->input('address'));
        if ($addr === null) {
            return ['ok' => false, 'error' => 'invalid address'];
        }
        if (in_array($addr, $this->settings()['allowlist'])) {
            $this->change(function ($s) use ($addr) {
                $s['allowlist'] = array_values(array_diff($s['allowlist'], [$addr]));
                return $s;
            }, sprintf('UniSense Shield: block %s again', $addr));
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense shield unallow', [$addr], false, 120)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'no response from configd'];
    }

    public function statusAction()
    {
        return $this->runJson('unisense shield status', 60);
    }

    public function hitsAction()
    {
        return $this->runJson('unisense shield hits', 60);
    }

    public function alertsAction()
    {
        return $this->runJson('unisense shield alerts', 60);
    }

    public function ackAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        return $this->runJson('unisense shield ack', 20);
    }

    /**
     * POST {device, remote}: hide an alert until that device tries again
     */
    public function dismissAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $dev = $this->address($this->input('device'));
        $rem = $this->input('remote');
        // Suricata's alerts go by the rule's number
        $rem = is_string($rem) && preg_match('/^s[1-9][0-9]{0,9}$/D', $rem) ? $rem : $this->address($rem);
        if ($dev === null || $rem === null) {
            return ['ok' => false, 'error' => 'invalid address'];
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense shield dismiss', [$dev, $rem], false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'no response from configd'];
    }

    /**
     * POST: hide every alert shown now, each until its device tries again
     */
    public function dismissAllAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $out = json_decode(trim((new Backend())->configdRun('unisense shield dismiss_all', false, 20)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'no response from configd'];
    }

    /**
     * unblock requests from the block page
     */
    public function requestsAction()
    {
        return $this->runJson('unisense shield requests', 20);
    }

    /**
     * POST {id, action: approve|decline, duration: 1h|24h|1mo|forever}
     */
    public function requestAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $id = $this->input('id');
        $action = $this->input('action');
        $dur = $action === 'approve' ? $this->input('duration') : '';
        if (!preg_match('/^[0-9a-f]{12}$/', $id) || !in_array($action, ['approve', 'decline']) ||
                ($action === 'approve' && !in_array($dur, ['1h', '6h', '24h', '1mo', 'forever']))) {
            return ['ok' => false, 'error' => 'invalid request'];
        }
        $b = new Backend();
        $req = null;
        foreach ((json_decode(trim($b->configdRun('unisense shield requests', false, 20)), true)['requests'] ?? []) as $r) {
            $req = ($r['id'] ?? '') === $id ? $r : $req;
        }
        if ($req === null) {
            return ['ok' => false, 'error' => 'no such request'];
        }
        if ($action === 'approve' && $dur === 'forever') {
            /* for good: the permanent lists, where they can be seen and removed */
            if ($req['kind'] === 'address') {
                $addr = (string)$req['site'];
                $r = $this->change(function ($s) use ($addr) {
                    $s['allowlist'][] = $addr;
                    return $s;
                }, sprintf('UniSense Shield: never block %s (request)', $addr));
                if (($r['result'] ?? '') !== 'saved') {
                    return ['ok' => false] + $r;
                }
            } else {
                $mdl = new \OPNsense\Unisense\Privacy();
                if (in_array((string)$mdl->provider, \OPNsense\Unisense\Privacy::EXTERNAL)) {
                    $b->configdpRun('unisense privacy rule', ['allow', (string)$req['site']], false, 30);
                } else {
                    $site = (string)$req['site'];
                    $cnf = \OPNsense\Core\Config::getInstance();
                    $cnf->lock();
                    try {
                        $mdl = new \OPNsense\Unisense\Privacy();
                        $allow = array_filter(explode(',', (string)$mdl->allow), 'strlen');
                        if (!in_array($site, $allow)) {
                            $allow[] = $site;
                            $mdl->allow = implode(',', $allow);
                        }
                        /* allowed for good: no longer on the admin's own block list either */
                        $mdl->block = implode(',', array_diff(array_filter(explode(',', (string)$mdl->block), 'strlen'), [$site]));
                        $res = $mdl->syncAndSave(false, sprintf('UniSense Privacy: allow %s (request)', $site));
                    } finally {
                        $cnf->unlock();
                    }
                    if (count($res['errors'])) {
                        return ['ok' => false, 'error' => implode('; ', $res['errors'])];
                    }
                    if ($res['dnsbl']) {
                        $b->configdpRun('unisense privacy apply', ['dnsbl'], true);
                    }
                }
            }
        }
        $out = json_decode(trim($b->configdpRun('unisense shield request', [$action, $id, $dur], false, 120)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'no response from configd'];
    }

    /**
     * POST {domain}: end an approved website early
     */
    public function unallowdomainAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $d = strtolower(trim($this->input('domain')));
        if (!preg_match('/^[a-z0-9_.-]{1,253}$/', $d)) {
            return ['ok' => false, 'error' => 'invalid domain'];
        }
        $out = json_decode(trim((new Backend())->configdpRun('unisense shield unallowdomain', [$d], false, 120)), true);
        return is_array($out) ? $out : ['ok' => false, 'error' => 'no response from configd'];
    }

    /**
     * download the lists now (all of them, not only the ones that are due)
     */
    public function updateAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        return $this->runJson('unisense shield update force', 300);
    }

    /**
     * what is known about one address: country, network, lists, reputation
     */
    public function checkAction($ip = '')
    {
        if (filter_var((string)$ip, FILTER_VALIDATE_IP) === false) {
            return ['ok' => false, 'error' => 'invalid address'];
        }
        $out = trim((new Backend())->configdpRun('unisense shield check', [(string)$ip], false, 60));
        $data = json_decode($out, true);
        return is_array($data) ? $data : ['ok' => false, 'error' => 'no response from configd'];
    }

    /* one device's week: what it tried that was blocked, and where */
    public function deviceAction($ip = '')
    {
        if (filter_var((string)$ip, FILTER_VALIDATE_IP) === false) {
            return ['ok' => false, 'error' => 'invalid address'];
        }
        $out = trim((new Backend())->configdpRun('unisense shield device', [(string)$ip], false, 30));
        $data = json_decode($out, true);
        return is_array($data) ? $data : ['ok' => false, 'error' => 'no response from configd'];
    }

    public function checkupAction()
    {
        return $this->runJson('unisense shield checkup', 30);
    }
}
