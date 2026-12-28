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
use OPNsense\Firewall\Filter;
use OPNsense\Unisense\Profiles;
use OPNsense\Unisense\AccessPoints;
use OPNsense\Unisense\Privacy;
use OPNsense\Unisense\Shield;

/**
 * UniSense device profiles, new devices and notifications
 * (model: models/OPNsense/Unisense/Profiles.php, work: scripts/unisense/profiles.py)
 * @package OPNsense\Unisense
 */
class ProfilesController extends ApiControllerBase
{
    const PROFILE_FIELDS = ['name', 'devices', 'strict', 'bedtime', 'wifi_off', 'wd_from', 'wd_to', 'we_from', 'we_to',
        'services', 'svc_hours', 'svc_from', 'svc_to'];
    const NOTIFY_FIELDS = ['newdevices', 'ntfy_url', 'ntfy_token', 'smtp_host', 'smtp_port', 'smtp_security',
        'smtp_user', 'smtp_pass', 'smtp_from', 'smtp_to', 'ev_alerts', 'ev_requests', 'ev_devices', 'ev_weekly', 'weekly_day'];
    const NOTIFY_SWITCHES = ['newdevices', 'ev_alerts', 'ev_requests', 'ev_devices', 'ev_weekly'];
    const SECRETS = ['ntfy_token', 'smtp_pass'];
    const WATCH_MAX = 20;       /* one ping each a minute (watch.py: MOST) */

    private function runJson($action, $timeout = 60)
    {
        $out = trim((new Backend())->configdRun($action, false, $timeout));
        $data = json_decode($out, true);
        if (!is_array($data)) {
            return ['ok' => false, 'error' => $out === '' ? 'no response from configd' : substr($out, 0, 300)];
        }
        return $data;
    }

    private function input($key)
    {
        $in = $this->request->getPost($key);
        if (!is_array($in)) {
            $in = json_decode($this->request->getRawBody(), true)[$key] ?? null;
        }
        return is_array($in) ? $in : null;
    }

    private static function macs($v)
    {
        $v = is_array($v) ? $v : explode(',', (string)$v);
        $res = [];
        foreach ($v as $m) {
            $m = strtolower(trim((string)$m));
            if (preg_match('/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/', $m)) {
                $res[$m] = true;
            }
        }
        return array_keys($res);
    }

    private function settings($mdl = null)
    {
        $mdl = $mdl ?? new Profiles();
        $profiles = [];
        foreach ($mdl->profiles->profile->iterateItems() as $uuid => $p) {
            $row = ['uuid' => $uuid, 'paused_until' => (int)(string)$p->paused_until];
            foreach (self::PROFILE_FIELDS as $f) {
                $row[$f] = (string)$p->$f;
            }
            $row['devices'] = self::macs($row['devices']);
            $row['strict'] = $row['strict'] === '1';
            $row['bedtime'] = $row['bedtime'] === '1';
            $row['wifi_off'] = $row['wifi_off'] === '1';
            $row['svc_hours'] = $row['svc_hours'] === '1';
            $row['services'] = array_values(array_filter(explode(',', $row['services']), function ($id) {
                return isset(Privacy::SERVICES[$id]);
            }));
            $profiles[] = $row;
        }
        $notify = [];
        foreach (self::NOTIFY_FIELDS as $f) {
            $v = (string)$mdl->$f;
            /* secrets never go back to the browser: only whether one is set */
            $notify[$f] = in_array($f, self::SECRETS) ? $v !== '' : $v;
        }
        foreach (self::NOTIFY_SWITCHES as $f) {
            $notify[$f] = $notify[$f] === '1';
        }
        return ['profiles' => $profiles, 'quarantine' => self::macs((string)$mdl->quarantine),
            'blocked' => self::macs((string)$mdl->blocked), 'watched' => self::macs((string)$mdl->watched), 'notify' => $notify];
    }

    /**
     * change the settings under the config lock, validate, save; then apply in the background
     * @param callable $change function (Profiles $mdl): ?array (an error response, or null)
     */
    /**
     * @param bool $now fill the tables before answering (block / allow: the page shows what is true)
     */
    private function change($change, $description, $now = false)
    {
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $mdl = new Profiles();
            $err = $change($mdl);
            if ($err !== null) {
                $cnf->unlock();
                return $err;
            }
            $validations = [];
            foreach ($mdl->performValidation() as $msg) {
                $validations['profiles.' . $msg->getField()] = $msg->getMessage();
            }
            if (count($validations)) {
                $cnf->unlock();
                return ['result' => 'failed', 'validations' => $validations];
            }
            $mdl->serializeToConfig(false, true);
            $cnf->save(['description' => $description]);
            /* the rules for paused and blocked devices (Shield adds them once, puts back a deleted one) */
            $shield = new Shield();
            $ids = $shield->ruleIds();
            $filter = new Filter();
            $fw = null;
            foreach (Shield::DEVICE_RULES as $kind) {
                if (!isset($ids[$kind]) || $filter->getNodeByReference('rules.rule.' . $ids[$kind]) === null) {
                    $fw = $shield->syncAndSave(false, 'UniSense: rules for paused and blocked devices');
                    break;
                }
            }
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return ['result' => 'failed', 'error' => $e->getMessage()];
        }
        $backend = new Backend();
        if ($fw !== null && $fw['changed']) {
            if ($fw['aliases']) {
                $backend->configdRun('template reload OPNsense/Filter');
            }
            $backend->configdRun('filter reload');
        }
        if ($now) {
            $backend->configdRun('unisense profiles tables', false, 60);
        }
        /* fills the tables; also updates the stricter-browsing DNS policies when they changed */
        $backend->configdRun('unisense profiles tick', true);
        return ['result' => 'saved', 'settings' => $this->settings()];
    }

    private function findProfile($mdl, $uuid)
    {
        return preg_match('/^[0-9a-f-]{36}$/', (string)$uuid) ?
            $mdl->getNodeByReference('profiles.profile.' . $uuid) : null;
    }

    /** settings + devices, profile states and new devices */
    public function getAction()
    {
        $pv = new Privacy();
        return ['settings' => $this->settings(), 'status' => $this->runJson('unisense profiles status', 30),
            'provider' => (string)$pv->provider,
            'wifi' => count(iterator_to_array((new AccessPoints())->aps->ap->iterateItems())) > 0,
            'services' => array_map(function ($id) {
                return ['id' => $id, 'name' => Privacy::SERVICES[$id][0], 'group' => Privacy::SERVICES[$id][1]];
            }, array_keys(Privacy::SERVICES))];
    }

    /** POST {profile: {uuid?, name, devices[], strict, bedtime, wd_from, ...}} */
    public function saveAction()
    {
        $in = $this->request->isPost() ? $this->input('profile') : null;
        if ($in === null) {
            return ['result' => 'failed', 'error' => 'nothing to save'];
        }
        return $this->change(function ($mdl) use ($in) {
            $node = !empty($in['uuid']) ? $this->findProfile($mdl, $in['uuid']) : $mdl->profiles->profile->Add();
            if ($node === null) {
                return ['result' => 'failed', 'error' => 'That profile no longer exists.'];
            }
            $set = [];
            foreach (self::PROFILE_FIELDS as $f) {
                if (!array_key_exists($f, $in)) {
                    continue;
                }
                $v = $in[$f];
                if ($f === 'devices') {
                    $set[$f] = implode(',', self::macs($v));
                } elseif ($f === 'services') {
                    /* only the services Privacy knows; unknown ones are dropped */
                    $set[$f] = implode(',', array_values(array_unique(array_filter((array)$v, function ($id) {
                        return is_string($id) && isset(Privacy::SERVICES[$id]);
                    }))));
                } elseif ($f === 'strict' || $f === 'bedtime' || $f === 'wifi_off' || $f === 'svc_hours') {
                    $set[$f] = !empty($v) && $v !== '0' && $v !== 'false' ? '1' : '0';
                } else {
                    $set[$f] = trim((string)$v);
                }
            }
            $node->setNodes($set);
            return null;
        }, 'UniSense: profile saved');
    }

    public function delAction($uuid = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => 'POST required'];
        }
        return $this->change(function ($mdl) use ($uuid) {
            if ($this->findProfile($mdl, $uuid) === null || !$mdl->profiles->profile->del($uuid)) {
                return ['result' => 'failed', 'error' => 'That profile no longer exists.'];
            }
            return null;
        }, 'UniSense: profile removed');
    }

    /** POST: 1h | tomorrow (06:00 local) | forever | resume */
    public function pauseAction($uuid = null, $mode = '')
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => 'POST required'];
        }
        $until = ['1h' => time() + 3600, 'tomorrow' => strtotime('tomorrow 06:00'), 'forever' => -1, 'resume' => 0];
        if (!isset($until[$mode])) {
            return ['result' => 'failed', 'error' => 'unknown pause'];
        }
        return $this->change(function ($mdl) use ($uuid, $mode, $until) {
            $node = $this->findProfile($mdl, $uuid);
            if ($node === null) {
                return ['result' => 'failed', 'error' => 'That profile no longer exists.'];
            }
            $node->paused_until = (string)$until[$mode];
            return null;
        }, $mode === 'resume' ? 'UniSense: profile resumed' : 'UniSense: profile paused');
    }

    /** the MAC address (or "all") POSTed as {mac: ...} */
    private function postedMac($all = false)
    {
        if (!$this->request->isPost()) {
            return null;
        }
        $mac = $this->request->getPost('mac');
        if (!is_string($mac)) {
            $mac = json_decode($this->request->getRawBody(), true)['mac'] ?? null;
        }
        if ($all && $mac === 'all') {
            return 'all';
        }
        return self::macs([(string)$mac])[0] ?? null;
    }

    /** POST {mac, on}: keep a device off the Internet (on 1) or let it back (0); it leaves the new-device list */
    public function quarantineAction()
    {
        $mac = $this->postedMac();
        if ($mac === null) {
            return ['result' => 'failed', 'error' => 'POST a MAC address'];
        }
        $on = $this->request->getPost('on');
        if ($on === null) {
            $on = json_decode($this->request->getRawBody(), true)['on'] ?? '1';
        }
        $on = !empty($on) && $on !== '0' && $on !== 'false' ? '1' : '0';
        return $this->quarantine($mac, $on);
    }

    private function quarantine($mac, $on)
    {
        $this->runJson('unisense profiles ack ' . $mac);
        return $this->change(function ($mdl) use ($mac, $on) {
            $list = array_diff(self::macs((string)$mdl->quarantine), [$mac]);
            if ($on === '1') {
                $list[] = $mac;
            }
            $mdl->quarantine = implode(',', $list);
            return null;
        }, $on === '1' ? 'UniSense: device quarantined' : 'UniSense: device let back on');
    }

    /** the MAC of the device this request comes from (as profiles.py last saw it), or null */
    private function requesterMac()
    {
        $ip = (string)$this->request->getClientAddress();
        foreach (Profiles::addresses() as $mac => $ips) {
            if (in_array($ip, $ips, true)) {
                return $mac;
            }
        }
        return null;
    }

    /** is there a way to send a message (ntfy or email)? */
    private static function tells($mdl)
    {
        return (string)$mdl->ntfy_url !== '' || ((string)$mdl->smtp_host !== '' && (string)$mdl->smtp_to !== '');
    }

    /** GET: the blocked and the watched devices, and which device you are on (it cannot be blocked) */
    public function blockedAction()
    {
        $mdl = new Profiles();
        return ['blocked' => self::macs((string)$mdl->blocked), 'watched' => self::macs((string)$mdl->watched),
            'tells' => self::tells($mdl), 'self' => $this->requesterMac()];
    }

    /** GET: the watched devices, and all there are to choose from */
    public function watchedAction()
    {
        $mdl = new Profiles();
        $st = $this->runJson('unisense profiles status', 30);
        $blocked = self::macs((string)$mdl->blocked);
        $devices = [];
        foreach (is_array($st['devices'] ?? null) ? $st['devices'] : [] as $mac => $d) {
            $v4 = array_values(array_filter($d['ips'] ?? [], function ($i) {
                return strpos((string)$i, ':') === false;
            }));
            $devices[] = ['mac' => $mac, 'name' => (string)($d['name'] ?? ''), 'host' => (string)($d['host'] ?? ''),
                'ip' => (string)($v4[0] ?? ''), 'last' => (int)($d['last'] ?? 0), 'blocked' => in_array($mac, $blocked, true)];
        }
        return ['ok' => !empty($st['ok']), 'watched' => self::macs((string)$mdl->watched), 'tells' => self::tells($mdl),
            'most' => self::WATCH_MAX, 'devices' => $devices];
    }

    /** POST {mac, on}: keep watch on one device or no longer; or {macs: []}: on exactly these */
    public function watchAction()
    {
        $macs = $this->request->isPost() ? $this->input('macs') : null;
        $mac = $macs === null ? $this->postedMac() : null;
        if ($macs === null && $mac === null) {
            return ['result' => 'failed', 'error' => 'POST a MAC address'];
        }
        $on = $this->request->getPost('on') ?? json_decode($this->request->getRawBody(), true)['on'] ?? '1';
        $on = !empty($on) && $on !== 'false';
        return $this->change(function ($mdl) use ($macs, $mac, $on) {
            if ($macs !== null) {
                $list = self::macs($macs);
            } else {
                $list = array_diff(self::macs((string)$mdl->watched), [$mac]);
                if ($on) {
                    $list[] = $mac;
                }
            }
            if (count($list) > self::WATCH_MAX) {
                return ['result' => 'failed', 'error' => sprintf('Up to %d devices can be watched.', self::WATCH_MAX)];
            }
            $mdl->watched = implode(',', $list);
            return null;
        }, 'UniSense: devices to keep watch on');
    }

    /** POST {mac, on}: block a device completely (on 1: nothing through the firewall, either way) or allow it */
    public function blockAction()
    {
        $mac = $this->postedMac();
        if ($mac === null) {
            return ['result' => 'failed', 'error' => 'POST a MAC address'];
        }
        $on = $this->request->getPost('on');
        if ($on === null) {
            $on = json_decode($this->request->getRawBody(), true)['on'] ?? '1';
        }
        $on = !empty($on) && $on !== '0' && $on !== 'false' ? '1' : '0';
        if ($on === '1' && $mac === $this->requesterMac()) {
            return ['result' => 'failed', 'error' => 'This is the device you are using: blocking it would lock you out.'];
        }
        return $this->change(function ($mdl) use ($mac, $on) {
            $list = array_diff(self::macs((string)$mdl->blocked), [$mac]);
            if ($on === '1') {
                $list[] = $mac;
            }
            $mdl->blocked = implode(',', $list);
            return null;
        }, $on === '1' ? 'UniSense: device blocked' : 'UniSense: device allowed', true);
    }

    /** POST {mac}: a new device is fine (a MAC address, or "all") */
    public function ackAction()
    {
        $mac = $this->postedMac(true);
        if ($mac === null) {
            return ['result' => 'failed', 'error' => 'POST a MAC address'];
        }
        return $this->runJson('unisense profiles ack ' . $mac);
    }

    /** POST {notify: {...}}; an empty secret keeps the saved one, clear_<secret>: 1 removes it */
    public function notifyAction()
    {
        $in = $this->request->isPost() ? $this->input('notify') : null;
        if ($in === null) {
            return ['result' => 'failed', 'error' => 'nothing to save'];
        }
        return $this->change(function ($mdl) use ($in) {
            $set = [];
            foreach (self::NOTIFY_FIELDS as $f) {
                if (!array_key_exists($f, $in)) {
                    continue;
                }
                $v = $in[$f];
                if (in_array($f, self::NOTIFY_SWITCHES)) {
                    $set[$f] = !empty($v) && $v !== '0' && $v !== 'false' ? '1' : '0';
                } elseif (in_array($f, self::SECRETS)) {
                    if (is_string($v) && $v !== '') {
                        $set[$f] = $f === 'smtp_pass' ? $v : trim($v);
                    }
                } elseif ($f === 'smtp_to') {
                    $v = is_array($v) ? $v : preg_split('/[\s,;]+/', (string)$v);
                    $set[$f] = implode(',', array_values(array_filter(array_map('trim', $v), 'strlen')));
                } else {
                    $set[$f] = trim((string)$v);
                }
            }
            foreach (self::SECRETS as $f) {
                if (!empty($in['clear_' . $f])) {
                    $set[$f] = '';
                }
            }
            $mdl->setNodes($set);
            return null;
        }, 'UniSense: notification settings saved');
    }

    /** POST {send: 0|1}: the weekly report as it would go out now (a preview), or sent now */
    public function reportAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $raw = json_decode((string)$this->request->getRawBody(), true);
        $send = !empty($this->request->getPost('send')) || (is_array($raw) && !empty($raw['send']));
        $out = trim((new Backend())->configdpRun('unisense notify report', [$send ? 'send' : 'preview'], false, 120));
        $data = json_decode($out, true);
        return is_array($data) ? $data : ['ok' => false, 'error' => $out === '' ? 'no response from configd' : substr($out, 0, 300)];
    }

    /** POST: send a test message with the saved settings */
    public function testAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        return $this->runJson('unisense notify test', 90);
    }
}
