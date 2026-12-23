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
use OPNsense\Unbound\Unbound;
use OPNsense\Unisense\Privacy;

/**
 * UniSense Privacy: ad and tracker blocking, built in (Unbound) or AdGuard Home
 * (models/OPNsense/Unisense/Privacy.php, scripts/unisense/privacy.py)
 * @package OPNsense\Unisense
 */
class PrivacyController extends ApiControllerBase
{
    const FIELDS = ['provider', 'level', 'extras', 'gaming', 'allow', 'allow_for', 'block', 'agh_url', 'agh_user', 'agh_pass',
        'redirect', 'dot', 'interfaces', 'bp_enabled', 'bp_address', 'bp_ca', 'services', 'safesearch'];

    private function runJson($action, $params = [], $timeout = 60)
    {
        $b = new Backend();
        $out = trim(count($params) ? $b->configdpRun($action, $params, false, $timeout) : $b->configdRun($action, false, $timeout));
        $data = json_decode($out, true);
        return is_array($data) ? $data : ['ok' => false, 'error' => $out === '' ? 'no response from configd' : substr($out, 0, 300)];
    }

    /** a POST field, sent as a form or as a JSON body */
    private function input($key)
    {
        $v = $this->request->getPost($key);
        if ($v === null) {
            $body = json_decode($this->request->getRawBody(), true);
            $v = is_array($body) ? ($body[$key] ?? null) : null;
        }
        return $v;
    }

    private static function csv($v)
    {
        return array_values(array_filter(array_map('trim', explode(',', (string)$v)), 'strlen'));
    }

    private function settings($mdl = null)
    {
        $mdl = $mdl ?? new Privacy();
        return [
            'provider' => (string)$mdl->provider, 'level' => (string)$mdl->level, 'extras' => self::csv($mdl->extras),
            'gaming' => (string)$mdl->gaming === '1', 'allow' => self::csv($mdl->allow), 'block' => self::csv($mdl->block),
            /* "dev:<mac>|domain" or "prof:<uuid>|domain": allowed for one device or one profile */
            'allow_for' => self::csv($mdl->allow_for),
            'allow_for_names' => self::scopeNames(self::csv($mdl->allow_for)),
            'agh_url' => (string)$mdl->agh_url, 'agh_user' => (string)$mdl->agh_user,
            'agh_pass' => (string)$mdl->agh_pass !== '',        // never sent back
            'redirect' => (string)$mdl->redirect === '1', 'dot' => (string)$mdl->dot === '1',
            'interfaces' => self::csv($mdl->interfaces),
            'bp_enabled' => (string)$mdl->bp_enabled === '1', 'bp_address' => (string)$mdl->bp_address,
            'bp_ca' => (string)$mdl->bp_ca,
            'services' => array_values(array_filter(self::csv($mdl->services), function ($id) {
                return isset(Privacy::SERVICES[$id]);
            })),
            'safesearch' => (string)$mdl->safesearch === '1',
        ];
    }

    /** names for the allows for one device or one profile: {'dev:<mac>' or 'prof:<uuid>': name} */
    private static function scopeNames($items)
    {
        $want = [];
        foreach ($items as $item) {
            $want[explode('|', $item, 2)[0]] = true;
        }
        $res = [];
        if (!count($want)) {
            return $res;
        }
        if (class_exists('\OPNsense\Unisense\Profiles')) {
            foreach ((new \OPNsense\Unisense\Profiles())->profiles->profile->iterateItems() as $uuid => $p) {
                if (isset($want['prof:' . $uuid])) {
                    $res['prof:' . $uuid] = (string)$p->name;
                }
            }
        }
        if (class_exists('\OPNsense\Unisense\NetworkMap')) {
            foreach ((new \OPNsense\Unisense\NetworkMap())->devices->device->iterateItems() as $d) {
                $k = 'dev:' . strtolower((string)$d->mac);
                if (isset($want[$k]) && (string)$d->name !== '') {
                    $res[$k] = (string)$d->name;
                }
            }
        }
        return $res;
    }

    /**
     * the health of the lists UniSense's policies use, with their names as Unbound shows them;
     * ?force=1 checks again even when no list changed
     */
    public function listsAction()
    {
        return $this->listHealth($this->request->get('force') === '1');
    }

    protected function listHealth($force)
    {
        $res = $this->runJson('unisense privacy lists', [$force ? 'force' : 'cached'], 290);
        $names = [];
        foreach ((new \OPNsense\Unbound\Unbound())->dnsbl->blocklist->iterateItems() as $n) {
            foreach ($n->type->getNodeData() as $code => $o) {
                $names[$code] = is_array($o) ? (string)($o['value'] ?? $code) : (string)$o;
            }
            break;
        }
        /* where a list comes from: the level (UniSense's choice), an extra switch, or a profile's stricter set */
        $pv = new Privacy();
        $level = Privacy::LEVELS[(string)$pv->level] ?? [];
        $extras = self::csv($pv->extras);
        foreach ($res['lists'] ?? [] as $i => $l) {
            $res['lists'][$i]['name'] = $names[$l['code']] ?? (strpos($l['code'], 'custom') === 0 ? $l['url'] : $l['code']);
            $from = in_array($l['code'], $level) ? 'level' : 'other';
            foreach (Privacy::EXTRAS as $x => $codes) {
                if ($from === 'other' && in_array($l['code'], $codes)) {
                    $from = in_array($x, $extras) ? 'extra:' . $x : 'profile';
                }
            }
            $res['lists'][$i]['from'] = $from;
        }
        return $res;
    }

    /** DNS lookups per device address over the last 24 hours (the Network Map's device panel) */
    public function clientsAction()
    {
        return $this->runJson('unisense privacy clients', [], 130);
    }

    /**
     * settings + what this firewall offers (extras on this core, interfaces, NAT model)
     */
    public function getAction()
    {
        $mdl = new Privacy();
        $unbound = new Unbound();
        $ifs = [];
        foreach (Config::getInstance()->object()->interfaces->children() as $name => $node) {
            if ($name !== 'wan' && empty($node->virtual) && !empty($node->if)) {
                $ifs[] = ['name' => $name, 'descr' => !empty($node->descr) ? (string)$node->descr : strtoupper($name)];
            }
        }
        return [
            'settings' => $this->settings($mdl),
            'info' => [
                'extras' => $mdl->availableExtras($unbound), 'gaming' => Privacy::GAMING, 'interfaces' => $ifs,
                'redirect' => class_exists('\OPNsense\Firewall\DNat'),
                'unbound' => (string)$unbound->general->enabled === '1',
                'policies' => count(iterator_to_array($unbound->dnsbl->blocklist->iterateItems())),
                'cas' => Privacy::authorities(), 'domain' => Privacy::systemDomain(),
                'services' => array_map(function ($id) {
                    return ['id' => $id, 'name' => Privacy::SERVICES[$id][0], 'group' => Privacy::SERVICES[$id][1],
                        'domains' => count(Privacy::SERVICES[$id][2])];
                }, array_keys(Privacy::SERVICES)),
                'safesearch_core' => Privacy::unboundSafeSearch($unbound),
            ],
        ];
    }

    /** the settings as model nodes (only the fields given) */
    private function nodes($new)
    {
        $set = [];
        foreach (self::FIELDS as $f) {
            if (!array_key_exists($f, $new)) {
                continue;
            }
            $v = $new[$f];
            if ($f === 'agh_pass') {
                if (is_string($v)) {
                    $set[$f] = $v;          // true/false from settings(): unchanged
                }
            } elseif (in_array($f, ['gaming', 'redirect', 'dot', 'bp_enabled', 'safesearch'])) {
                $set[$f] = !empty($v) && $v !== '0' && $v !== 'false' ? '1' : '0';
            } elseif (is_array($v)) {
                $v = array_values(array_unique(array_filter(array_map(function ($x) {
                    return strtolower(trim((string)$x, " \t."));
                }, $v), 'strlen')));
                $set[$f] = implode(',', $v);
            } else {
                $set[$f] = trim((string)$v);
            }
        }
        return $set;
    }

    /**
     * save, update Unbound / the rules, apply what changed
     * @param callable $change function (array $settings): array $settings
     */
    private function change($change, $description)
    {
        /*
         * leaving AdGuard Home, Pi-hole or Technitium (another provider, or another address for it):
         * take out what UniSense put there first, while the saved settings are still that server's.
         * This talks to the old server (seconds if it is slow or gone), so it runs before the config
         * lock, after a check that the new settings will be accepted.
         */
        $left = null;
        $peek = new Privacy();
        $before = $this->settings($peek);
        $wanted = $change($before);
        $oldp = $before['provider'] ?? 'off';
        if (in_array($oldp, Privacy::EXTERNAL) && (($wanted['provider'] ?? $oldp) !== $oldp ||
                rtrim((string)($wanted['agh_url'] ?? $before['agh_url']), '/') !== rtrim((string)$before['agh_url'], '/'))) {
            $peek->setNodes($this->nodes($wanted));
            if (!count($peek->performValidation())) {
                $left = $this->runJson('unisense privacy leave', [$oldp], 60);
                $left = is_array($left) ? $left + ['left' => $oldp] : ['ok' => false, 'error' => 'no answer', 'left' => $oldp];
            }
        }
        /* not saved after all: the old server is still in use, so put its entries back */
        $failed = function ($res) use (&$left) {
            if ($left !== null && !empty($left['ok'])) {
                $this->runJson('unisense privacy sync', ['-', 'keep'], 60);
            }
            return $res;
        };
        $cnf = Config::getInstance();
        $cnf->lock();
        try {
            $mdl = new Privacy();
            $old = $this->settings($mdl);
            $new = $change($old);
            $set = $this->nodes($new);
            $mdl->setNodes($set);
            $validations = [];
            foreach ($mdl->performValidation() as $msg) {
                $validations['privacy.' . $msg->getField()] = $msg->getMessage();
            }
            if (!count($validations) && (string)$mdl->bp_address !== (string)$old['bp_address']) {
                $net = $mdl->ownNetwork((string)$mdl->bp_address);
                if ($net !== null) {
                    $validations['privacy.bp_address'] = sprintf(
                        'Use an address that is not on any of your networks: this one is on %s.',
                        $net
                    );
                }
            }
            if (count($validations)) {
                $cnf->unlock();
                return $failed(['result' => 'failed', 'validations' => $validations]);
            }
            $res = $mdl->syncAndSave(false, $description);
            $cnf->unlock();
        } catch (\Throwable $e) {
            $cnf->unlock();
            return $failed(['result' => 'failed', 'error' => $e->getMessage()]);
        }
        if (count($res['errors'])) {
            return $failed(['result' => 'failed', 'error' => implode('; ', $res['errors'])]);
        }
        $applied = array_keys(array_filter($res, function ($v, $k) {
            return $k !== 'errors' && $v;
        }, ARRAY_FILTER_USE_BOTH));
        /* only a policy's own wildcards changed (a service, a block): edit the blocklist in place */
        $quick = $mdl->quickWildcards() !== null ? ['quick'] : [];
        /*
         * Unbound answers from its cache without asking the blocklist: names it already knows
         * would keep working until they expire. Clear the newly blocked ones, or everything
         * when the lists themselves changed.
         */
        $flush = [];
        if ($res['dnsbl']) {
            $now = $this->settings(new Privacy());
            foreach (['level', 'extras', 'provider', 'gaming'] as $f) {
                if (($old[$f] ?? null) != ($now[$f] ?? null)) {
                    $flush = ['flushall'];
                }
            }
            if (!count($flush)) {
                foreach (array_diff($now['block'] ?? [], $old['block'] ?? []) as $d) {
                    $flush[] = 'flush:' . $d;
                }
                foreach (($now['provider'] ?? '') === 'unbound' ? array_diff($now['services'] ?? [], $old['services'] ?? []) : [] as $id) {
                    foreach (Privacy::SERVICES[$id][2] ?? [] as $d) {
                        $flush[] = 'flush:' . $d;
                    }
                }
            }
        }
        if (count($applied)) {
            /* the saved settings are final; reloading Unbound and the firewall takes seconds: do it in the background */
            (new Backend())->configdpRun('unisense privacy apply', [implode(',', array_merge($applied, $quick, $flush))], true);
        }
        $now = $this->settings();
        $sync = null;
        if ($now['provider'] === 'adguard') {
            /*
             * AdGuard Home: add the services switched on; take out only the ones switched off here,
             * so the ones picked in AdGuard Home itself stay. Safe Search: only when it changed here
             * (or is on when AdGuard Home is chosen).
             */
            $moved = ($old['provider'] ?? '') !== 'adguard' || rtrim((string)($old['agh_url'] ?? ''), '/') !== rtrim((string)$now['agh_url'], '/');
            $drop = $moved ? [] : array_values(array_diff($old['services'] ?? [], $now['services']));
            $safe = ($old['safesearch'] ?? false) != $now['safesearch'] || ($moved && $now['safesearch']) ?
                ($now['safesearch'] ? 'on' : 'off') : 'keep';
            if ($moved || count($drop) || $safe !== 'keep' || ($old['services'] ?? []) != $now['services']) {
                $sync = $this->runJson('unisense privacy sync', [count($drop) ? implode(',', $drop) : '-', $safe], 30);
            }
        }
        if (in_array($now['provider'], ['pihole', 'technitium'])) {
            /*
             * Pi-hole / Technitium: everyone's blocked services and the profiles' groups, all in one pass
             * (UniSense's entries only)
             */
            $moved = ($old['provider'] ?? '') !== $now['provider'] || rtrim((string)($old['agh_url'] ?? ''), '/') !== rtrim((string)$now['agh_url'], '/');
            if ($moved || ($old['services'] ?? []) != $now['services'] || ($old['allow_for'] ?? []) != $now['allow_for']) {
                $sync = $this->runJson('unisense privacy sync', ['-', 'keep'], 60);
            }
        }
        $out = ['result' => 'saved', 'settings' => $now, 'applied' => $applied, 'quick' => count($quick) > 0];
        if ($left !== null) {
            $out['left'] = $left;               // what came out of the one Privacy left (or why it could not)
        }
        if ($sync !== null) {
            $out['adguard'] = $sync;
        }
        return $out;
    }

    /**
     * POST {privacy: {...}} (any subset of FIELDS)
     */
    public function setAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => 'POST required'];
        }
        $in = $this->input('privacy');
        if (!is_array($in)) {
            return ['result' => 'failed', 'error' => 'nothing to save'];
        }
        if (array_key_exists('agh_url', $in)) {
            /* "Save and connect": the certificate that server shows now is the one to remember */
            $this->runJson('unisense privacy retrust', [], 10);
        }
        return $this->change(function ($s) use ($in) {
            foreach (self::FIELDS as $f) {
                if (array_key_exists($f, $in)) {
                    $s[$f] = $in[$f];
                }
            }
            return $s;
        }, 'UniSense Privacy: settings saved');
    }

    /**
     * POST {domain, action: allow|block|remove, for: '' | 'dev:<mac>' | 'prof:<uuid>'}: from the dashboard and
     * the query log. With "for", only an allow (or its removal) for that one device or profile.
     */
    public function domainAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $domain = strtolower(trim((string)$this->input('domain'), " \t."));
        $action = (string)$this->input('action');
        if (!preg_match('/^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/', $domain) ||
                !in_array($action, ['allow', 'block', 'remove'])) {
            return ['ok' => false, 'error' => 'invalid domain or action'];
        }
        $for = strtolower(trim((string)$this->input('for')));
        if ($for !== '') {
            if (!preg_match('/^(dev:[0-9a-f]{2}(:[0-9a-f]{2}){5}|prof:[0-9a-f-]{36})$/', $for) || $action === 'block') {
                return ['ok' => false, 'error' => 'invalid device or profile'];
            }
            $item = $for . '|' . $domain;
            $r = $this->change(function ($s) use ($item, $action) {
                $s['allow_for'] = array_values(array_diff($s['allow_for'], [$item]));
                if ($action === 'allow') {
                    $s['allow_for'][] = $item;
                }
                return $s;
            }, sprintf('UniSense Privacy: %s %s for %s', $action, $domain, $for));
            $ok = ($r['result'] ?? '') === 'saved';
            if ($ok && ($r['settings']['provider'] ?? '') === 'adguard') {
                /* AdGuard Home: the profile's client and the rule for it, now */
                $r['adguard'] = $this->runJson('unisense privacy resync', [], 30);
            }
            /* Pi-hole and Technitium: the change() above already ran their sync (allow_for changed) */
            return ['ok' => $ok] + $r;
        }
        if (in_array((string)(new Privacy())->provider, Privacy::EXTERNAL)) {
            return $this->runJson('unisense privacy rule', [$action, $domain], 30);
        }
        $r = $this->change(function ($s) use ($domain, $action) {
            $s['allow'] = array_values(array_diff($s['allow'], [$domain]));
            $s['block'] = array_values(array_diff($s['block'], [$domain]));
            if ($action === 'allow') {
                $s['allow'][] = $domain;
            } elseif ($action === 'block') {
                $s['block'][] = $domain;
            }
            return $s;
        }, sprintf('UniSense Privacy: %s %s', $action, $domain));
        return ['ok' => ($r['result'] ?? '') === 'saved'] + $r;
    }

    /** is the block page running, on which address */
    public function blockpageAction()
    {
        return $this->runJson('unisense blockpage status', [], 15);
    }

    public function summaryAction()
    {
        return $this->runJson('unisense privacy summary');
    }

    /** the newest lookups, each with why; since (epoch) = only newer ones, for the live view */
    public function logAction($n = '200', $since = '0')
    {
        return $this->runJson('unisense privacy log', [(string)max(10, min(1000, (int)$n)), (string)max(0, (int)$since)]);
    }

    /** would a domain be blocked for a device right now, and by what (the entry, list and policy) */
    public function explainAction()
    {
        $domain = strtolower(trim((string)$this->request->get('domain', null, '')));
        $client = trim((string)$this->request->get('client', null, ''));
        if (!preg_match('/^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/', $domain)) {
            return ['ok' => false, 'error' => 'not a domain name'];
        }
        if ($client !== '' && filter_var($client, FILTER_VALIDATE_IP) === false) {
            return ['ok' => false, 'error' => 'not an address'];
        }
        return $this->runJson('unisense privacy explain', [$domain, $client === '' ? '127.0.0.1' : $client], 30);
    }

    public function testAction()
    {
        return $this->runJson('unisense privacy test', [], 20);
    }

    /** AdGuard Home: POST {on: 1|0} */
    public function protectionAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        $on = $this->input('on');
        return $this->runJson('unisense privacy protection', [!empty($on) && $on !== '0' ? 'on' : 'off'], 20);
    }

    /** AdGuard Home: add the gaming-safe allow rules */
    public function gamingAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST required'];
        }
        return $this->runJson('unisense privacy gaming', [], 30);
    }
}
