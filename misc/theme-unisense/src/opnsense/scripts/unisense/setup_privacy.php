#!/usr/local/bin/php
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
 * UniSense Privacy (see models/OPNsense/Unisense/Privacy.php).
 *
 *   setup_privacy.php sync     bring Unbound's policy and the rules in line with
 *                              the settings; prints the parts that changed
 *   setup_privacy.php sync apply   …and apply it (Shield, when an approved website starts or ends)
 *   setup_privacy.php sync apply svc:tiktok,roblox   …clearing only those apps' names (a profile's hours)
 *   setup_privacy.php refresh      rebuild Unbound's blocklists, downloading the lists due (daily, cron)
 *   setup_privacy.php apply dnsbl,filter,…   apply what a save changed (the GUI, in the background)
 *   setup_privacy.php remove   take everything UniSense made out (uninstall)
 *   setup_privacy.php          what is in place, as JSON
 *
 * The caller applies what changed (see apply_privacy in install.sh).
 */
/* core notices (e.g. 25.7's Unbound model without an OpenVPN section) belong on stderr */
ini_set('display_errors', 'stderr');
require_once('script/load_phalcon.php');
if (@include_once(__DIR__ . '/devlog.inc')) {
    unisense_devlog('setup_privacy');
} else {
    /* dev logs are optional: a copy without devlog.inc still runs */
    function unisense_exit($code)
    {
        exit((int)$code);
    }
}

use OPNsense\Core\Config;
use OPNsense\Unisense\Privacy;

/** the home policy's allow list: an approved website starting or ending changes it */
function main_allowlists($mdl)
{
    $ids = $mdl->managedIds();
    if (!isset($ids['policy'])) {
        return '';
    }
    $node = (new \OPNsense\Unbound\Unbound())->getNodeByReference('dnsbl.blocklist.' . $ids['policy']);
    return $node ? (string)$node->allowlists : '';
}

$action = $argv[1] ?? '';
$cnf = Config::getInstance();

try {
    if ($action === 'sync' || $action === 'remove') {
        $cnf->lock();
        $mdl = new Privacy();
        $allowBefore = main_allowlists($mdl);
        if ($action === 'remove' && (string)$mdl->managed === '') {
            $cnf->unlock();
            echo "none" . PHP_EOL;
            unisense_exit(0);
        }
        $res = $mdl->syncAndSave($action === 'remove', $action === 'remove' ?
            'UniSense: removed the Privacy policy and rules' : 'UniSense Privacy: settings applied');
        $cnf->unlock();
        if (count($res['errors'])) {
            fwrite(STDERR, 'Privacy settings not valid: ' . implode('; ', $res['errors']) . PHP_EOL);
            unisense_exit(1);
        }
        $changed = array_keys(array_filter($res, function ($v, $k) {
            return $k !== 'errors' && $v;
        }, ARRAY_FILTER_USE_BOTH));
        echo (count($changed) ? implode(' ', $changed) : ($action === 'remove' ? 'none' : 'unchanged')) . PHP_EOL;
        if (($argv[2] ?? '') === 'apply' && count($changed)) {
            /* from Shield: an approved website ended (or started); a cached answer would outlive it */
            $flush = ['flushall'];
            if (preg_match('/^svc:([a-z0-9_,]+)$/', $argv[3] ?? '', $m) && main_allowlists(new Privacy()) === $allowBefore) {
                /* only blocked-services windows moved (profiles): just those apps' names */
                $flush = [];
                foreach (explode(',', $m[1]) as $id) {
                    foreach (Privacy::SERVICES[$id][2] ?? [] as $d) {
                        $flush[] = 'flush:' . $d;
                    }
                }
            }
            $quick = $mdl->quickWildcards() !== null ? ['quick'] : [];
            Privacy::applyChanges(in_array('dnsbl', $changed) ? array_merge($changed, $quick, $flush) : $changed);
        }
    } elseif ($action === 'refresh') {
        /*
         * daily (cron): Unbound downloads a list only when its blocklists are rebuilt; without this
         * the copies only renew at a restart. Only with built-in blocking and UniSense's policy in place.
         */
        $mdl = new Privacy();
        if ((string)$mdl->provider !== 'unbound' || (string)$mdl->managed === '') {
            echo "skipped" . PHP_EOL;
        } else {
            Privacy::applyChanges(['dnsbl']);
            echo "refreshed" . PHP_EOL;
        }
    } elseif ($action === 'apply') {
        /* what a save in the GUI changed, applied in the background (configd: unisense privacy apply) */
        Privacy::applyChanges(array_values(array_filter(explode(',', $argv[2] ?? ''), function ($f) {
            return in_array($f, ['dnsbl', 'stats', 'filter', 'nat', 'vip', 'blockpage', 'flushall', 'quick']) ||
                preg_match('/^flush:[a-z0-9_.-]{1,253}$/', $f);
        })));
    } else {
        $mdl = new Privacy();
        echo json_encode(['managed' => $mdl->managedIds(), 'provider' => (string)$mdl->provider]) . PHP_EOL;
    }
} catch (Throwable $e) {
    $cnf->unlock();
    fwrite(STDERR, 'could not update the Privacy settings: ' . $e->getMessage() . PHP_EOL);
    unisense_exit(1);
}
