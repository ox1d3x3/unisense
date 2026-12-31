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
 * UniSense speed limits and low-ping mode, for the installer (see models/OPNsense/Unisense/Limits.php, LowPing.php).
 *
 *   setup_limits.php remove   takes the limits with their aliases and pipes out, the file that adds their
 *                             rules, and the low-ping mode (uninstall); prints "changed" or "none"
 *   setup_limits.php update   gives limits from before 1.59 their queues; prints "changed" or "none"
 *   setup_limits.php          the limits and the rules OPNsense gets for them, as JSON
 *
 * The caller loads the rules (Filter, IPFW), then the pipes (Shaper), when something changed. While UniSense is installed
 * scripts/unisense/limits.py does all of this.
 */
require_once('script/load_phalcon.php');
if (@include_once(__DIR__ . '/devlog.inc')) {
    unisense_devlog('setup_limits');
} else {
    /* dev logs are optional: a copy without devlog.inc still runs */
    function unisense_exit($code)
    {
        exit((int)$code);
    }
}

use OPNsense\Core\Config;
use OPNsense\Unisense\Limits;
use OPNsense\Unisense\LowPing;

$plugin = getenv('UNISENSE_PLUGIN') ?: '/usr/local/etc/inc/plugins.inc.d/unisense.inc';
$cnf = Config::getInstance();
try {
    if (($argv[1] ?? '') === 'remove') {
        $there = file_exists($plugin);
        if ($there) {
            unlink($plugin);
        }
        $cnf->lock();
        $low = LowPing::there();
        if ($low) {
            $errors = (new LowPing())->put(false, 0, 0, '');
            if (count($errors)) {
                $cnf->unlock();
                fwrite(STDERR, implode('; ', $errors) . PHP_EOL);
                unisense_exit(1);
            }
        }
        $mdl = new Limits();
        if (!$there && !count($mdl->rows())) {
            $cnf->unlock();
            echo $low ? 'changed' : 'none' . PHP_EOL;
            unisense_exit(0);
        }
        $res = $mdl->syncAndSave([], true, 'UniSense: removed the speed limits');
        $cnf->unlock();
        if (count($res['errors'])) {
            fwrite(STDERR, implode('; ', $res['errors']) . PHP_EOL);
            unisense_exit(1);
        }
        echo 'changed' . PHP_EOL;
    } elseif (($argv[1] ?? '') === 'update') {
        $cnf->lock();
        $mdl = new Limits();
        $old = array_filter($mdl->rows(), function ($r) {
            return $r['queue_down'] === '' || $r['queue_up'] === '';
        });
        $res = count($old) ? $mdl->syncAndSave([], false, 'UniSense: queues for the speed limits') : ['errors' => []];
        $cnf->unlock();
        if (count($res['errors'])) {
            fwrite(STDERR, implode('; ', $res['errors']) . PHP_EOL);
            unisense_exit(1);
        }
        echo (count($old) ? 'changed' : 'none') . PHP_EOL;
    } else {
        $mdl = new Limits();
        echo json_encode(['limits' => array_values($mdl->rows()), 'rules' => $mdl->rules()]) . PHP_EOL;
    }
} catch (Throwable $e) {
    $cnf->unlock();
    fwrite(STDERR, 'could not change the speed limits: ' . $e->getMessage() . PHP_EOL);
    unisense_exit(1);
}
