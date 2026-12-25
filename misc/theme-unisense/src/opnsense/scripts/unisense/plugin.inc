<?php

/*
 * UniSense's speed limits, for OPNsense's firewall. setup_limits.php puts this file into
 * /usr/local/etc/inc/plugins.inc.d/unisense.inc while there is a limit, and removes it with the last one.
 * OPNsense calls unisense_firewall() each time it loads its rules. The rules are "match" rules: they allow and
 * block nothing (see models/OPNsense/Unisense/Limits.php). Whatever goes wrong here must never keep the others
 * from loading.
 *
 * Copyright (C) 2026 ox1d3x3, BSD 2-Clause (see LICENSE)
 */

function unisense_firewall($fw)
{
    try {
        if (class_exists('\OPNsense\Unisense\Limits')) {
            foreach ((new \OPNsense\Unisense\Limits())->rules() as $rule) {
                $fw->registerFilterRule(1, $rule);
            }
        }
    } catch (\Throwable $e) {
        error_log('UniSense speed limits: ' . $e->getMessage());
    }
}
