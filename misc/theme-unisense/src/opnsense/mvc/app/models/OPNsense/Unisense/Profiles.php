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

namespace OPNsense\Unisense;

use OPNsense\Base\BaseModel;

/**
 * Device profiles (stricter browsing, bedtime, pause), new-device alerts and notifications.
 *
 * The settings live here; the work is done elsewhere:
 * - scripts/unisense/profiles.py (every minute): finds each device by MAC, fills the
 *   unisense_paused table (pause, bedtime, quarantine), notices new devices, notifies
 * - Shield: the rule that refuses unisense_paused everything but the firewall
 * - Privacy: an extra Unbound policy per profile with stricter browsing or blocked services
 */
class Profiles extends BaseModel
{
    /**
     * the profiles that need their own DNS policy (stricter browsing, or blocked services), by uuid:
     * [name, macs, strict, services: the ones blocked right now]. What is blocked right now
     * is worked out by profiles.py every minute (its schedule), and read here.
     */
    public function policyProfiles($withAllows = [])
    {
        $now = self::state()['svc_active'] ?? [];
        $res = [];
        foreach ($this->profiles->profile->iterateItems() as $uuid => $p) {
            $macs = array_values(array_filter(explode(',', (string)$p->devices), 'strlen'));
            $services = array_values(array_filter(explode(',', (string)$p->services), 'strlen'));
            $strict = (string)$p->strict === '1';
            /* a profile with allows of its own (Privacy) needs its policy too */
            if (count($macs) && ($strict || count($services) || in_array($uuid, $withAllows))) {
                $active = (string)$p->svc_hours === '1' ? array_values(array_intersect($services, (array)($now[$uuid] ?? []))) : $services;
                $res[$uuid] = ['name' => (string)$p->name, 'macs' => $macs, 'strict' => $strict, 'services' => $active];
            }
        }
        return $res;
    }

    /** what profiles.py last wrote */
    public static function state()
    {
        $dir = getenv('UNISENSE_PROFILES_DIR') ?: '/var/db/unisense/profiles';
        $st = @json_decode((string)@file_get_contents($dir . '/state.json'), true);
        return is_array($st) ? $st : [];
    }

    /** the current addresses of devices, by MAC, as profiles.py last saw them */
    public static function addresses()
    {
        $st = self::state();
        $res = [];
        foreach (is_array($st['devices'] ?? null) ? $st['devices'] : [] as $mac => $d) {
            $ips = [];
            /* {address: last seen} */
            foreach ((array)($d['ips'] ?? []) as $k => $v) {
                $ip = is_string($k) ? $k : (string)$v;
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    $ips[] = $ip;
                }
            }
            $res[strtolower((string)$mac)] = $ips;
        }
        return $res;
    }
}
