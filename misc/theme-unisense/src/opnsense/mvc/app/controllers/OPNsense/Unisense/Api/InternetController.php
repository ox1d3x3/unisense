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

/**
 * Internet health: the connection now, the last 24 hours (bytes, peak, latency,
 * loss, outages), the firewall's connections and blocks, and the uptime.
 * @package OPNsense\Unisense
 */
class InternetController extends ApiControllerBase
{
    private function answer($raw)
    {
        $raw = trim((string)$raw);
        $out = json_decode($raw, true);
        if (!is_array($out)) {
            return ['ok' => false, 'error' => $raw === '' ? 'no answer from configd (try: service configd restart)' : 'unexpected answer from configd'];
        }
        return $out;
    }

    public function statusAction()
    {
        return $this->answer((new Backend())->configdRun('unisense internet status', false, 30));
    }

    /** the ping of the last 24 hours, with a busy line and with a quiet one */
    public function pingAction()
    {
        return $this->answer((new Backend())->configdRun('unisense internet ping', false, 30));
    }
}
