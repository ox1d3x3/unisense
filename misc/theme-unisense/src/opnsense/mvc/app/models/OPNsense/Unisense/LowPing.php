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
use OPNsense\Core\Config;
use OPNsense\TrafficShaper\TrafficShaper;

/**
 * Low-ping mode: OPNsense's own shaper (Firewall > Shaper) set up as its guide against bufferbloat does it, for the
 * Internet interface. A pipe each way, a little slower than the line, with FQ-CoDel, a queue in it and a rule that
 * sends everything there. So the queue builds up here, where it is kept short and fair, and not in the modem.
 *
 * The rules have to name the queues: what is sent to a pipe itself waits in one plain line of 50 packets, whatever
 * scheduler the pipe has. Seen on a real FreeBSD: tests/freebsd/lowping.sh.
 *
 * All six are marked by their description (MARK); it must not begin like the ones of the speed limits (Limits.php),
 * which clears away what it does not know.
 * @package OPNsense\Unisense
 */
class LowPing extends BaseModel
{
    const MARK = 'UniSense low ping';
    const LEAST = 500;                      // kbit/s
    const MOST = 4000000;

    private static function ours($node)
    {
        return strpos((string)$node->description, self::MARK) === 0;
    }

    /**
     * the rules somebody made for this interface: two shapers for one line would fight
     * @return int
     */
    public static function others($interface)
    {
        $n = 0;
        foreach ((new TrafficShaper())->rules->rule->iterateItems() as $node) {
            if (!self::ours($node) && (string)$node->enabled === '1' && in_array($interface, [(string)$node->interface, (string)$node->interface2])) {
                $n++;
            }
        }
        return $n;
    }

    /**
     * Switches it on with these speeds, or off, and saves. Runs under the caller's config lock.
     * @param bool $on
     * @param int $down kbit/s
     * @param int $up kbit/s
     * @param string $interface wan, opt1...
     * @return array what is wrong; empty when all is well
     */
    public function put($on, $down, $up, $interface)
    {
        if ($on && (min($down, $up) < self::LEAST || max($down, $up) > self::MOST)) {
            return ['Use speeds between 0.5 and 4000 Mbit/s.'];
        }
        $shaper = new TrafficShaper();
        // made new each time: what somebody changed in them by hand is put right too
        foreach (['rules' => 'rule', 'queues' => 'queue', 'pipes' => 'pipe'] as $box => $item) {
            foreach (iterator_to_array($shaper->$box->$item->iterateItems()) as $uuid => $node) {
                if (self::ours($node)) {
                    $shaper->$box->$item->del($uuid);
                }
            }
        }
        if ($on) {
            $first = 1;
            foreach ($shaper->rules->rule->iterateItems() as $node) {
                $first = max($first, (int)(string)$node->sequence + 1);
            }
            foreach (['download' => ['in', $down], 'upload' => ['out', $up]] as $way => [$direction, $speed]) {
                $text = self::MARK . ' (' . $way . ')';
                $number = $shaper->newPipeNumber();
                $pipe = $shaper->pipes->pipe->Add();
                $pipe->setNodes(['number' => (string)$number, 'enabled' => '1', 'bandwidth' => (string)$speed, 'bandwidthMetric' => 'Kbit', 'mask' => 'none',
                    // marks packets instead of dropping them, but not on a slow line: there they would wait
                    'scheduler' => 'fq_codel', 'codel_ecn_enable' => $speed >= 4000 ? '1' : '0', 'description' => $text]);
                $number = $shaper->newQueueNumber();
                $queue = $shaper->queues->queue->Add();
                $queue->setNodes(['number' => (string)$number, 'enabled' => '1', 'pipe' => $pipe->getAttribute('uuid'), 'weight' => '100', 'mask' => 'none', 'description' => $text]);
                $rule = $shaper->rules->rule->Add();
                $rule->setNodes(['enabled' => '1', 'sequence' => (string)$first++, 'interface' => $interface, 'proto' => 'ip', 'source' => 'any', 'src_port' => 'any',
                    'destination' => 'any', 'dst_port' => 'any', 'direction' => $direction, 'target' => $queue->getAttribute('uuid'), 'description' => $text]);
            }
        }
        $this->on = $on ? '1' : '0';
        if ($on) {
            $this->down = (string)$down;
            $this->up = (string)$up;
        }
        $this->since = (string)time();
        $errors = [];
        foreach ([$shaper, $this] as $mdl) {
            foreach ($mdl->performValidation() as $msg) {
                $errors[] = $msg->getField() . ': ' . $msg->getMessage();
            }
        }
        if (!count($errors)) {
            $shaper->serializeToConfig(false, true);
            $this->serializeToConfig(false, true);
            Config::getInstance()->save(['description' => 'UniSense: low-ping mode ' . ($on ? 'on' : 'off')]);
        }
        return $errors;
    }

    /** is something of it in the shaper? */
    public static function there()
    {
        foreach ((new TrafficShaper())->pipes->pipe->iterateItems() as $node) {
            if (self::ours($node)) {
                return true;
            }
        }
        return false;
    }
}
