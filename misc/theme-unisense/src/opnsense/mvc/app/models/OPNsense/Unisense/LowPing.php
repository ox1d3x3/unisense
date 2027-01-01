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
        return count(self::theirs(new TrafficShaper(), $interface));
    }

    /** uuid => rule, switched on and not ours */
    private static function theirs($shaper, $interface)
    {
        return array_filter(iterator_to_array($shaper->rules->rule->iterateItems()), function ($node) use ($interface) {
            return !self::ours($node) && (string)$node->enabled === '1' && in_array($interface, [(string)$node->interface, (string)$node->interface2], true);
        });
    }

    /**
     * the same rules as the page shows them: where each sends its traffic, and how fast that is
     * @return array [{name, way: in|out|'', queue: bool, scheduler, kbit}], twelve at most
     */
    public static function found($interface)
    {
        $shaper = new TrafficShaper();
        $pipes = iterator_to_array($shaper->pipes->pipe->iterateItems());
        $queues = iterator_to_array($shaper->queues->queue->iterateItems());
        $unit = ['bit' => 0.001, 'Kbit' => 1, 'Mbit' => 1000, 'Gbit' => 1000000];
        $out = [];
        foreach (array_slice(self::theirs($shaper, $interface), 0, 12, true) as $node) {
            $to = (string)$node->target;
            $pipe = $pipes[isset($queues[$to]) ? (string)$queues[$to]->pipe : $to] ?? null;
            $out[] = ['name' => (string)$node->description, 'way' => (string)$node->direction, 'queue' => isset($queues[$to]), 'scheduler' => $pipe ? (string)$pipe->scheduler : '',
                'kbit' => $pipe ? (int)round((float)(string)$pipe->bandwidth * ($unit[(string)$pipe->bandwidthMetric] ?? 1)) : 0];
        }
        return $out;
    }

    /** how many of them wait, switched off, until the mode is off again */
    public function waiting()
    {
        return count(array_filter(explode(',', (string)$this->paused)));
    }

    /**
     * Switches it on with these speeds, or off, and saves. Runs under the caller's config lock.
     * @param bool $on
     * @param int $down kbit/s
     * @param int $up kbit/s
     * @param string $interface wan, opt1...
     * @param bool $replace on: the person's own rules for this interface are switched off (not deleted) until the mode is off again
     * @return array what is wrong; empty when all is well
     */
    public function put($on, $down, $up, $interface, $replace = false)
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
        $wait = array_filter(explode(',', (string)$this->paused));
        if ($on && $replace) {
            foreach (self::theirs($shaper, $interface) as $uuid => $node) {
                $node->enabled = '0';
                $wait[] = $uuid;
            }
        } elseif (!$on) {
            foreach (iterator_to_array($shaper->rules->rule->iterateItems()) as $uuid => $node) {
                if (in_array($uuid, $wait, true)) {
                    $node->enabled = '1';
                }
            }
            $wait = [];
        }
        $this->paused = implode(',', array_unique($wait));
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
        $errors = Limits::wrong($shaper);
        foreach ($this->performValidation() as $msg) {
            $errors[] = $msg->getField() . ': ' . $msg->getMessage();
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
