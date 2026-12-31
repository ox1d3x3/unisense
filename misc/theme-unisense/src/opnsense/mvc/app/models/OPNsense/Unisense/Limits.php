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
use OPNsense\Firewall\Alias;
use OPNsense\TrafficShaper\TrafficShaper;

/**
 * Speed limits, for the Internet, of single devices and of whole Wi-Fi networks.
 *
 * Each has a pf table with its addresses (unisense_limit_<slot>, filled by scripts/unisense/limits.py), a pipe each
 * way with a queue in it (Firewall > Shaper, marked "UniSense") and "match" rules that send the traffic of that table
 * into the queues. Not into the pipes: what is sent to a pipe itself waits in one plain line of 50 packets, whatever
 * scheduler it has, and a device that downloads loses its own game's packets there (tests/freebsd/lowping.sh).
 * A match rule neither allows nor blocks anything, so the other rules go on as they are, and packets that match none
 * never get near a pipe. OPNsense can't store such rules: scripts/unisense/plugin.inc adds them each time the rules are
 * loaded. That file is only in OPNsense's plugin folder while there is a limit.
 *
 * Rules must never point at a pipe that is not there: pf would drop those packets. The order for that is in
 * LimitsController::apply(), tried on a real FreeBSD by tests/freebsd/limits.sh.
 * @package OPNsense\Unisense
 */
class Limits extends BaseModel
{
    const MOST = 32;
    const TABLE = 'unisense_limit_';
    const HOME = 'unisense_local';
    const NO_LIMIT = 4000;                  // Mbit/s: a pipe has to have a speed, and 4.29 Gbit/s is the most
    /* not limited: from one network at home to another */
    const HOME_NETS = ['10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', 'fc00::/7', 'fe80::/10', 'ff00::/8'];

    /**
     * @return array of [slot, kind, who, down, up, pipe_down, pipe_up, queue_down, queue_up], by slot
     */
    public function rows()
    {
        $res = [];
        foreach ($this->limits->limit->iterateItems() as $uuid => $n) {
            $res[(int)(string)$n->slot] = ['uuid' => $uuid, 'slot' => (int)(string)$n->slot, 'kind' => (string)$n->kind, 'who' => (string)$n->who,
                'down' => (int)(string)$n->down, 'up' => (int)(string)$n->up, 'pipe_down' => (string)$n->pipe_down, 'pipe_up' => (string)$n->pipe_up,
                'queue_down' => (string)$n->queue_down, 'queue_up' => (string)$n->queue_up];
        }
        ksort($res);
        return $res;
    }

    /**
     * set, change or (0 both ways) take away one limit
     * @return string what is wrong, or ''
     */
    public function put($kind, $who, $down, $up)
    {
        $have = null;
        $used = [];
        foreach ($this->limits->limit->iterateItems() as $uuid => $n) {
            $used[(int)(string)$n->slot] = true;
            if ((string)$n->kind === $kind && (string)$n->who === $who) {
                $have = $uuid;
            }
        }
        if (!$down && !$up) {
            if ($have !== null) {
                $this->limits->limit->del($have);
            }
            return '';
        }
        if ($have === null) {
            $slot = 1;
            while (isset($used[$slot])) {
                $slot++;
            }
            if ($slot > self::MOST) {
                return sprintf('There can be %d limits at most.', self::MOST);
            }
            $node = $this->limits->limit->Add();
            $node->setNodes(['slot' => (string)$slot, 'kind' => $kind, 'who' => $who]);
        } else {
            $node = $this->getNodeByReference('limits.limit.' . $have);
        }
        $node->down = (string)$down;
        $node->up = (string)$up;
        return '';
    }

    /**
     * The aliases and pipes that belong to the limits, made, changed or removed; everything is saved. Runs under the
     * caller's config lock.
     * @param array $names who => the name to show in Firewall > Shaper
     * @param bool $remove take everything out (uninstall)
     * @return array ['changed' => bool, 'errors' => []]
     */
    public function syncAndSave($names = [], $remove = false, $description = 'UniSense: speed limits')
    {
        if ($remove) {
            foreach (array_column($this->rows(), 'uuid') as $uuid) {
                $this->limits->limit->del($uuid);
            }
        }
        $errors = [];
        $changed = $this->pipes($names, $errors);
        $changed = $this->aliases($errors) || $changed;
        foreach ($this->performValidation() as $msg) {
            $errors[] = $msg->getMessage();
        }
        if (count($errors)) {
            return ['changed' => false, 'errors' => $errors];
        }
        $this->serializeToConfig(false, true);
        Config::getInstance()->save(['description' => $description]);
        return ['changed' => $changed, 'errors' => []];
    }

    /**
     * What OPNsense finds wrong in its shaper. It looks up what a queue or a rule names in a list made before our own
     * new pipes and queues were there, so that one question is answered here.
     * @param TrafficShaper $shaper
     * @return array of messages
     */
    public static function wrong($shaper)
    {
        $there = [];
        foreach (['pipes' => 'pipe', 'queues' => 'queue'] as $box => $item) {
            foreach ($shaper->$box->$item->iterateItems() as $uuid => $node) {
                $there[$uuid] = true;
            }
        }
        $errors = [];
        foreach ($shaper->performValidation() as $msg) {
            $names = preg_match('/^(queues\.queue\..+\.pipe|rules\.rule\..+\.target)$/D', $msg->getField()) ? $shaper->getNodeByReference($msg->getField()) : null;
            if ($names === null || !isset($there[(string)$names])) {
                $errors[] = $msg->getField() . ': ' . $msg->getMessage();
            }
        }
        return $errors;
    }

    private function pipes($names, &$errors)
    {
        $shaper = new TrafficShaper();
        $have = [];
        foreach ($shaper->pipes->pipe->iterateItems() as $uuid => $node) {
            if (strpos((string)$node->description, 'UniSense: ') === 0) {
                $have[$uuid] = $node;
            }
        }
        $lines = [];                                // our queues
        foreach ($shaper->queues->queue->iterateItems() as $uuid => $node) {
            if (strpos((string)$node->description, 'UniSense: ') === 0) {
                $lines[$uuid] = $node;
            }
        }
        $keep = [];
        $changed = false;
        foreach ($this->limits->limit->iterateItems() as $n) {
            foreach (['down' => 'download', 'up' => 'upload'] as $way => $text) {
                $field = 'pipe_' . $way;
                // what OPNsense takes as a description
                $who = str_replace("'", '', (string)($names[(string)$n->who] ?? $n->who));
                $who = trim(preg_replace('/[^\p{L}\p{N}._]+/u', ' ', $who)) ?: 'limit ' . $n->slot;
                $want = ['enabled' => '1', 'bandwidth' => (string)((int)(string)$n->$way ?: self::NO_LIMIT), 'bandwidthMetric' => 'Mbit', 'scheduler' => 'fq_codel', 'mask' => 'none',
                    'description' => mb_substr('UniSense: ' . $who, 0, 200) . ' (' . $text . ')'];
                $uuid = (string)$n->$field;
                $node = $have[$uuid] ?? null;
                if ($node !== null && !isset($names[(string)$n->who])) {
                    unset($want['description']);        // it has its name already
                }
                if ($node === null) {
                    $number = $shaper->newPipeNumber();
                    $node = $shaper->pipes->pipe->Add();
                    $node->number = (string)$number;
                    $uuid = $node->getAttribute('uuid');
                    $n->$field = $uuid;
                    $changed = true;
                }
                foreach ($want as $k => $v) {
                    if ((string)$node->$k !== $v) {
                        $node->$k = $v;
                        $changed = true;
                    }
                }
                $keep[$uuid] = true;
                $field = 'queue_' . $way;
                $line = $lines[(string)$n->$field] ?? null;
                if ($line === null) {
                    $number = $shaper->newQueueNumber();
                    $line = $shaper->queues->queue->Add();
                    $line->number = (string)$number;
                    $n->$field = $line->getAttribute('uuid');
                    $changed = true;
                }
                foreach (['enabled' => '1', 'pipe' => $uuid, 'weight' => '100', 'mask' => 'none', 'description' => (string)$node->description] as $k => $v) {
                    if ((string)$line->$k !== $v) {
                        $line->$k = $v;
                        $changed = true;
                    }
                }
                $keep[(string)$n->$field] = true;
            }
        }
        foreach (array_diff_key($lines, $keep) as $uuid => $node) {
            $shaper->queues->queue->del($uuid);
            $changed = true;
        }
        foreach (array_diff_key($have, $keep) as $uuid => $node) {
            $shaper->pipes->pipe->del($uuid);
            $changed = true;
        }
        if ($changed) {
            $errors = array_merge($errors, self::wrong($shaper));
            if (!count($errors)) {
                $shaper->serializeToConfig(false, true);
            }
        }
        return $changed;
    }

    private function aliases(&$errors)
    {
        $want = [];
        foreach ($this->rows() as $slot => $r) {
            $want[self::TABLE . $slot] = ['type' => 'external', 'content' => '', 'description' => 'UniSense: speed limit ' . $slot];
        }
        if (count($want)) {
            $want[self::HOME] = ['type' => 'network', 'content' => implode("\n", self::HOME_NETS), 'description' => 'UniSense: at home, where speed limits do not count'];
        }
        $alias = new Alias();
        $changed = false;
        foreach ($alias->aliases->alias->iterateItems() as $uuid => $node) {
            $name = (string)$node->name;
            if (strpos($name, self::TABLE) !== 0 && $name !== self::HOME) {
                continue;
            }
            if (!isset($want[$name])) {
                $alias->aliases->alias->del($uuid);
                $changed = true;
                continue;
            }
            if ((string)$node->type !== $want[$name]['type'] || (string)$node->enabled !== '1' || (string)$node->content !== $want[$name]['content']) {
                $node->setNodes($want[$name] + ['enabled' => '1']);
                $changed = true;
            }
            unset($want[$name]);
        }
        foreach ($want as $name => $set) {
            $node = $alias->aliases->alias->Add();
            $node->setNodes($set + ['enabled' => '1', 'name' => $name]);
            $changed = true;
        }
        if ($changed) {
            foreach ($alias->performValidation() as $msg) {
                $errors[] = $msg->getField() . ': ' . $msg->getMessage();
            }
            if (!count($errors)) {
                $alias->serializeToConfig(false, true);
            }
        }
        return $changed;
    }

    /**
     * What OPNsense needs to know for each limit's rules: see scripts/unisense/plugin.inc
     * @return array of rules for Plugin::registerFilterRule()
     */
    public function rules()
    {
        $res = [];
        foreach ($this->rows() as $slot => $r) {
            $table = '<' . self::TABLE . $slot . '>';
            $home = '<' . self::HOME . '>';
            $to_what = $r['queue_down'] !== '' && $r['queue_up'] !== '' ? 'queue' : 'pipe';     // a limit from before 1.59
            foreach (['in' => [$table, $home, 'to_not', $to_what . '_up', $to_what . '_down'], 'out' => [$home, $table, 'from_not', $to_what . '_down', $to_what . '_up']] as $direction => [$from, $to, $not, $first, $back]) {
                // the first: packets the way of the rule; the second: their answers
                $res[] = ['type' => 'match', 'direction' => $direction, 'ipprotocol' => 'inet46', 'quick' => false, 'log' => false, 'from' => $from, 'to' => $to, $not => true,
                    'shaper1' => $r[$first], 'shaper2' => $r[$back], 'descr' => sprintf('UniSense: speed limit %d', $slot)];
            }
        }
        return $res;
    }
}
