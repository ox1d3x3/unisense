{#
 # Copyright (C) 2026 ox1d3x3
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<link rel="stylesheet" type="text/css" href="{{ cache_safe('/ui/css/unisense/trafficmap.css') }}">
<link rel="stylesheet" type="text/css" href="{{ cache_safe('/ui/css/unisense/shield.css') }}">
<link rel="stylesheet" type="text/css" href="{{ cache_safe('/ui/css/unisense/devlogs.css') }}">

<div id="udl" class="utm ush udl"
     data-t-title="{{ lang._('Dev logs') }}"
     data-t-recording="{{ lang._('Recording') }}"
     data-t-off="{{ lang._('Not recording') }}"
     data-t-record="{{ lang._('Record') }}"
     data-t-record-help="{{ lang._('Turn this on, then use the firewall as usual or repeat what goes wrong. Every UniSense tool notes what it does, how long it takes and every error. It switches itself off when the time is up.') }}"
     data-t-start="{{ lang._('Start recording') }}"
     data-t-restart="{{ lang._('Restart the timer') }}"
     data-t-stop="{{ lang._('Stop now') }}"
     data-t-export="{{ lang._('Export') }}"
     data-t-export-help="{{ lang._('One file with the logs, a short summary and the firewall details that matter. Send it to whoever helps you.') }}"
     data-t-anon="{{ lang._('Hide device addresses and names') }}"
     data-t-download="{{ lang._('Download dev logs') }}"
     data-t-clear="{{ lang._('Clear logs') }}"
     data-t-problems="{{ lang._('Latest problems') }}"
     data-t-no-problems="{{ lang._('No problems recorded.') }}"
     data-t-what="{{ lang._('What is recorded') }}"
     data-t-error="{{ lang._('Could not read the dev logs. Check your privileges or try again.') }}">
    <div class="utm-loading"><i class="fa fa-spinner fa-pulse fa-fw"></i></div>
</div>

<script src="{{ cache_safe('/ui/js/unisense/devlogs.js') }}"></script>
