#!/bin/sh
set -eu
[ "$(id -u)" = 65534 ]
[ "$(id -G)" = 65534 ]
[ -z "${CELETIX_ENDPOINT+x}" ]
[ -z "${CELETIX_ALLOW_HTTP+x}" ]
[ -z "${FIXTURE_SECRET+x}" ]
[ "$(stat -c %a "$HOME")" = 700 ]
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
! grep -Eq '^Cap(Inh|Prm|Eff|Bnd|Amb):[[:space:]]+.*[1-9a-f]' /proc/self/status
if [ "$1" = --version ]; then
  printf 'version\n' >> /tmp/celetix-fixture-invocations
  printf 'Speedtest by Ookla 1.2.0.84 (fixture) Linux/x86_64\n'
  exit 0
fi
[ "$*" = '--accept-license --accept-gdpr --format=jsonl --progress=yes --progress-update-interval=250' ]
printf 'test\n' >> /tmp/celetix-fixture-invocations
printf '%s\n' '{"type":"log","level":"warning","message":"private fixture 192.0.2.1 https://example.invalid/private-result","token":"must-not-reach-benchmark"}'
printf '%s\n' '{"type":"testStart"}' '{"type":"ping","ping":{"latency":2.5}}'
sleep 1.1
printf '%s\n' '{"type":"download","download":{"bandwidth":-1}}'
sleep 0.6
printf '%s\n' '{"type":"download","download":{"bandwidth":125000000}}'
sleep 5
for n in 1 2 3 4 5 6 7 8 9 10; do
  printf '{"type":"download","download":{"bandwidth":%s}}\n' "$((125000000 + n))"
  sleep 0.25
done
printf '%s\n' '{"type":"upload","upload":{"bandwidth":-1}}'
sleep 1.1
printf '%s\n' '{"type":"upload","upload":{"bandwidth":25000000}}'
sleep 5
printf '%s\n' '{"type":"result","download":{"bandwidth":125000000},"upload":{"bandwidth":25000000},"ping":{"latency":2.5},"server":{"id":1,"name":"Fixture","location":"Test","country":"Test","ip":"192.0.2.1"},"interface":{"externalIp":"198.51.100.1"},"isp":"private fixture","result":{"url":"https://example.invalid/private-result"}}'
