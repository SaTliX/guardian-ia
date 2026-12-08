#!/usr/bin/env bash
# Start a Wazuh manager with guardian_rules.xml loaded and replay the test cases
# through the analysisd queue (replay_events.py explains why not wazuh-logtest).
# Usage: wazuh/tests/run_in_docker.sh day|night
#
# Rule 100002 depends on the manager's local time, so the container gets a fixed
# UTC offset that puts its clock at 10:00-ish ("day") or 22:00-ish ("night").
set -euo pipefail

clock="$1"
image="wazuh/wazuh-manager:4.14.11"
root="$(cd "$(dirname "$0")/../.." && pwd)"
case "$clock" in day) target=10 ;; night) target=22 ;; *) echo "day|night" >&2; exit 2 ;; esac

# Offset (hours) that turns the current UTC hour into the target hour, in [-12, 11].
utc_hour=$((10#$(date -u +%H)))
delta=$(( ( (target - utc_hour) % 24 + 24 ) % 24 ))
(( delta > 11 )) && delta=$(( delta - 24 ))
# Etc/GMT zone names use the inverted POSIX sign: Etc/GMT-3 is UTC+3.
if (( delta == 0 )); then zone="Etc/GMT"; elif (( delta > 0 )); then zone="Etc/GMT-$delta"; else zone="Etc/GMT+$(( -delta ))"; fi
echo "UTC hour $utc_hour, using $zone so the manager clock is near $target:00"

name="wazuh-$clock"
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" \
  -v "/usr/share/zoneinfo/$zone:/etc/localtime:ro" \
  -v "$root/wazuh/rules/guardian_rules.xml:/var/ossec/etc/rules/guardian_rules.xml:ro" \
  -v "$root/wazuh/tests:/tests:ro" \
  "$image" >/dev/null

py=/var/ossec/framework/python/bin/python3
for i in $(seq 1 90); do
  if docker exec "$name" test -S /var/ossec/queue/sockets/queue 2>/dev/null; then break; fi
  sleep 2
done
# analysisd opens the socket before it finishes loading the ruleset: wait for it.
for i in $(seq 1 60); do
  docker exec "$name" grep -q "wazuh-analysisd: INFO: Started" /var/ossec/logs/ossec.log 2>/dev/null && break
  sleep 2
done
sleep 5
docker exec "$name" grep -E "wazuh-analysisd" /var/ossec/logs/ossec.log | head -20
docker exec "$name" date
if ! docker exec "$name" test -S /var/ossec/queue/sockets/queue; then
  docker logs "$name" | tail -50
  exit 1
fi

# The rules file must load without errors or warnings (duplicate IDs included).
if docker exec "$name" grep -E "wazuh-analysisd: (WARNING|ERROR|CRITICAL)" /var/ossec/logs/ossec.log | grep -E "guardian_rules|'1001[0-9]{2}'"; then
  echo "guardian_rules.xml produced errors at load time" >&2
  exit 1
fi

status=0
docker exec "$name" "$py" /tests/replay_events.py /tests/cases.json --clock "$clock" || status=$?
if (( status != 0 )); then
  docker exec "$name" tail -30 /var/ossec/logs/ossec.log
  docker exec "$name" sh -c "tail -5 /var/ossec/logs/alerts/alerts.json | cut -c1-1500"
fi
docker rm -f "$name" >/dev/null
exit "$status"
