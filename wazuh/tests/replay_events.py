"""Replay Windows Security events through a running Wazuh manager and check the alerts.

Runs inside the manager container, with Wazuh's own Python:

    /var/ossec/framework/python/bin/python3 replay_events.py cases.json --clock night

Why not wazuh-logtest: logtest sends every event through the generic decoders,
so an eventchannel event comes out as decoder "json" and the Windows rule chain
(60000 -> 60001 -> ...), which requires decoded_as windows_eventchannel, never
matches. Instead, events are written to the analysisd queue exactly as the
manager receives them from an agent's eventchannel reader (queue id 'f', the
XML event wrapped in JSON), so they go through the real Windows decoder and the
real correlation state. The verdict is read back from alerts.json.
"""

import argparse
import json
import socket
import sys
import time
from datetime import datetime, timezone
from xml.sax.saxutils import escape

QUEUE = "/var/ossec/queue/sockets/queue"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
HOST = "WS-ACCOUNTING-01"
PROVIDER = ("Microsoft-Windows-Security-Auditing", "{54849625-5478-4994-a5ba-3e3b0328c30d}")
# Keywords bit "Audit Success" / "Audit Failure", from which Wazuh derives severityValue.
SUCCESS, FAILURE = "0x8020000000000000", "0x8010000000000000"

_record_id = 1000


def event_data(template, f):
    if template == "logon_failure":
        return "4625", FAILURE, "An account failed to log on.", {
            "SubjectUserSid": "S-1-0-0", "TargetUserName": f["user"], "TargetDomainName": "CONTOSO",
            "Status": "0xc000006d", "SubStatus": "0xc000006a", "LogonType": "3",
            "LogonProcessName": "NtLmSsp", "AuthenticationPackageName": "NTLM",
            "WorkstationName": "ATTACKER", "IpAddress": f["ip"], "IpPort": "51515"}
    if template == "logon_success":
        return "4624", SUCCESS, "An account was successfully logged on.", {
            "SubjectUserSid": "S-1-5-18", "TargetUserSid": "S-1-5-21-1-2-3-1104",
            "TargetUserName": f["user"], "TargetDomainName": "CONTOSO", "LogonType": f["logonType"],
            "LogonProcessName": "User32" if f["logonType"] == "10" else "NtLmSsp",
            "AuthenticationPackageName": f.get("auth", "Negotiate"), "WorkstationName": "WS-REMOTE",
            "IpAddress": f["ip"], "IpPort": "51516"}
    if template == "group_member_added":
        return "4732", SUCCESS, "A member was added to a security-enabled local group.", {
            "MemberName": "-", "MemberSid": "S-1-5-21-1-2-3-1105", "TargetUserName": f["group"],
            "TargetDomainName": "Builtin", "TargetSid": f["groupSid"],
            "SubjectUserSid": "S-1-5-21-1-2-3-500", "SubjectUserName": "helpdesk",
            "SubjectDomainName": "CONTOSO", "SubjectLogonId": "0x3e7"}
    raise ValueError(f"unknown template {template}")


def agent_message(template, f):
    """Return (record id, message) as the eventchannel reader of a Wazuh agent sends it."""
    global _record_id
    _record_id += 1
    event_id, keywords, message, data = event_data(template, f)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
    # The agent sends attributes in single quotes, and the manager's XML reader expects that.
    fields = "".join(f"<Data Name='{k}'>{escape(v)}</Data>" for k, v in data.items())
    xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='{PROVIDER[0]}' Guid='{PROVIDER[1]}'/><EventID>{event_id}</EventID>"
        "<Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode>"
        f"<Keywords>{keywords}</Keywords><TimeCreated SystemTime='{now}'/>"
        f"<EventRecordID>{_record_id}</EventRecordID><Correlation/>"
        "<Execution ProcessID='652' ThreadID='4400'/><Channel>Security</Channel>"
        f"<Computer>{HOST}</Computer><Security/></System><EventData>{fields}</EventData></Event>"
    )
    return str(_record_id), json.dumps({"Message": message, "Event": xml})


def send(sock, message):
    # Same framing as SendMSG(): "<queue id>:<location>:<log>". 'f' = eventchannel.
    sock.sendto(f"f:EventChannel:{message}".encode(), QUEUE)


def wait_for_alert(record_id, offset, timeout=15):
    """Alert produced for this EventRecordID, or None (no rule above the alert level)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        with open(ALERTS, encoding="utf-8") as fh:
            fh.seek(offset)
            for line in fh:
                if not line.endswith("\n"):
                    break  # alert still being written
                alert = json.loads(line)
                if alert.get("data", {}).get("win", {}).get("system", {}).get("eventRecordID") == record_id:
                    return alert
        time.sleep(0.5)
    return None


def run_case(sock, case):
    offset = _alerts_size()
    last = None
    for spec in case["events"]:
        spec = dict(spec)
        repeat = spec.pop("repeat", 1)
        template = spec.pop("template")
        for _ in range(repeat):
            last, message = agent_message(template, spec)
            send(sock, message)
            time.sleep(0.05)  # keep the order analysisd sees
    alert = wait_for_alert(last, offset) or {}
    rule = alert.get("rule", {})
    expect = case["expect"]
    ok = True
    if "rule" in expect:
        ok &= rule.get("id") == expect["rule"]
    if "rule_not" in expect:
        ok &= rule.get("id") != expect["rule_not"]
    if "level" in expect:
        ok &= rule.get("level") == expect["level"]
    return ok, rule


def _alerts_size():
    try:
        with open(ALERTS, "rb") as fh:
            return fh.seek(0, 2)
    except FileNotFoundError:
        return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cases")
    parser.add_argument("--clock", choices=["day", "night"], required=True)
    args = parser.parse_args()
    with open(args.cases, encoding="utf-8") as fh:
        cases = [c for c in json.load(fh)["cases"] if c["clock"] == args.clock]
    failures = 0
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        for case in cases:
            ok, rule = run_case(sock, case)
            failures += not ok
            print(f"[{'PASS' if ok else 'FAIL'}] {case['name']}: rule {rule.get('id')} "
                  f"(level {rule.get('level')}) {rule.get('description', '')}")
    print(f"{len(cases) - failures}/{len(cases)} passed ({args.clock})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
