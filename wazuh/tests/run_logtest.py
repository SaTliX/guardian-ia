"""Replay Windows events through a running Wazuh manager and check which rule fires.

Runs inside the manager container (Wazuh's own Python is enough):

    /var/ossec/framework/python/bin/python3 run_logtest.py cases.json --clock night

It talks to the same engine as /var/ossec/bin/wazuh-logtest, through its
socket, so it can keep one session per case (needed for the frequency and
correlation rules) and read the decision as JSON.
"""

import argparse
import json
import socket
import struct
import sys

SOCKET = "/var/ossec/queue/sockets/logtest"
HOST = "WS-ACCOUNTING-01"


def event(template, **f):
    """Windows Security events as the Wazuh agent forwards them (eventchannel JSON)."""
    system = {
        "providerName": "Microsoft-Windows-Security-Auditing",
        "providerGuid": "{54849625-5478-4994-a5ba-3e3b0328c30d}",
        "channel": "Security",
        "computer": HOST,
        "level": "0",
    }
    if template == "logon_failure":
        system.update(eventID="4625", severityValue="AUDIT_FAILURE", keywords="0x8010000000000000")
        data = {"targetUserName": f["user"], "targetDomainName": "CONTOSO", "logonType": "3",
                "status": "0xc000006d", "subStatus": "0xc000006a", "ipAddress": f["ip"], "ipPort": "51515",
                "workstationName": "-", "logonProcessName": "NtLmSsp", "authenticationPackageName": "NTLM"}
    elif template == "logon_success":
        system.update(eventID="4624", severityValue="AUDIT_SUCCESS", keywords="0x8020000000000000")
        data = {"targetUserName": f["user"], "targetDomainName": "CONTOSO", "logonType": f["logonType"],
                "ipAddress": f["ip"], "ipPort": "51516", "workstationName": "-",
                "logonProcessName": "User32" if f["logonType"] == "10" else "NtLmSsp",
                "authenticationPackageName": "Negotiate", "targetUserSid": "S-1-5-21-1-2-3-1104"}
    elif template == "group_member_added":
        system.update(eventID="4732", severityValue="AUDIT_SUCCESS", keywords="0x8020000000000000")
        data = {"memberName": "-", "memberSid": "S-1-5-21-1-2-3-1105", "targetUserName": f["group"],
                "targetDomainName": "Builtin", "targetSid": f["groupSid"], "subjectUserSid": "S-1-5-21-1-2-3-500",
                "subjectUserName": "helpdesk", "subjectDomainName": "CONTOSO", "subjectLogonId": "0x3e7"}
    else:
        raise ValueError(f"unknown template {template}")
    return json.dumps({"win": {"system": system, "eventdata": data}})


def request(payload):
    raw = json.dumps(payload).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(SOCKET)
        s.sendall(struct.pack("<I", len(raw)) + raw)
        size = struct.unpack("<I", recv_exact(s, 4))[0]
        return json.loads(recv_exact(s, size))


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("logtest socket closed")
        buf += chunk
    return buf


def process(log, token):
    params = {"event": log, "log_format": "eventchannel", "location": "EventChannel"}
    if token:
        params["token"] = token
    reply = request({"version": 1, "origin": {"name": "guardian-ia-ci", "module": "logtest"},
                     "command": "log_processing", "parameters": params})
    if reply.get("error"):
        raise RuntimeError(f"logtest error: {reply}")
    return reply["data"]


def run_case(case):
    token, output = None, {}
    for spec in case["events"]:
        spec = dict(spec)
        repeat = spec.pop("repeat", 1)
        template = spec.pop("template")
        for _ in range(repeat):
            data = process(event(template, **spec), token)
            token = data.get("token", token)
            output = data["output"]
    rule = output.get("rule", {})
    expect = case["expect"]
    ok = True
    if "rule" in expect:
        ok &= rule.get("id") == expect["rule"]
    if "rule_not" in expect:
        ok &= rule.get("id") != expect["rule_not"]
    if "level" in expect:
        ok &= rule.get("level") == expect["level"]
    if not ok:
        print(json.dumps(output, indent=1)[:3000])
    return ok, rule


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cases")
    parser.add_argument("--clock", choices=["day", "night"], required=True)
    args = parser.parse_args()
    cases = [c for c in json.load(open(args.cases))["cases"] if c["clock"] == args.clock]
    failures = 0
    for case in cases:
        ok, rule = run_case(case)
        failures += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {case['name']}: rule {rule.get('id')} "
              f"(level {rule.get('level')}) {rule.get('description', '')}")
    print(f"{len(cases) - failures}/{len(cases)} passed ({args.clock})")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
