#!/usr/bin/env python3
"""
evtx_triage.py — Windows EVTX triage summariser for the Home SOC Lab project.

Parses one or more .evtx files with python-evtx and produces:
  * a human-readable triage report per file (event-ID / channel counts,
    time range, computers, and technique-relevant field extracts), and
  * a combined summary.json with the same statistics in machine-readable form.

Extracts are tailored to the channels in the lab samples:
  * Security log: 4768/4771 Kerberos results (target user, status code,
    source IP), 4624/4625 logons, 1102 audit-log-cleared.
  * Sysmon: EID 1 process creates (image, command line, parent),
    EID 3 network connections, EID 10 process access (LSASS hunting),
    EID 11 file creates, EID 13 registry value sets, EID 17/18 pipes.

Usage:
    python3 evtx_triage.py samples/*.evtx --outdir output

Requires: python-evtx  (pip install python-evtx)
Author: Yazan Daseh — Home SOC Lab portfolio project.
Sample data: EVTX-ATTACK-SAMPLES (https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)
"""

import argparse
import collections
import json
import os
import sys
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# Kerberos / NTLM status codes seen in 4768/4771/4625 events (keyed by int value)
STATUS_CODES = {
    0x0: "STATUS_SUCCESS",
    0x6: "KDC_ERR_C_PRINCIPAL_UNKNOWN (user does not exist)",
    0x12: "KDC_ERR_CLIENT_REVOKED / account disabled or locked",
    0x18: "KDC_ERR_PREAUTH_FAILED (wrong password)",
    0x25: "KDC_ERR_PREAUTH_REQUIRED / clock skew",
}


def status_meaning(raw):
    try:
        return STATUS_CODES.get(int(raw, 16), "")
    except (TypeError, ValueError):
        return ""

INTERESTING_FIELDS = [
    "TargetUserName", "TargetDomainName", "IpAddress", "IpPort", "Status",
    "ServiceName", "LogonType", "WorkstationName", "SubStatus",
    "Image", "CommandLine", "ParentImage", "ParentCommandLine",
    "SourceImage", "TargetImage", "GrantedAccess", "CallTrace",
    "DestinationIp", "DestinationHostname", "DestinationPort", "SourceIp",
    "TargetFilename", "TargetObject", "Details", "PipeName",
]


def parse_record(xml_text):
    """Return (system_dict, {field_name: value}) for one EVTX record XML."""
    root = ET.fromstring(xml_text)
    system = {}
    sys_el = root.find("e:System", NS)
    if sys_el is not None:
        for child in sys_el:
            tag = child.tag.split("}")[-1]
            if tag == "EventID":
                system["EventID"] = (child.text or "").strip()
            elif tag == "TimeCreated":
                system["TimeCreated"] = child.get("SystemTime", "")
            elif tag in ("Channel", "Computer", "Provider"):
                system[tag] = child.get("Name") if tag == "Provider" else (child.text or "").strip()
    data = {}
    for container_tag in ("EventData", "UserData"):
        container = root.find(f"e:{container_tag}", NS)
        if container is None:
            continue
        for el in container.iter():
            name = el.get("Name")
            if name and el.text:
                data[name] = el.text.strip()
    return system, data


def truncate(value, limit=240):
    if value is None:
        return ""
    value = " ".join(str(value).split())
    return value if len(value) <= limit else value[:limit] + f"... [{len(value)} chars total]"


def triage_file(path):
    stats = {
        "file": os.path.basename(path),
        "total_records": 0,
        "unparsed_records": 0,
        "channels": collections.Counter(),
        "event_ids": collections.Counter(),
        "computers": collections.Counter(),
        "first_event_utc": None,
        "last_event_utc": None,
        "kerberos": [],          # 4768 / 4771 extracts
        "failed_logons": [],     # 4625 extracts
        "log_cleared": [],       # 1102 extracts
        "process_create": [],    # Sysmon 1
        "image_load": [],        # Sysmon 7
        "network_connect": [],   # Sysmon 3
        "process_access": [],    # Sysmon 10
        "file_create": [],       # Sysmon 11
        "registry_set": [],      # Sysmon 13
        "pipes": [],             # Sysmon 17 / 18
    }
    with Evtx(path) as log:
        for record in log.records():
            stats["total_records"] += 1
            try:
                system, data = parse_record(record.xml())
            except Exception:
                stats["unparsed_records"] += 1
                continue
            eid = system.get("EventID", "?")
            channel = system.get("Channel", "?")
            stats["event_ids"][eid] += 1
            stats["channels"][channel] += 1
            stats["computers"][system.get("Computer", "?")] += 1
            ts = system.get("TimeCreated", "")
            if ts:
                if stats["first_event_utc"] is None or ts < stats["first_event_utc"]:
                    stats["first_event_utc"] = ts
                if stats["last_event_utc"] is None or ts > stats["last_event_utc"]:
                    stats["last_event_utc"] = ts

            entry = {"time_utc": ts}
            if eid in ("4768", "4771"):
                entry.update({
                    "event_id": eid,
                    "target_user": data.get("TargetUserName", ""),
                    "domain": data.get("TargetDomainName", ""),
                    "status": data.get("Status", ""),
                    "status_meaning": status_meaning(data.get("Status", "")),
                    "source_ip": data.get("IpAddress", ""),
                    "source_port": data.get("IpPort", ""),
                })
                stats["kerberos"].append(entry)
            elif eid == "4625":
                entry.update({
                    "event_id": eid,
                    "target_user": data.get("TargetUserName", ""),
                    "logon_type": data.get("LogonType", ""),
                    "status": data.get("Status", ""),
                    "sub_status": data.get("SubStatus", ""),
                    "source_ip": data.get("IpAddress", ""),
                    "workstation": data.get("WorkstationName", ""),
                })
                stats["failed_logons"].append(entry)
            elif eid == "1102":
                entry.update({"event_id": eid, "computer": system.get("Computer", "")})
                stats["log_cleared"].append(entry)
            elif channel.startswith("Microsoft-Windows-Sysmon"):
                if eid == "1":
                    entry.update({
                        "image": data.get("Image", ""),
                        "command_line": truncate(data.get("CommandLine", "")),
                        "parent_image": data.get("ParentImage", ""),
                    })
                    stats["process_create"].append(entry)
                elif eid == "7":
                    entry.update({
                        "image": data.get("Image", ""),
                        "image_loaded": data.get("ImageLoaded", ""),
                        "signed": data.get("Signed", ""),
                    })
                    stats["image_load"].append(entry)
                elif eid == "3":
                    entry.update({
                        "image": data.get("Image", ""),
                        "dest_ip": data.get("DestinationIp", ""),
                        "dest_hostname": data.get("DestinationHostname", ""),
                        "dest_port": data.get("DestinationPort", ""),
                    })
                    stats["network_connect"].append(entry)
                elif eid == "10":
                    entry.update({
                        "source_image": data.get("SourceImage", ""),
                        "target_image": data.get("TargetImage", ""),
                        "granted_access": data.get("GrantedAccess", ""),
                        "call_trace": truncate(data.get("CallTrace", ""), 120),
                    })
                    stats["process_access"].append(entry)
                elif eid == "11":
                    entry.update({
                        "image": data.get("Image", ""),
                        "target_filename": data.get("TargetFilename", ""),
                    })
                    stats["file_create"].append(entry)
                elif eid == "13":
                    entry.update({
                        "image": data.get("Image", ""),
                        "target_object": data.get("TargetObject", ""),
                        "details": truncate(data.get("Details", ""), 200),
                    })
                    stats["registry_set"].append(entry)
                elif eid in ("17", "18"):
                    entry.update({
                        "event_id": eid,
                        "pipe_name": data.get("PipeName", ""),
                        "image": data.get("Image", ""),
                    })
                    stats["pipes"].append(entry)

    # Counters are not JSON-serialisable; convert.
    for key in ("channels", "event_ids", "computers"):
        stats[key] = dict(stats[key].most_common())
    return stats


def render_report(stats):
    lines = []
    lines.append(f"# EVTX triage report — {stats['file']}")
    lines.append("")
    lines.append(f"- Total records parsed: **{stats['total_records']}** "
                 f"(unparsed: {stats['unparsed_records']})")
    lines.append(f"- Time range (UTC): {stats['first_event_utc']} → {stats['last_event_utc']}")
    lines.append(f"- Computers: {stats['computers']}")
    lines.append(f"- Channels: {stats['channels']}")
    lines.append(f"- Event IDs: {stats['event_ids']}")
    lines.append("")
    if stats["kerberos"]:
        lines.append("## Kerberos authentication (4768 / 4771)")
        lines.append("")
        lines.append("| Time (UTC) | EID | Target user | Status | Meaning | Source IP:Port |")
        lines.append("|---|---|---|---|---|---|")
        for e in stats["kerberos"]:
            lines.append(f"| {e['time_utc']} | {e['event_id']} | {e['target_user']} | "
                         f"{e['status']} | {e['status_meaning']} | {e['source_ip']}:{e['source_port']} |")
        users = sorted({e['target_user'] for e in stats['kerberos']})
        ips = sorted({e['source_ip'] for e in stats['kerberos']})
        lines.append("")
        lines.append(f"Distinct target users ({len(users)}): {', '.join(users)}")
        lines.append(f"Distinct source IPs ({len(ips)}): {', '.join(ips)}")
        lines.append("")
    if stats["failed_logons"]:
        lines.append("## Failed logons (4625)")
        lines.append("")
        for e in stats["failed_logons"]:
            lines.append(f"- {e['time_utc']} user={e['target_user']} logon_type={e['logon_type']} "
                         f"status={e['status']} sub_status={e['sub_status']} src={e['source_ip']} ws={e['workstation']}")
        lines.append("")
    if stats["log_cleared"]:
        lines.append("## Audit log cleared (1102)")
        lines.append("")
        for e in stats["log_cleared"]:
            lines.append(f"- {e['time_utc']} on {e['computer']}")
        lines.append("")
    if stats["process_create"]:
        lines.append("## Sysmon 1 — Process create")
        lines.append("")
        for e in stats["process_create"]:
            lines.append(f"- {e['time_utc']} `{e['image']}` parent=`{e['parent_image']}`")
            lines.append(f"  cmd: `{e['command_line']}`")
        lines.append("")
    if stats["process_access"]:
        lines.append("## Sysmon 10 — Process access")
        lines.append("")
        for e in stats["process_access"]:
            lines.append(f"- {e['time_utc']} `{e['source_image']}` → `{e['target_image']}` "
                         f"granted_access={e['granted_access']}")
            lines.append(f"  call_trace: `{e['call_trace']}`")
        lines.append("")
    if stats["image_load"]:
        lines.append("## Sysmon 7 — Image load")
        lines.append("")
        for e in stats["image_load"]:
            lines.append(f"- {e['time_utc']} `{e['image']}` loaded `{e['image_loaded']}` (signed={e['signed']})")
        lines.append("")
    if stats["network_connect"]:
        lines.append("## Sysmon 3 — Network connect")
        lines.append("")
        for e in stats["network_connect"]:
            lines.append(f"- {e['time_utc']} `{e['image']}` → {e['dest_ip']} "
                         f"({e['dest_hostname']}) :{e['dest_port']}")
        lines.append("")
    if stats["file_create"]:
        lines.append("## Sysmon 11 — File create")
        lines.append("")
        for e in stats["file_create"]:
            lines.append(f"- {e['time_utc']} `{e['image']}` created `{e['target_filename']}`")
        lines.append("")
    if stats["registry_set"]:
        lines.append("## Sysmon 13 — Registry value set")
        lines.append("")
        for e in stats["registry_set"]:
            lines.append(f"- {e['time_utc']} `{e['image']}` set `{e['target_object']}` = `{e['details']}`")
        lines.append("")
    if stats["pipes"]:
        lines.append("## Sysmon 17/18 — Pipe created / connected")
        lines.append("")
        for e in stats["pipes"]:
            lines.append(f"- {e['time_utc']} EID {e['event_id']} pipe `{e['pipe_name']}` image `{e['image']}`")
        lines.append("")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Triaging Windows EVTX files for SOC analysis.")
    parser.add_argument("files", nargs="+", help="EVTX files to parse")
    parser.add_argument("--outdir", default="output", help="Directory for reports (default: output)")
    args = parser.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    all_stats = []
    for path in args.files:
        stats = triage_file(path)
        all_stats.append(stats)
        report = render_report(stats)
        out_name = os.path.splitext(stats["file"])[0] + "_triage.md"
        with open(os.path.join(args.outdir, out_name), "w") as fh:
            fh.write(report)
        print(f"[+] {stats['file']}: {stats['total_records']} records, "
              f"{len(stats['event_ids'])} distinct event IDs -> {out_name}")
    with open(os.path.join(args.outdir, "summary.json"), "w") as fh:
        json.dump(all_stats, fh, indent=2)
    print(f"[+] Combined statistics written to {os.path.join(args.outdir, 'summary.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
