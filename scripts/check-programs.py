#!/usr/bin/env python3
"""Reads calistod's hello line on stdin and exits 1, naming what is missing, unless every kernel program is attached."""
import json
import sys

EXPECTED = ("tcp_connect", "udp_sendmsg", "udpv6_sendmsg", "cgroup_mkdir")

try:
    areas = json.loads(sys.stdin.read())["message"]["areas"]
    destinations = areas["destinations"]
    listeners = areas["listeners"]
except (ValueError, KeyError, TypeError) as error:
    sys.exit(f"no hello with the areas destinations and listeners ({error!r})")
detail = destinations.get("detail") or {}
if isinstance(detail, str):
    try:
        detail = json.loads(detail)
    except ValueError:
        detail = {}
attached = detail.get("programs") or []
problems = []
missing = [name for name in EXPECTED if name not in attached]
if missing:
    problems.append(f"not attached: {', '.join(missing)} (attached: {', '.join(attached) or 'none'})")
for name, area in (("destinations", destinations), ("listeners", listeners)):
    if area.get("state") != "ready":
        problems.append(f"{name} is {area.get('state')}: {area.get('reason') or area.get('detail') or 'no reason'}")
if problems:
    sys.exit("; ".join(problems))
print(", ".join(attached))
