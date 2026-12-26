#!/usr/bin/env python3
# mnl-to-hex.py: turns `nft --debug=mnl` dumps (docs/evidence/f7-netlink-golden/*.txt) into .hex files, one
# netlink message per line: type, flag letters, payload hex. Run: python3 -I scripts/mnl-to-hex.py FILE...
import re, sys, pathlib
ANSI = re.compile(r"\x1b\[[0-9;]*m")
for path in sys.argv[1:]:
    p = pathlib.Path(path)
    msgs, cur = [], None
    lines = [ANSI.sub("", l) for l in p.read_text().splitlines()]
    i = 0
    while i < len(lines):
        l = lines[i]
        m = re.match(r"\|\s+(\d+)\s+\|\s+\| message length", l)
        if m:
            t = re.match(r"\| (\d+) \| (\S+) \|", lines[i + 1])
            cur = {"type": int(t.group(1)), "flags": t.group(2), "bytes": bytearray(), "len": int(m.group(1))}
            msgs.append(cur)
            i += 4
            continue
        m = re.match(r"\|(\d{5})\|([N-])([B-])\|(\d{5})\|", l)
        if m and cur is not None:
            ln, typ = int(m.group(1)), int(m.group(4))
            if m.group(2) == "N": typ |= 0x8000
            if m.group(3) == "B": typ |= 0x4000
            cur["bytes"] += ln.to_bytes(2, "little") + typ.to_bytes(2, "little")
        else:
            m = re.match(r"\| ([0-9a-f]{2}) ([0-9a-f]{2}) ([0-9a-f]{2}) ([0-9a-f]{2})  \|", l)
            if m and cur is not None:
                cur["bytes"] += bytes(int(x, 16) for x in m.groups())
        i += 1
    out = []
    for c in msgs:
        if len(c["bytes"]) + 16 != c["len"]:
            print("%s: type %d length %d != %d" % (p.name, c["type"], len(c["bytes"]) + 16, c["len"]), file=sys.stderr)
        out.append("%d %s %s" % (c["type"], c["flags"], c["bytes"].hex()))
    p.with_suffix(".hex").write_text("\n".join(out) + "\n")
