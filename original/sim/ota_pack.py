#!/usr/bin/env python3
"""Pack a directory into an SQPK1 OTA bundle (docs/design/ota.md). No crypto here:
sign the result with `ota-sign` (or forge with `qday-sim forge`).

  ota_pack.py <dir> -n name -v version [-o name-version.sqpkg]

<dir> must contain health.sh. Example of a bad update:
  mkdir upd && printf '#!/bin/sh\\nexit 1\\n' > upd/health.sh && ota_pack.py upd -n vehicle -v 1.1.0-bad
"""
import argparse
import hashlib
import json
import os
import stat
import struct
import sys
import time

MAGIC = b"SQPK1\n"


def pack(src_dir, name, version):
    entries = []
    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, src_dir).replace(os.sep, "/")
            st = os.stat(full)
            mode = 0o755 if (st.st_mode & 0o111 or rel.endswith(".sh")) else 0o644
            with open(full, "rb") as f:
                entries.append((rel, mode & ~stat.S_ISUID & ~stat.S_ISGID, f.read()))
    if not any(e[0] == "health.sh" for e in entries):
        raise SystemExit("bundle needs health.sh at its top level")
    body = struct.pack(">I", len(entries))
    for rel, mode, data in entries:
        p = rel.encode()
        body += struct.pack(">H", len(p)) + p + struct.pack(">II", mode, len(data)) + data
    manifest = json.dumps({"name": name, "version": version, "files": len(entries),
                           "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                           "payload_sha256": hashlib.sha256(body).hexdigest()}, separators=(",", ":")).encode()
    return MAGIC + struct.pack(">I", len(manifest)) + manifest + body


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir")
    ap.add_argument("-n", "--name", required=True)
    ap.add_argument("-v", "--version", required=True)
    ap.add_argument("-o", "--out")
    a = ap.parse_args(argv)
    out = a.out or f"{a.name}-{a.version}.sqpkg"
    data = pack(a.dir, a.name, a.version)
    with open(out, "wb") as f:
        f.write(data)
    print(f"{out}: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()[:16]}...", file=sys.stderr)


if __name__ == "__main__":
    main()
