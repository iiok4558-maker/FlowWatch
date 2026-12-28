#!/usr/bin/env bash
set -euo pipefail

# Reproducibly refreshes the bundled offline OUI vendor database from Wireshark's
# official manuf registry (GPL-2.0-or-later). Wireshark updates manuf weekly;
# do not run more frequently than once per week.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/gateway/internal/macosnetwork/oui_db.tsv.gz"
TMP="$(mktemp -d /tmp/flowwatch-oui.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

curl --proto '=https' -fsSL --retry 3 "https://www.wireshark.org/download/automated/data/manuf" -o "$TMP/manuf"

python3 - "$TMP/manuf" "$OUT" << 'PY'
import gzip, hashlib, sys
src, dst = sys.argv[1], sys.argv[2]
raw = open(src, "rb").read()
out = []
for line in raw.decode("utf-8", "replace").splitlines():
    if not line or line.startswith("#"):
        continue
    parts = line.split("\t")
    if len(parts) < 3:
        continue
    prefix_raw, full = parts[0].strip(), parts[2].strip()
    if "/" in prefix_raw:
        addr, bits = prefix_raw.split("/", 1)
        n = {"24": 6, "28": 7, "36": 9}.get(bits)
        if not n:
            continue
        key = addr.replace(":", "").upper()[:n]
    else:
        key = prefix_raw.replace(":", "").upper()[:6]
    if not key or not full or "Officially Xerox, but 0:0:0:0:0:0" in full:
        continue
    out.append(f"{key}\t{full}")
out.sort()
payload = ("\n".join(out) + "\n").encode("utf-8")
with open(dst, "wb") as f:
    with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as gz:
        gz.write(payload)
gz_bytes = open(dst, "rb").read()
print(f"source_sha256={hashlib.sha256(raw).hexdigest()}")
print(f"entries={len(out)}")
print(f"output_bytes={len(gz_bytes)}")
print(f"output_sha256={hashlib.sha256(gz_bytes).hexdigest()}")
PY
