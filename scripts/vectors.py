# SPDX-License-Identifier: MPL-2.0

"""Repack the three public ACVP-Server 65370b8 internal projections for offline tests."""
import hashlib
import json
import pathlib
import sys
import struct

root = pathlib.Path(__file__).resolve().parents[1] / "tests" / "vectors"
hashes = [
    "2313cda283d8e7ebd196c04a211c30fd9c471f99ae7e1af844e75683071a4043",
    "f4004278e7dcf0ddaaad3dcef06dd2445ec8b488e546cc376e1b9bcdfd9802de",
    "033a8b8a5f45d7a9b158b493efa5502a1fa697b00ee66037e11d84d5a30ab93a"
]
if len(sys.argv) != 4:
    sys.exit("Usage: vectors.py keygen.json siggen.json sigver.json")
for kind, (path, sha) in enumerate(zip(sys.argv[1:], hashes)):
    raw = pathlib.Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != sha:
        sys.exit("Source digest mismatch")
    out = bytearray()
    for group in json.loads(raw)["testGroups"]:
        level = int(group["parameterSet"][-2:])
        for t in group["tests"]:
            if kind == 0:
                fields = [t["seed"], t["pk"], t["sk"]]
            elif kind == 1:
                fields = [t["sk"], t.get("rnd", "00"*32), t["message"], t["signature"]]
            else:
                fields = [group["pk"], t["message"], t["signature"], "01" if t["testPassed"] else "00"]
            out.extend([level,t["tcId"]])
            for text in fields:
                data = bytes.fromhex(text)
                out += struct.pack("<H", len(data)) + data
    (root / ["generate.bin", "sign.bin", "verify.bin"][kind]).write_bytes(out)
with (root/"xof.bin").open("wb") as f:
    for n in [0,1,135,136,137,167,168,169,272,336,4097]:
        msg = bytes(i%256 for i in range(n))
        for algo in [hashlib.shake_128, hashlib.shake_256]:
            f.write(algo(msg).digest(400))
