# SPDX-License-Identifier: MPL-2.0

"""Repack only external pure ML-DSA from NIST ACVP-Server 3adf0837732eab0f801b387692b2db2166687208."""
import hashlib
import json
import pathlib
import struct
import sys

files = [
    ("sigGen", "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6", 90),
    ("sigVer", "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a", 45)
]
if len(sys.argv) != 3:
    sys.exit("Usage: external.py sigGen.json sigVer.json")
dest = pathlib.Path(__file__).resolve().parents[1] / "tests" / "vectors"
for (name, checksum, count), path in zip(files, sys.argv[1:]):
    raw = pathlib.Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != checksum:
        sys.exit("Source digest mismatch")
    data = bytearray()
    for group in json.loads(raw)["testGroups"]:
        if group["signatureInterface"] != "external" or group["preHash"] != "pure":
            continue
        for t in group["tests"]:
            data.extend([int(group["parameterSet"][-2:]), t["tcId"]])
            fields = [t["pk"], t["message"], t["context"], t["signature"]]
            if name == "sigGen":
                fields += [t["sk"], "00"*32 if group["deterministic"] else t["rnd"]]
            else:
                fields += ["01" if t["testPassed"] else "00"]
            for value in fields:
                field = bytes.fromhex(value)
                data += struct.pack("<H",len(field)) + field
            count -= 1
    if count != 0:
        sys.exit("Unexpected number of cases")
    (dest / ("external-" + name + ".bin")).write_bytes(data)
