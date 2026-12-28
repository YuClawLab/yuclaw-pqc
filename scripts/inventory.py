# SPDX-License-Identifier: MPL-2.0

"""Emit a portable list of every locked third-party package and its archive hash."""
import json
import subprocess
import pathlib
import re

metadata = json.loads(subprocess.check_output(
    ["cargo","metadata","--format-version","1","--locked","--offline"]))
packages = []
for p in metadata["packages"]:
    if p["source"] is None:
        continue
    lock = pathlib.Path("Cargo.lock").read_text().split("[[package]]")
    block, = [s for s in lock if f'name = "{p["name"]}"' in s and f'version = "{p["version"]}"' in s]
    checksum = re.search(r'checksum = "([a-f0-9]{64})"', block)[1]
    packages.append(dict(name=p["name"], version=p["version"], license=p["license"],
                         sha256=checksum, registry=f"https://crates.io/crates/{p['name']}/{p['version']}"))
print(json.dumps(sorted(packages,key=lambda p:p["name"]),indent=2))
