# SPDX-License-Identifier: MPL-2.0

"""Offline, disposable Unix integration tests. Run with Python 3.9+."""
import concurrent.futures
import threading
import os
from pathlib import Path
import subprocess
import sys
import tempfile

if not __debug__:
    raise RuntimeError("Assertions must be enabled")
binary = str(Path(sys.argv[1]).resolve())

def invoke(*args, data=b"", ok=True):
    p = subprocess.run([binary, *args], input=data, capture_output=True, timeout=10)
    if ok:
        assert p.returncode == 0 and not p.stderr, (args[0], p.stderr)
    else:
        assert p.returncode == 1 and p.stdout == b""
        assert p.stderr in [b"DENY " + reason + b"\n" for reason in
                            [b"Policy", b"Io", b"Data", b"Key", b"Signature"]]
    return p.stdout

def ossl(*args):
    return subprocess.run(["openssl", *args], capture_output=True, check=True).stdout

def transcript(nonce, csv):
    return b"YUCLAW11/FIXTURE/2\0\x02\x04" + bytes.fromhex(nonce) + csv

def interop(csv, nonce, sig):
    ctx = "context-string:YuClaw.ca/v11/fixture-v2/ML-DSA-87"
    Path("msg").write_bytes(transcript(nonce, csv))
    Path("sig").write_bytes(sig)
    ossl("pkeyutl", "-verify", "-pubin", "-inkey", "issuer/pin.der", "-rawin",
         "-in", "msg", "-sigfile", "sig", "-pkeyopt", ctx)
    ossl("genpkey", "-algorithm", "ML-DSA-87", "-out", "key.pem")
    ossl("pkey", "-in", "key.pem", "-pubout", "-outform", "DER", "-out", "key.der")
    n = invoke("prepare", "key.der", "test", "suite", "external").decode().strip()
    Path("msg").write_bytes(transcript(n, csv))
    alternate = ossl("pkeyutl", "-sign", "-inkey", "key.pem", "-rawin",
                     "-in", "msg", "-pkeyopt", ctx)
    assert invoke("admit", "external", data=alternate) == csv
    print("PASS both ML-DSA-87 directions with", ossl("version").decode().strip())

def run():
    import shutil
    Path("ledger").mkdir(mode=0o700)
    os.environ["YUCLAW_APPROVAL_LEDGER"]=str(Path("ledger").resolve())
    csv = invoke("demo")
    assert len(csv.splitlines()) == 4
    invoke("keygen", "issuer")
    invoke("keygen", "issuer", ok=False)
    assert Path("issuer/signer.seed").stat().st_mode & 0o777 == 0o600
    def prepare(job):
        n = invoke("prepare", "issuer/pin.der", "test", "suite", job).decode().strip()
        assert len(n) == 64
        return n
    def issue(n):
        return invoke("issue", "issuer/signer.seed", "test", "suite", n)
    nonce = prepare("job")
    shutil.copytree("job","restored")
    sig = issue(nonce)
    assert len(sig) == 4627
    assert invoke("admit", "job", data=sig) == csv
    invoke("admit", "job", data=sig, ok=False)
    invoke("admit","restored",data=sig,ok=False)
    print("PASS pre-consumption job copy rejected")
    invoke("check", "suite", data=csv)
    invoke("check", "suite", data=csv + b"DO-NOT-LOG-CANARY", ok=False)
    invoke("check", "suite", data=b"x"*65536, ok=False)
    invoke("prepare", "issuer/pin.der", "production", "suite", "blocked", ok=False)
    invoke("prepare", "issuer/pin.der", "test", "freeform", "blocked", ok=False)
    assert not Path("blocked").exists()
    for i, bad in enumerate([sig, csv, b"", sig[:-1], sig+b"x", b"x"*4627]):
        job = "invalid"+str(i)
        good = issue(prepare(job))
        invoke("admit", job, data=bad, ok=False)
        invoke("admit", job, data=good, ok=False)
    for case in ["payroll", "shortfall", "even", "suite"]:
        n = invoke("prepare","issuer/pin.der","dev",case,case).decode().strip()
        a = invoke("issue","issuer/signer.seed","dev",case,n)
        out = invoke("admit",case,data=a)
        invoke("check",case,data=out)
        assert len(out.splitlines()) == (4 if case == "suite" else 2)
    ready = issue(prepare("race"))
    contenders = 100 if "--stress" in sys.argv else 8
    barrier = threading.Barrier(contenders,timeout=30)
    for i in range(contenders):
        shutil.copytree("race",f"copy{i}")
    def compete(i):
        barrier.wait()
        return subprocess.run([binary,"admit",f"copy{i}"],input=ready,capture_output=True,timeout=10)
    with concurrent.futures.ThreadPoolExecutor(contenders) as pool:
        results = list(pool.map(compete, range(contenders)))
    assert sum(p.returncode == 0 and p.stdout == csv for p in results)==1
    assert sum(p.returncode == 1 and p.stdout == b"" for p in results)==contenders-1
    invoke("admit", "race", data=ready, ok=False)
    Path("issuer/signer.seed").chmod(0o644)
    invoke("issue","issuer/signer.seed","test","suite",nonce,ok=False)
    print(f"PASS CLI, four scenarios, bad inputs, single-use, {contenders}-way race, seed permissions")
    if "--openssl" in sys.argv:
        interop(csv,nonce,sig)

with tempfile.TemporaryDirectory() as folder:
    previous = Path.cwd()
    try:
        os.chdir(folder)
        run()
    finally:
        os.chdir(previous)
