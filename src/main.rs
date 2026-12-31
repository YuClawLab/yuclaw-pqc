// SPDX-License-Identifier: MPL-2.0

#![forbid(unsafe_code)]
mod ledger;
use std::{
    env,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};
use yuclaw_pqc::{
    Error, PrivateKey, PublicKey, Result, SIGNATURE_LEN, generate_seed,
    guard::{Environment, Job, Request, Scenario, check},
};
use zeroize::Zeroizing;

fn io_result<T>(r: io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Io)
}
fn bounded(reader: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = Zeroizing::new(Vec::with_capacity(limit + 1));
    io_result(reader.take((limit + 1) as u64).read_to_end(&mut v))?;
    if v.len() > limit {
        return Err(Error::Data);
    }
    Ok(v)
}
fn output(bytes: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    io_result(out.write_all(bytes))?;
    io_result(out.flush())
}
fn scenario(s: &str) -> Result<Scenario> {
    match s {
        "payroll" => Ok(Scenario::Payroll),
        "shortfall" => Ok(Scenario::Shortfall),
        "even" => Ok(Scenario::BreakEven),
        "suite" => Ok(Scenario::Suite),
        _ => Err(Error::Policy),
    }
}
fn request(env: &str, s: &str, nonce: &str) -> Result<Request> {
    let environment = match env {
        "dev" => Environment::Dev,
        "test" => Environment::Test,
        _ => return Err(Error::Policy),
    };
    if nonce.len() != 64 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Policy);
    }
    let mut challenge = [0u8; 32];
    for (i, byte) in challenge.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&nonce[2 * i..2 * i + 2], 16).map_err(|_| Error::Policy)?;
    }
    Ok(Request::new(environment, scenario(s)?, challenge))
}
#[cfg(unix)]
fn keygen(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let seed = generate_seed()?;
    let public = PrivateKey::from_seed_checked(&seed)?.public().to_der()?;
    io_result(fs::DirBuilder::new().mode(0o700).create(path))?;
    for (name, data) in [("signer.seed", seed.as_slice()), ("pin.der", &public)] {
        let mut file = io_result(
            File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path.join(name)),
        )?;
        io_result(file.write_all(data))?;
        io_result(file.sync_all())?;
    }
    Ok(())
}
#[cfg(not(unix))]
fn keygen(_path: &Path) -> Result<()> {
    Err(Error::Policy)
}

fn read_key(path: &Path) -> Result<PrivateKey> {
    let file = io_result(File::open(path))?;
    let meta = io_result(file.metadata())?;
    if !meta.is_file() {
        return Err(Error::Key);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Key);
        }
    }
    let bytes = bounded(file, 32)?;
    PrivateKey::from_seed_checked(bytes.as_slice().try_into().map_err(|_| Error::Key)?)
}

fn create_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = io_result(File::options().write(true).create_new(true).open(path))?;
    io_result(file.write_all(bytes))?;
    io_result(file.sync_all())
}
// The job directory is private verifier state, outside the artifact inbox.
#[cfg(unix)]
fn prepare(pin: &Path, env: &str, s: &str, dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let key = PublicKey::from_der(&bounded(io_result(File::open(pin))?, 4096)?)?;
    if !matches!(env, "dev" | "test") {
        return Err(Error::Policy);
    }
    scenario(s)?;
    io_result(fs::DirBuilder::new().mode(0o700).create(dir))?;
    let state = ledger::root(dir)?;
    let nonce = ledger::reserve(&state)?;
    let hex: String = nonce.iter().map(|v| format!("{v:02x}")).collect();
    let policy = format!("{env} {s} {hex}");
    let der = key.to_der()?;
    create_file(
        &state.join(format!("{hex}.issued")),
        &[policy.as_bytes(), &der].concat(),
    )?;
    ledger::sync(&state)?;
    create_file(&dir.join("pin.der"), &der)?;
    create_file(&dir.join("policy"), policy.as_bytes())?;
    ledger::sync(dir)?;
    output(format!("{hex}\n").as_bytes())
}
#[cfg(not(unix))]
fn prepare(_: &Path, _: &str, _: &str, _: &Path) -> Result<()> {
    Err(Error::Policy)
}
fn admit(dir: &Path) -> Result<()> {
    // Reserve the sole attempt before reading input. Even a bad signature burns the job.
    create_file(&dir.join("consumed"), b"v11")?;
    let policy = bounded(io_result(File::open(dir.join("policy")))?, 128)?;
    let parts = std::str::from_utf8(&policy)
        .map_err(|_| Error::Policy)?
        .split(' ')
        .collect::<Vec<_>>();
    let [env, s, nonce] = parts.as_slice() else {
        return Err(Error::Policy);
    };
    let req = request(env, s, nonce)?;
    let pin = PublicKey::from_der(&bounded(io_result(File::open(dir.join("pin.der")))?, 4096)?)?;
    let state = ledger::root(dir)?;
    ledger::fresh(&req)?;
    let entry = bounded(
        io_result(File::open(state.join(format!("{nonce}.issued"))))?,
        8192,
    )?;
    if entry.as_slice() != [policy.as_slice(), &pin.to_der()?].concat() {
        return Err(Error::Policy);
    }
    create_file(&state.join(format!("{nonce}.spent")), b"spent")?;
    ledger::sync(&state)?;
    let signature = bounded(io::stdin().lock(), SIGNATURE_LEN)?;
    let csv = req.materialize(&pin, &signature)?;
    ledger::fresh(&req)?;
    output(csv.as_bytes())
}
const HELP: &str = concat!(
    "YuClaw v11 alpha | ML-DSA-87 and synthetic fixtures (Unix)\n",
    "  self-test\n  demo\n  keygen NEW_DIR (lab keys only)\n",
    "  prepare PIN.der ENV CASE NEW_JOB_DIR\n",
    "  issue SEED ENV CASE NONCE > approval.sig\n",
    "  admit JOB_DIR < approval.sig\n  check CASE < candidate.csv\n",
    "ENV dev/test | CASE payroll/shortfall/even/suite\n",
    "Set YUCLAW_APPROVAL_LEDGER to a separate private absolute directory for prepare/admit. Keep job state and signing keys separate from untrusted inputs.\n"
);
fn run(args: &[&str]) -> Result<()> {
    match args {
        ["self-test"] => {
            yuclaw_pqc::self_test()?;
            output(b"PASS ML-DSA-44/65/87 key generation and pairwise checks\n")
        }
        ["demo"] => {
            let key = PrivateKey::generate()?;
            let pin = key.public();
            let job = Job::start(&pin, Environment::Test, Scenario::Suite)?;
            let sig = job.request().approve(&key)?;
            output(job.admit(&sig)?.as_bytes())
        }
        ["keygen", dir] => keygen(Path::new(dir)),
        ["prepare", key, env, s, dir] => prepare(Path::new(key), env, s, Path::new(dir)),
        ["issue", key, env, s, nonce] => {
            let req = request(env, s, nonce)?;
            ledger::fresh(&req)?;
            let signature = req.approve(&read_key(Path::new(key))?)?;
            ledger::fresh(&req)?;
            output(&signature)
        }
        ["admit", dir] => admit(Path::new(dir)),
        ["check", s] => check(scenario(s)?, &bounded(io::stdin().lock(), 1024)?),
        ["--help"] => output(HELP.as_bytes()),
        _ => Err(Error::Policy),
    }
}
fn main() -> ExitCode {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let args = args
        .iter()
        .map(|s| s.to_str().unwrap_or(""))
        .collect::<Vec<_>>();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("DENY {error:?}");
            ExitCode::from(1)
        }
    }
}
