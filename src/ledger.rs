// SPDX-License-Identifier: MPL-2.0
//! Unix verifier state under a separate, trusted directory. Never restore
//! this directory from a job snapshot. No claim against host-wide rollback.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};
const LIFETIME: u64 = 90;

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Policy)?
        .as_secs())
}

fn fresh_at(challenge: [u8; 32], at: u64) -> Result<()> {
    let issued = u64::from_be_bytes(challenge[..8].try_into().unwrap());
    if at < issued || at - issued >= LIFETIME || challenge[8..16] == [0; 8] {
        return Err(Error::Policy);
    }
    Ok(())
}

pub fn fresh(req: &Request) -> Result<()> {
    fresh_at(req.challenge(), now()?)
}

pub fn root(job: &Path) -> Result<std::path::PathBuf> {
    let dir = env::var_os("YUCLAW_APPROVAL_LEDGER")
        .map(std::path::PathBuf::from)
        .ok_or(Error::Policy)?;
    if !dir.is_absolute() || io_result(dir.canonicalize())? != dir || !dir.is_dir() {
        return Err(Error::Policy);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if io_result(dir.metadata())?.permissions().mode() & 0o077 != 0 {
            return Err(Error::Policy);
        }
    }
    let abs = io_result(job.canonicalize())?;
    if dir.starts_with(&abs) || abs.starts_with(&dir) {
        return Err(Error::Policy);
    }
    Ok(dir)
}

// Each reserved index occupies eight append-only bytes. The locked file
// length determines the next index. A torn write stops further reservations.
pub fn reserve(dir: &Path) -> Result<[u8; 32]> {
    let mut f = io_result(
        File::options()
            .append(true)
            .create(true)
            .read(true)
            .open(dir.join("sequence")),
    )?;
    io_result(f.lock())?;
    let len = io_result(f.metadata())?.len();
    if len % 8 != 0 {
        return Err(Error::Policy);
    }
    let seq = len / 8 + 1;
    io_result(f.write_all(&seq.to_be_bytes()))?;
    io_result(f.sync_all())?;
    let mut nonce = [0; 32];
    nonce[..8].copy_from_slice(&now()?.to_be_bytes());
    nonce[8..16].copy_from_slice(&seq.to_be_bytes());
    getrandom::fill(&mut nonce[16..]).map_err(|_| Error::Entropy)?;
    Ok(nonce)
}

pub fn sync(dir: &Path) -> Result<()> {
    io_result(io_result(File::open(dir))?.sync_all())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approval_window() {
        let mut n = [0; 32];
        n[..8].copy_from_slice(&100u64.to_be_bytes());
        assert!(fresh_at(n, 100).is_err());
        n[15] = 1;
        for (t, ok) in [
            (99, false),
            (100, true),
            (189, true),
            (190, false),
            (u64::MAX, false),
        ] {
            assert_eq!(fresh_at(n, t).is_ok(), ok);
        }
    }
}
