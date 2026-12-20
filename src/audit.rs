//! Append-only, hash-chained audit log (JSON lines).
//!
//! Each line is the entry plus `prev` (hash of the previous line) and `hash`
//! (`sha256(prev || entry_json)`). Editing or removing a line in the middle breaks the chain.
//! Limit: deleting the *last* lines cannot be detected from the file alone.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// RFC 3339 UTC timestamp.
    pub ts: String,
    /// "call" | "result" | "approval"
    pub event: String,
    pub tool: String,
    pub rule: String,
    pub decision: String,
    /// SHA-256 of the arguments (or result body). The text itself is never stored.
    pub args_sha256: String,
    pub note: String,
}

impl AuditEntry {
    pub fn now(
        event: &str,
        tool: &str,
        rule: &str,
        decision: &str,
        args: &Value,
        note: &str,
    ) -> Self {
        AuditEntry {
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            event: event.into(),
            tool: tool.into(),
            rule: rule.into(),
            decision: decision.into(),
            args_sha256: args_sha256(args),
            note: note.into(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Line {
    #[serde(flatten)]
    entry: AuditEntry,
    prev: String,
    hash: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VerifyError {
    pub line: usize,
    pub reason: String,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.reason)
    }
}

impl std::error::Error for VerifyError {}

pub fn args_sha256(v: &Value) -> String {
    hex::encode(Sha256::digest(v.to_string().as_bytes()))
}

fn chain_hash(prev: &str, entry: &AuditEntry) -> String {
    let json = serde_json::to_string(entry).expect("entry serializes");
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(json.as_bytes());
    hex::encode(h.finalize())
}

struct Inner {
    file: File,
    last_hash: String,
}

/// Cheap to clone; all clones append to the same file and chain.
#[derive(Clone)]
pub struct AuditLog {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditLog")
    }
}

impl AuditLog {
    /// Opens (or creates) the log and continues an existing chain.
    pub fn open(path: &Path) -> Result<AuditLog> {
        let mut last_hash = GENESIS.to_string();
        // Only a regular file can hold an earlier chain (a device such as /dev/full would read forever).
        if path.metadata().is_ok_and(|m| m.is_file()) {
            let reader = BufReader::new(File::open(path)?);
            for line in reader.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: Line = serde_json::from_str(&line).with_context(|| {
                    format!(
                        "existing audit log {} is corrupt; run `agentleash verify`",
                        path.display()
                    )
                })?;
                last_hash = parsed.hash;
            }
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        // Two writers on one file would each keep their own last hash and break the chain, so the
        // file is claimed exclusively for writing. Readers (verify, the dashboard) are still fine.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(1); // FILE_SHARE_READ only
        }
        let file = opts.open(path).map_err(|e| {
            if e.raw_os_error() == Some(32) {
                anyhow::anyhow!(
                    "audit log {} is already in use by another AgentLeash; give each one its own --audit file",
                    path.display()
                )
            } else {
                anyhow::Error::new(e).context(format!("cannot open audit log {}", path.display()))
            }
        })?;
        #[cfg(unix)]
        if let Err(std::fs::TryLockError::WouldBlock) = file.try_lock() {
            anyhow::bail!(
                "audit log {} is already in use by another AgentLeash; give each one its own --audit file",
                path.display()
            );
        }
        Ok(AuditLog {
            inner: Arc::new(Mutex::new(Inner { file, last_hash })),
        })
    }

    pub fn append(&self, entry: AuditEntry) -> Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("audit log lock poisoned"))?;
        let hash = chain_hash(&inner.last_hash, &entry);
        let line = Line {
            entry,
            prev: inner.last_hash.clone(),
            hash: hash.clone(),
        };
        let mut text = serde_json::to_string(&line)?;
        text.push('\n');
        inner.file.write_all(text.as_bytes())?;
        inner.file.flush()?;
        inner.last_hash = hash;
        Ok(())
    }
}

/// Checks the whole chain. Returns the number of entries, or the first bad line (1-based).
pub fn verify(path: &Path) -> Result<usize, VerifyError> {
    let file = File::open(path).map_err(|e| VerifyError {
        line: 0,
        reason: format!("cannot open file: {e}"),
    })?;
    let mut prev = GENESIS.to_string();
    let mut count = 0usize;
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let n = i + 1;
        let line = line.map_err(|e| VerifyError {
            line: n,
            reason: format!("read error: {e}"),
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Line = serde_json::from_str(&line).map_err(|e| VerifyError {
            line: n,
            reason: format!("not a valid audit line: {e}"),
        })?;
        if parsed.prev != prev {
            return Err(VerifyError {
                line: n,
                reason: "chain broken: previous hash does not match".into(),
            });
        }
        if chain_hash(&parsed.prev, &parsed.entry) != parsed.hash {
            return Err(VerifyError {
                line: n,
                reason: "entry was modified: hash does not match".into(),
            });
        }
        // Catches extra or reordered fields that the hash does not cover.
        if serde_json::to_string(&parsed).map_or(true, |c| c != line.trim_end()) {
            return Err(VerifyError {
                line: n,
                reason: "line has unexpected content (extra or reordered fields)".into(),
            });
        }
        prev = parsed.hash;
        count += 1;
    }
    Ok(count)
}
