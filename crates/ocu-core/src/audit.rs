//! Append-only JSONL audit journal and `RENAME_EXCL` transaction restore engine.

use crate::CoreError;
use ocu_safety::{SafetyError, SafetyGate};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TX_SEQ: AtomicU64 = AtomicU64::new(1);

/// Single line persisted to `<audit_dir>/<tx_id>.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub tx_id: String,
    pub ts_unix_secs: u64,
    pub mode: String,
    pub rule_id: String,
    pub original_path: PathBuf,
    pub trashed_path: Option<PathBuf>,
    pub real_dev: i32,
    pub file_id: u64,
    pub alloc_bytes: u64,
    pub outcome: String,
    pub errno: Option<i32>,
    pub error: Option<String>,
}

/// Summary metadata for a recorded transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionSummary {
    pub tx_id: String,
    pub ts_unix_secs: u64,
    pub mode: String,
    pub item_count: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub reclaimed_alloc_bytes: u64,
    pub restorable_count: u64,
}

/// Per-item outcome of [`AuditLog::restore_transaction`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreItemResult {
    pub original_path: PathBuf,
    pub trashed_path: PathBuf,
    pub outcome: String,
    pub error: Option<String>,
}

/// Summary report returned by [`AuditLog::restore_transaction`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub tx_id: String,
    pub dry_run: bool,
    pub restored: u64,
    pub skipped: u64,
    pub failed: u64,
    pub items: Vec<RestoreItemResult>,
}

/// Persistent JSONL audit log directory handle.
#[derive(Debug, Clone)]
pub struct AuditLog {
    dir: PathBuf,
}

impl AuditLog {
    /// Construct an [`AuditLog`] backed by `dir` (injectable for isolated tests).
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Return the default platform audit directory (`default_audit_dir(home)`).
    pub fn default_dir() -> Result<PathBuf, CoreError> {
        let home = ocu_sys::fs_ops::user_home_dir()
            .ok_or_else(|| CoreError::Audit("home directory environment variable not set".to_string()))?;
        Ok(crate::config::default_audit_dir(&home))
    }

    /// Construct an [`AuditLog`] at [`Self::default_dir`].
    pub fn open_default() -> Result<Self, CoreError> {
        Ok(Self::new(Self::default_dir()?))
    }

    #[inline]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Generate a unique, filename-safe transaction identifier (`tx-<unix_ms>-<pid>-<seq>`).
    pub fn new_tx_id() -> String {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let pid = std::process::id();
        let seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("tx-{ms}-{pid}-{seq}")
    }

    /// Return current UNIX timestamp in seconds.
    pub fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn tx_file_path(&self, tx_id: &str) -> Result<PathBuf, CoreError> {
        validate_tx_id(tx_id)?;
        Ok(self.dir.join(format!("{tx_id}.jsonl")))
    }

    /// Append a single [`AuditRecord`] to its transaction JSONL file and `sync_data()`.
    pub fn record(&self, rec: &AuditRecord) -> Result<(), CoreError> {
        self.record_batch(std::slice::from_ref(rec))
    }

    /// Append a batch of [`AuditRecord`]s sharing a transaction ID and flush/fsync once.
    pub fn record_batch(&self, records: &[AuditRecord]) -> Result<(), CoreError> {
        if records.is_empty() {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        let tx_id = &records[0].tx_id;
        let path = self.tx_file_path(tx_id)?;
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        for rec in records {
            if rec.tx_id != *tx_id {
                return Err(CoreError::Audit(
                    "mixed tx_id in AuditLog::record_batch".to_string(),
                ));
            }
            let line = serde_json::to_string(rec)?;
            writeln!(file, "{line}")?;
        }
        file.sync_data()?;
        Ok(())
    }

    /// Read all [`AuditRecord`] entries for `tx_id`.
    pub fn read_transaction(&self, tx_id: &str) -> Result<Vec<AuditRecord>, CoreError> {
        let path = self.tx_file_path(tx_id)?;
        let file = File::open(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                CoreError::Audit(format!("transaction {tx_id:?} not found"))
            } else {
                CoreError::Io(e)
            }
        })?;
        let reader = BufReader::new(file);
        let mut records = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let rec: AuditRecord = serde_json::from_str(trimmed)?;
            records.push(rec);
        }
        Ok(records)
    }

    /// List all recorded transactions in [`Self::dir`], sorted newest-first.
    pub fn list_transactions(&self) -> Result<Vec<TransactionSummary>, CoreError> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut summaries = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(records) = self.read_transaction(stem) else {
                continue;
            };
            if records.is_empty() {
                continue;
            }
            let mut ts_min = u64::MAX;
            let mut mode = records[0].mode.clone();
            let mut item_count = 0u64;
            let mut succeeded = 0u64;
            let mut failed = 0u64;
            let mut reclaimed = 0u64;
            let mut restorable = 0u64;

            for r in &records {
                if r.mode == "restore" {
                    continue;
                }
                ts_min = ts_min.min(r.ts_unix_secs);
                mode = r.mode.clone();
                item_count += 1;
                match r.outcome.as_str() {
                    "trashed" => {
                        succeeded += 1;
                        reclaimed = reclaimed.saturating_add(r.alloc_bytes);
                        if let Some(tp) = &r.trashed_path
                            && tp.exists()
                        {
                            restorable += 1;
                        }
                    }
                    "deleted" | "simulated" => {
                        succeeded += 1;
                        reclaimed = reclaimed.saturating_add(r.alloc_bytes);
                    }
                    _ => {
                        failed += 1;
                    }
                }
            }

            if item_count == 0 {
                continue;
            }
            summaries.push(TransactionSummary {
                tx_id: stem.to_string(),
                ts_unix_secs: if ts_min == u64::MAX { 0 } else { ts_min },
                mode,
                item_count,
                succeeded,
                failed,
                reclaimed_alloc_bytes: reclaimed,
                restorable_count: restorable,
            });
        }

        summaries.sort_by(|a, b| {
            b.ts_unix_secs
                .cmp(&a.ts_unix_secs)
                .then_with(|| b.tx_id.cmp(&a.tx_id))
        });
        Ok(summaries)
    }

    /// Restore all trashed items from `tx_id` back to their original paths using
    /// [`SafetyGate::restore_exclusive`] (`RENAME_EXCL` — refuses to overwrite existing files).
    pub fn restore_transaction(
        &self,
        tx_id: &str,
        dry_run: bool,
        gate: &SafetyGate,
    ) -> Result<RestoreReport, CoreError> {
        let records = self.read_transaction(tx_id)?;
        let mut items = Vec::new();
        let mut restore_audit = Vec::new();
        let mut restored = 0u64;
        let mut skipped = 0u64;
        let mut failed = 0u64;

        for rec in &records {
            if rec.outcome != "trashed" {
                continue;
            }
            let Some(trashed_path) = &rec.trashed_path else {
                skipped += 1;
                continue;
            };

            if !trashed_path.exists() {
                skipped += 1;
                items.push(RestoreItemResult {
                    original_path: rec.original_path.clone(),
                    trashed_path: trashed_path.clone(),
                    outcome: "skipped_missing_in_trash".to_string(),
                    error: Some("item is no longer present at trashed_path".to_string()),
                });
                continue;
            }

            if dry_run {
                if rec.original_path.exists() {
                    failed += 1;
                    items.push(RestoreItemResult {
                        original_path: rec.original_path.clone(),
                        trashed_path: trashed_path.clone(),
                        outcome: "would_fail_exists".to_string(),
                        error: Some(
                            "original destination already exists (RENAME_EXCL would refuse overwrite)"
                                .to_string(),
                        ),
                    });
                } else {
                    restored += 1;
                    items.push(RestoreItemResult {
                        original_path: rec.original_path.clone(),
                        trashed_path: trashed_path.clone(),
                        outcome: "would_restore".to_string(),
                        error: None,
                    });
                }
                continue;
            }

            match gate.restore_exclusive(trashed_path, &rec.original_path) {
                Ok(()) => {
                    #[cfg(target_os = "linux")]
                    if let (Some(parent), Some(file_name)) =
                        (trashed_path.parent(), trashed_path.file_name())
                        && parent.file_name().and_then(|n| n.to_str()) == Some("files")
                        && let Some(trash_root) = parent.parent()
                    {
                        let mut info_name = file_name.to_os_string();
                        info_name.push(".trashinfo");
                        let _ = fs::remove_file(trash_root.join("info").join(info_name));
                    }
                    restored += 1;
                    items.push(RestoreItemResult {
                        original_path: rec.original_path.clone(),
                        trashed_path: trashed_path.clone(),
                        outcome: "restored".to_string(),
                        error: None,
                    });
                    restore_audit.push(AuditRecord {
                        tx_id: tx_id.to_string(),
                        ts_unix_secs: Self::now_unix_secs(),
                        mode: "restore".to_string(),
                        rule_id: rec.rule_id.clone(),
                        original_path: rec.original_path.clone(),
                        trashed_path: Some(trashed_path.clone()),
                        real_dev: rec.real_dev,
                        file_id: rec.file_id,
                        alloc_bytes: rec.alloc_bytes,
                        outcome: "restored".to_string(),
                        errno: None,
                        error: None,
                    });
                }
                Err(err) => {
                    failed += 1;
                    let outcome = match &err {
                        SafetyError::RestoreTargetExists(_) => "failed_exists",
                        SafetyError::RestoreBlocked(_) => "failed_blocked",
                        _ => "failed",
                    };
                    let msg = err.to_string();
                    items.push(RestoreItemResult {
                        original_path: rec.original_path.clone(),
                        trashed_path: trashed_path.clone(),
                        outcome: outcome.to_string(),
                        error: Some(msg.clone()),
                    });
                    restore_audit.push(AuditRecord {
                        tx_id: tx_id.to_string(),
                        ts_unix_secs: Self::now_unix_secs(),
                        mode: "restore".to_string(),
                        rule_id: rec.rule_id.clone(),
                        original_path: rec.original_path.clone(),
                        trashed_path: Some(trashed_path.clone()),
                        real_dev: rec.real_dev,
                        file_id: rec.file_id,
                        alloc_bytes: rec.alloc_bytes,
                        outcome: outcome.to_string(),
                        errno: None,
                        error: Some(msg),
                    });
                }
            }
        }

        if !dry_run && !restore_audit.is_empty() {
            let _ = self.record_batch(&restore_audit);
        }

        Ok(RestoreReport {
            tx_id: tx_id.to_string(),
            dry_run,
            restored,
            skipped,
            failed,
            items,
        })
    }
}

fn validate_tx_id(tx_id: &str) -> Result<(), CoreError> {
    if tx_id.is_empty()
        || !tx_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::Audit(format!("invalid transaction id: {tx_id:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ocu_safety::{PolicyRoots, RunningProcessSnapshot};

    #[test]
    fn test_audit_journal_and_restore_rename_excl() {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let audit_dir = home.join("audit");
        let trash_dir = home.join(".Trash");
        let work_dir = home.join("Library/Caches/TestApp");
        fs::create_dir_all(&trash_dir).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        let trashed_a = trash_dir.join("a.bin");
        let orig_a = work_dir.join("a.bin");
        fs::write(&trashed_a, b"restorable-a").unwrap();

        let trashed_b = trash_dir.join("b.bin");
        let orig_b = work_dir.join("b.bin");
        fs::write(&trashed_b, b"trashed-b").unwrap();
        fs::write(&orig_b, b"existing-b-must-not-be-clobbered").unwrap();

        let log = AuditLog::new(audit_dir);
        let tx_id = AuditLog::new_tx_id();
        log.record_batch(&[
            AuditRecord {
                tx_id: tx_id.clone(),
                ts_unix_secs: AuditLog::now_unix_secs(),
                mode: "trash".to_string(),
                rule_id: "test_cache".to_string(),
                original_path: orig_a.clone(),
                trashed_path: Some(trashed_a.clone()),
                real_dev: 1,
                file_id: 100,
                alloc_bytes: 4096,
                outcome: "trashed".to_string(),
                errno: None,
                error: None,
            },
            AuditRecord {
                tx_id: tx_id.clone(),
                ts_unix_secs: AuditLog::now_unix_secs(),
                mode: "trash".to_string(),
                rule_id: "test_cache".to_string(),
                original_path: orig_b.clone(),
                trashed_path: Some(trashed_b.clone()),
                real_dev: 1,
                file_id: 101,
                alloc_bytes: 4096,
                outcome: "trashed".to_string(),
                errno: None,
                error: None,
            },
        ])
        .unwrap();

        // Reject path traversal tx_id.
        assert!(log.read_transaction("../evil").is_err());

        let txs = log.list_transactions().unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].restorable_count, 2);

        let roots = PolicyRoots::for_sandbox(&home, vec![]).unwrap();
        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();

        // Dry-run does not mutate files.
        let dry = log.restore_transaction(&tx_id, true, &gate).unwrap();
        assert_eq!(dry.restored, 1);
        assert_eq!(dry.failed, 1);
        assert!(!orig_a.exists());

        // Real restore moves a.bin back and refuses to overwrite b.bin (RENAME_EXCL).
        let live = log.restore_transaction(&tx_id, false, &gate).unwrap();
        assert_eq!(live.restored, 1);
        assert_eq!(live.failed, 1);
        assert_eq!(fs::read(&orig_a).unwrap(), b"restorable-a");
        assert_eq!(fs::read(&orig_b).unwrap(), b"existing-b-must-not-be-clobbered");
        assert!(trashed_b.exists());
    }
}
