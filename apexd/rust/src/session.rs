//! Staged APEX session persistence and lifecycle management for pure-Rust `apexd`.
//!
//! Mirrors AOSP `system/apex/apexd/apexd_session.{h,cpp}` with crash-safe atomic
//! state commits (`state.tmp` -> `fsync` -> `rename` -> dir `fsync`).
//! Zero external crates (`std` + `core` only).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::constants::{
    ApexError, ApexResult, SESSIONS_DIR, log_error, log_info, log_warn,
};
use crate::manifest::{
    SessionStateEnum, SessionStateProto, encode_session_state, parse_session_state,
};

const STATE_FILE_NAME: &str = "state";
const STATE_TMP_FILE_NAME: &str = "state.tmp";
const SESSION_DIR_MODE: u32 = 0o700;
const STATE_FILE_MODE: u32 = 0o600;

#[inline]
fn io_err(msg: impl Into<String>) -> ApexError {
    io::Error::new(io::ErrorKind::Other, msg.into()).into()
}

/// RAII guard that removes a temporary file if an atomic commit fails before rename.
struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    #[inline]
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    #[inline]
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Ensures `dir` exists with the given POSIX permission bits.
fn create_dir_if_needed(dir: &Path, mode: u32) -> io::Result<()> {
    match fs::create_dir_all(dir) {
        Ok(()) => {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// Syncs a directory entry to storage so renames/creates survive power loss.
fn fsync_dir(dir: &Path) -> io::Result<()> {
    let dir_file = File::open(dir)?;
    dir_file.sync_all()
}

/// Parses `<session_dir>/state` into a `SessionStateProto`.
fn read_session_state(session_dir: &Path) -> ApexResult<SessionStateProto> {
    let state_path = session_dir.join(STATE_FILE_NAME);
    let bytes = fs::read(&state_path).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("Failed to read session state {}: {e}", state_path.display()),
        )
    })?;
    parse_session_state(&bytes)
}

/// Recursively copies `src` directory into `dst` (used for cross-filesystem migration).
fn copy_dir_plain(src: &Path, dst: &Path) -> io::Result<()> {
    create_dir_if_needed(dst, SESSION_DIR_MODE)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            copy_dir_plain(&src_path, &dst_path)?;
        } else if file_type.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    let _ = fsync_dir(dst);
    Ok(())
}

/// Represents a single staged APEX session stored under `/metadata/apex/sessions/<id>`.
#[derive(Debug, Clone)]
pub struct ApexSession {
    pub state: SessionStateProto,
    pub session_dir: String,
}

impl ApexSession {
    /// Returns the numeric session identifier.
    #[inline]
    pub fn get_id(&self) -> i32 {
        self.state.id
    }

    /// Returns the current lifecycle state of this session.
    #[inline]
    pub fn get_state(&self) -> SessionStateEnum {
        self.state.state
    }

    /// Returns `true` if the session has reached a terminal state.
    #[inline]
    pub fn is_finalized(&self) -> bool {
        matches!(
            self.state.state,
            SessionStateEnum::Success
                | SessionStateEnum::ActivationFailed
                | SessionStateEnum::Reverted
                | SessionStateEnum::RevertFailed
        )
    }

    /// Transitions the session to `new_state` and durably commits `<session_dir>/state`.
    ///
    /// Performs an atomic write to `state.tmp`, `fsync`s the file, atomically renames
    /// `state.tmp` over `state`, and `fsync`s the parent session directory.
    pub fn update_state_and_commit(&mut self, new_state: SessionStateEnum) -> ApexResult<()> {
        self.state.state = new_state;

        let dir = Path::new(&self.session_dir);
        create_dir_if_needed(dir, SESSION_DIR_MODE)?;

        let encoded = encode_session_state(&self.state);
        let tmp_path = dir.join(STATE_TMP_FILE_NAME);
        let state_path = dir.join(STATE_FILE_NAME);

        let mut guard = TempFileGuard::new(tmp_path.clone());
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(STATE_FILE_MODE)
                .open(&tmp_path)?;
            file.write_all(&encoded)?;
            file.set_permissions(fs::Permissions::from_mode(STATE_FILE_MODE))?;
            file.sync_all()?;
        }

        fs::rename(&tmp_path, &state_path)?;
        guard.disarm();

        if let Err(e) = fsync_dir(dir) {
            log_warn(&format!(
                "Failed to fsync session dir {}: {e}",
                self.session_dir
            ));
        }

        Ok(())
    }

    /// Deletes this session's directory and all persisted state files.
    pub fn delete_session(&self) -> ApexResult<()> {
        log_info(&format!("Deleting session directory {}", self.session_dir));
        let path = Path::new(&self.session_dir);
        match fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                log_error(&format!(
                    "Failed to delete session {}: {e}",
                    self.session_dir
                ));
                Err(e.into())
            }
        }
    }

    /// Records an error message describing why session activation or revert failed.
    #[inline]
    pub fn set_error_message(&mut self, msg: impl Into<String>) {
        self.state.error_message = msg.into();
    }

    /// Records the name of the crashing native process that triggered a session revert.
    #[inline]
    pub fn set_crashing_native_process(&mut self, proc_name: impl Into<String>) {
        self.state.crashing_native_process = proc_name.into();
    }
}

/// Manages all persisted APEX sessions under a base sessions directory.
#[derive(Debug, Clone)]
pub struct ApexSessionManager {
    pub sessions_dir: String,
}

impl Default for ApexSessionManager {
    fn default() -> Self {
        Self::new(SESSIONS_DIR)
    }
}

impl ApexSessionManager {
    /// Creates a new `ApexSessionManager` rooted at `sessions_dir`.
    #[inline]
    pub fn new(sessions_dir: &str) -> Self {
        Self {
            sessions_dir: sessions_dir.to_string(),
        }
    }

    /// Loads an existing session by `session_id`, returning `Ok(None)` if not found.
    pub fn get_session(&self, session_id: i32) -> ApexResult<Option<ApexSession>> {
        let session_dir_path = Path::new(&self.sessions_dir).join(session_id.to_string());
        let state_path = session_dir_path.join(STATE_FILE_NAME);
        if !state_path.exists() {
            return Ok(None);
        }

        let state = read_session_state(&session_dir_path)?;
        Ok(Some(ApexSession {
            state,
            session_dir: session_dir_path.to_string_lossy().into_owned(),
        }))
    }

    /// Returns all valid persisted sessions under `self.sessions_dir`.
    pub fn get_sessions(&self) -> ApexResult<Vec<ApexSession>> {
        let base = Path::new(&self.sessions_dir);
        let entries = match fs::read_dir(base) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };

        let mut sessions = Vec::new();
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    log_warn(&format!(
                        "Failed to read entry in {}: {e}",
                        self.sessions_dir
                    ));
                    continue;
                }
            };

            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            match read_session_state(&path) {
                Ok(state) => sessions.push(ApexSession {
                    state,
                    session_dir: path.to_string_lossy().into_owned(),
                }),
                Err(e) => {
                    log_warn(&format!(
                        "Skipping unreadable session directory {}: {e:?}",
                        path.display()
                    ));
                }
            }
        }

        sessions.sort_by_key(|s| s.get_id());
        Ok(sessions)
    }

    /// Returns all persisted sessions currently in `state`.
    pub fn get_sessions_in_state(&self, state: SessionStateEnum) -> ApexResult<Vec<ApexSession>> {
        let sessions = self.get_sessions()?;
        Ok(sessions
            .into_iter()
            .filter(|s| s.get_state() == state)
            .collect())
    }

    /// Creates a new session directory for `session_id` and returns an uncommitted `ApexSession`.
    pub fn create_session(&self, session_id: i32) -> ApexResult<ApexSession> {
        let session_dir_path = Path::new(&self.sessions_dir).join(session_id.to_string());
        create_dir_if_needed(&session_dir_path, SESSION_DIR_MODE)?;

        let mut state = SessionStateProto::default();
        state.id = session_id;
        state.state = SessionStateEnum::Unknown;

        Ok(ApexSession {
            state,
            session_dir: session_dir_path.to_string_lossy().into_owned(),
        })
    }

    /// Deletes all sessions whose state is finalized.
    pub fn delete_finalized_sessions(&self) -> ApexResult<()> {
        let sessions = self.get_sessions()?;
        for session in sessions {
            if !session.is_finalized() {
                continue;
            }
            if let Err(e) = session.delete_session() {
                log_warn(&format!(
                    "Failed to delete finalized session {}: {e:?}",
                    session.get_id()
                ));
            }
        }
        Ok(())
    }

    /// Migrates legacy session directories from `old_dir` (e.g. `/data/apex/sessions`)
    /// into `self.sessions_dir` (e.g. `/metadata/apex/sessions`).
    ///
    /// Uses `rename` when on the same filesystem, falling back to recursive copy + remove
    /// when moving across mount points (`EXDEV`).
    pub fn migrate_from_old_dir(&self, old_dir: &str) -> ApexResult<()> {
        if old_dir == self.sessions_dir {
            return Ok(());
        }

        let old_path = Path::new(old_dir);
        if !old_path.exists() {
            return Ok(());
        }
        if !old_path.is_dir() {
            return Err(io_err(format!(
                "Legacy sessions path {old_dir} is not a directory"
            )));
        }

        let new_base = Path::new(&self.sessions_dir);
        create_dir_if_needed(new_base, SESSION_DIR_MODE)?;

        for entry in fs::read_dir(old_path)? {
            let entry = entry?;
            let src_path = entry.path();
            if !src_path.is_dir() {
                continue;
            }
            if !src_path.join(STATE_FILE_NAME).exists() {
                continue;
            }

            let dst_path = new_base.join(entry.file_name());
            if dst_path.exists() {
                log_info(&format!(
                    "Session {} already exists in {}; removing legacy copy",
                    dst_path.display(),
                    self.sessions_dir
                ));
                let _ = fs::remove_dir_all(&src_path);
                continue;
            }

            log_info(&format!(
                "Migrating session {} -> {}",
                src_path.display(),
                dst_path.display()
            ));

            if let Err(_rename_err) = fs::rename(&src_path, &dst_path) {
                copy_dir_plain(&src_path, &dst_path)?;
                fs::remove_dir_all(&src_path)?;
            }
        }

        let _ = fsync_dir(new_base);
        // Best-effort cleanup of the now-empty legacy directory.
        let _ = fs::remove_dir(old_path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "apexd_session_test_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn test_session_create_commit_and_reload() {
        let root = temp_test_dir("commit");
        let mgr = ApexSessionManager::new(root.to_str().unwrap());

        let mut session = mgr.create_session(42).expect("create_session");
        assert_eq!(session.get_id(), 42);
        assert_eq!(session.get_state(), SessionStateEnum::Unknown);
        assert!(!session.is_finalized());

        session.set_error_message("none");
        session.set_crashing_native_process("surfaceflinger");
        session
            .update_state_and_commit(SessionStateEnum::Staged)
            .expect("commit staged");

        // Verify temp file is gone and state file exists.
        assert!(!Path::new(&session.session_dir).join(STATE_TMP_FILE_NAME).exists());
        assert!(Path::new(&session.session_dir).join(STATE_FILE_NAME).exists());

        let loaded = mgr
            .get_session(42)
            .expect("get_session")
            .expect("session exists");
        assert_eq!(loaded.get_id(), 42);
        assert_eq!(loaded.get_state(), SessionStateEnum::Staged);
        assert_eq!(loaded.state.error_message, "none");
        assert_eq!(loaded.state.crashing_native_process, "surfaceflinger");
        assert!(!loaded.is_finalized());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_session_filtering_and_delete_finalized() {
        let root = temp_test_dir("filter");
        let mgr = ApexSessionManager::new(root.to_str().unwrap());

        let mut s1 = mgr.create_session(10).expect("s1");
        s1.update_state_and_commit(SessionStateEnum::Staged)
            .expect("commit s1");

        let mut s2 = mgr.create_session(20).expect("s2");
        s2.update_state_and_commit(SessionStateEnum::Success)
            .expect("commit s2");
        assert!(s2.is_finalized());

        let mut s3 = mgr.create_session(30).expect("s3");
        s3.update_state_and_commit(SessionStateEnum::ActivationFailed)
            .expect("commit s3");
        assert!(s3.is_finalized());

        let staged = mgr
            .get_sessions_in_state(SessionStateEnum::Staged)
            .expect("staged");
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].get_id(), 10);

        mgr.delete_finalized_sessions()
            .expect("delete finalized");

        let remaining = mgr.get_sessions().expect("remaining");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].get_id(), 10);
        assert!(mgr.get_session(20).expect("s2 gone").is_none());
        assert!(mgr.get_session(30).expect("s3 gone").is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_migrate_from_old_dir() {
        let old_root = temp_test_dir("migrate_old");
        let new_root = temp_test_dir("migrate_new");

        let old_mgr = ApexSessionManager::new(old_root.to_str().unwrap());
        let mut s = old_mgr.create_session(99).expect("create old");
        s.update_state_and_commit(SessionStateEnum::Activated)
            .expect("commit old");

        let new_mgr = ApexSessionManager::new(new_root.to_str().unwrap());
        new_mgr
            .migrate_from_old_dir(old_root.to_str().unwrap())
            .expect("migrate");

        let migrated = new_mgr
            .get_session(99)
            .expect("get migrated")
            .expect("migrated exists");
        assert_eq!(migrated.get_id(), 99);
        assert_eq!(migrated.get_state(), SessionStateEnum::Activated);

        let _ = fs::remove_dir_all(&old_root);
        let _ = fs::remove_dir_all(&new_root);
    }
}
