//! Confined directory traversal, atomic writes, and bounded local PDF reads.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use self::unix as platform;
#[cfg(windows)]
use self::windows as platform;
use super::policy::{AllowedRoot, PlatformConfinement};
use crate::model::{AdfontesError, MAX_ALLOWED_PDF_BYTES};

const MAX_LOCAL_PDF_BYTES: u64 = MAX_ALLOWED_PDF_BYTES as u64;
const MAX_TEMP_FILE_ATTEMPTS: usize = 64;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Verified confined staging directory handle.
///
/// On Unix, atomic `0600` writes and stale-file removals operate relative to a pinned directory
/// file descriptor (`openat`, `renameat`, `statat`, `unlinkat`), eliminating post-verification
/// path re-traversal TOCTOU races. On Windows (Tier 2), operations validate paths and reject
/// symlinks/junctions before performing standard filesystem operations.
#[derive(Debug)]
pub(in crate::stage) struct ConfinedDir(platform::ConfinedDirHandle);

impl ConfinedDir {
    pub(self) const fn from_handle(handle: platform::ConfinedDirHandle) -> Self {
        Self(handle)
    }

    /// Returns the verified canonical directory path for this confined staging handle.
    #[cfg(test)]
    #[must_use]
    pub(super) fn path(&self) -> &Path {
        self.0.path()
    }

    /// Atomically writes `bytes` to `file_name` inside this confined directory (with `0600` Unix
    /// permissions on POSIX), syncing data before replacing the target entry.
    pub(in crate::stage) fn write_file_atomic(
        &self,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, AdfontesError> {
        validate_leaf_file_name(file_name)?;
        self.0.write_file_atomic(file_name, bytes)
    }

    /// Removes a stale regular file `file_name` inside this confined directory if present,
    /// refusing to unlink symlinks, junctions, directories, or other non-regular entries.
    pub(in crate::stage) fn remove_file_if_present(
        &self,
        file_name: &str,
    ) -> Result<(), AdfontesError> {
        validate_leaf_file_name(file_name)?;
        self.0.remove_file_if_present(file_name)
    }
}

pub(in crate::stage) struct ConfinedPdfBytes {
    pub(in crate::stage) canonical_path: PathBuf,
    pub(in crate::stage) bytes: Vec<u8>,
}

pub(super) struct ConfinedPdfTarget<'a> {
    pub(super) root: &'a AllowedRoot,
    pub(super) platform: &'a PlatformConfinement,
    pub(super) parent_dirs: &'a [OsString],
    pub(super) parent_path: &'a Path,
    pub(super) file_name: &'a OsStr,
    pub(super) canonical_pdf: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WalkMode {
    /// Validate every existing directory component without creating directories or changing modes.
    ValidateOnly,
    /// Require every directory component to exist (for opening a confined PDF).
    RequireExisting,
    /// Create missing components (enforcing `0700` on Unix private root and tail directories).
    CreateAndOpen,
}

pub(super) fn walk_confined_dir(
    root: &AllowedRoot,
    platform_state: &PlatformConfinement,
    tail_segments: &[OsString],
    display_path: &Path,
    mode: WalkMode,
) -> Result<Option<ConfinedDir>, AdfontesError> {
    platform::walk_confined_dir(root, platform_state, tail_segments, display_path, mode)
}

pub(super) fn read_confined_pdf(
    target: ConfinedPdfTarget<'_>,
) -> Result<ConfinedPdfBytes, AdfontesError> {
    platform::read_confined_pdf(target)
}

fn next_temp_file_name(pid: u32) -> String {
    let sequence = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let entropy = RandomState::new().hash_one((pid, sequence));
    format!(".adfontes-tmp-{pid}-{sequence}-{entropy:016x}")
}

fn read_opened_pdf_bounded(
    file: File,
    canonical_pdf: PathBuf,
    meta: &fs::Metadata,
) -> Result<ConfinedPdfBytes, AdfontesError> {
    if meta.len() > MAX_LOCAL_PDF_BYTES {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF file `{}` ({} bytes) exceeds {MAX_LOCAL_PDF_BYTES}-byte safety ceiling",
                canonical_pdf.display(),
                meta.len()
            ),
        });
    }

    let mut bytes = Vec::new();
    file.take(MAX_LOCAL_PDF_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| AdfontesError::Io {
            context: format!("reading PDF `{}`", canonical_pdf.display()),
            source,
        })?;
    if bytes.len() as u64 > MAX_LOCAL_PDF_BYTES {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF `{}` grew beyond {MAX_LOCAL_PDF_BYTES}-byte safety ceiling while reading",
                canonical_pdf.display()
            ),
        });
    }
    Ok(ConfinedPdfBytes {
        canonical_path: canonical_pdf,
        bytes,
    })
}

fn validate_leaf_file_name(file_name: &str) -> Result<(), AdfontesError> {
    #[cfg(windows)]
    {
        super::policy::validate_windows_segment(file_name, "staging filename")
    }
    #[cfg(unix)]
    {
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains('/')
            || file_name.chars().any(char::is_control)
        {
            return Err(AdfontesError::SafetyBlock {
                reason: format!("staging filename `{file_name}` must be a single normal filename"),
            });
        }
        Ok(())
    }
}
