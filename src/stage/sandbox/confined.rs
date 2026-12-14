//! Descriptor-pinned (`*at` / `O_NOFOLLOW`) directory traversal, atomic `0600` writes, and
//! bounded local PDF reads.

use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::io::{self, Read, Write as _};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, fchmod, mkdirat, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;

use super::policy::{AllowedRoot, MODE_GROUP_OTHER_MASK, RootKind};
use crate::model::{AdfontesError, MAX_ALLOWED_PDF_BYTES};

const MAX_LOCAL_PDF_BYTES: u64 = MAX_ALLOWED_PDF_BYTES as u64;
const FILE_MODE_OWNER_ONLY: Mode = Mode::RUSR.union(Mode::WUSR);
const MODE_WORLD_WRITE_MASK: u32 = 0o002;
const MODE_STICKY_BIT: u32 = 0o1000;
const MAX_TEMP_FILE_ATTEMPTS: usize = 64;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
const DIR_OPEN_FLAGS: OFlags = OFlags::from_bits_retain(
    OFlags::RDONLY.bits()
        | OFlags::DIRECTORY.bits()
        | OFlags::NOFOLLOW.bits()
        | OFlags::CLOEXEC.bits(),
);

/// Verified, `O_NOFOLLOW`-opened confined staging directory capability.
///
/// Atomic `0600` writes and stale-file removals operate relative to the pinned directory file
/// descriptor (`openat`, `renameat`, `statat`, `unlinkat`), eliminating post-verification path
/// re-traversal TOCTOU races.
#[derive(Debug)]
pub(in crate::stage) struct ConfinedDir {
    dir_fd: File,
    canonical_path: PathBuf,
}

impl ConfinedDir {
    /// Returns the verified canonical directory path matching the pinned directory descriptor.
    #[cfg(test)]
    #[must_use]
    pub(super) fn path(&self) -> &Path {
        &self.canonical_path
    }

    /// Atomically writes `bytes` to `file_name` inside this confined directory with `0600` Unix
    /// permissions, syncing data before replacing the target entry via `renameat`.
    pub(in crate::stage) fn write_file_atomic(
        &self,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, AdfontesError> {
        validate_leaf_file_name(file_name)?;
        let mut temp = create_exclusive_temp_file(&self.dir_fd, &self.canonical_path)?;
        let write_result = (|| -> Result<(), AdfontesError> {
            fchmod(&temp.file, FILE_MODE_OWNER_ONLY).map_err(|errno| AdfontesError::Io {
                context: format!(
                    "setting 0600 permissions in `{}`",
                    self.canonical_path.display()
                ),
                source: io::Error::from(errno),
            })?;
            temp.file
                .write_all(bytes)
                .map_err(|source| AdfontesError::Io {
                    context: format!("writing temp file in `{}`", self.canonical_path.display()),
                    source,
                })?;
            temp.file.sync_data().map_err(|source| AdfontesError::Io {
                context: format!("syncing temp file in `{}`", self.canonical_path.display()),
                source,
            })?;
            Ok(())
        })();
        drop(temp.file);
        if let Err(error) = write_result {
            unlink_temp_best_effort(&self.dir_fd, &temp.name);
            return Err(error);
        }

        let destination = self.canonical_path.join(file_name);
        if let Err(errno) = renameat(&self.dir_fd, &temp.name, &self.dir_fd, file_name) {
            unlink_temp_best_effort(&self.dir_fd, &temp.name);
            return Err(AdfontesError::Io {
                context: format!("persisting `{}`", destination.display()),
                source: io::Error::from(errno),
            });
        }
        Ok(destination)
    }

    /// Removes a stale regular file `file_name` inside this confined directory if present,
    /// refusing to unlink symlinks, directories, or other non-regular entries.
    pub(in crate::stage) fn remove_file_if_present(
        &self,
        file_name: &str,
    ) -> Result<(), AdfontesError> {
        validate_leaf_file_name(file_name)?;
        let display_path = self.canonical_path.join(file_name);
        let stat = match statat(&self.dir_fd, file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(()),
            Err(errno) => {
                return Err(AdfontesError::Io {
                    context: format!("inspecting stale staged file `{}`", display_path.display()),
                    source: io::Error::from(errno),
                });
            }
        };
        if !FileType::from_raw_mode(stat.st_mode).is_file() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "refusing to remove non-regular path `{}`",
                    display_path.display()
                ),
            });
        }
        match unlinkat(&self.dir_fd, file_name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(AdfontesError::Io {
                context: format!("removing stale staged file `{}`", display_path.display()),
                source: io::Error::from(errno),
            }),
        }
    }
}

pub(in crate::stage) struct ConfinedPdfBytes {
    pub(in crate::stage) canonical_path: PathBuf,
    pub(in crate::stage) bytes: Vec<u8>,
}

pub(super) struct ConfinedPdfTarget<'a> {
    pub(super) root: &'a AllowedRoot,
    pub(super) shared_temp_roots: &'a [PathBuf],
    pub(super) parent_dirs: &'a [OsString],
    pub(super) parent_path: &'a Path,
    pub(super) file_name: &'a OsStr,
    pub(super) canonical_pdf: PathBuf,
    pub(super) effective_uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WalkMode {
    /// Validate every existing directory component without creating directories or `fchmod`ing.
    ValidateOnly,
    /// Require every directory component to exist (for opening a confined PDF).
    RequireExisting,
    /// Create missing components and enforce `0700` on private root and tail directories.
    CreateAndOpen,
}

pub(super) fn walk_confined_dir(
    root: &AllowedRoot,
    shared_temp_roots: &[PathBuf],
    tail_segments: &[OsString],
    display_path: &Path,
    effective_uid: u32,
    mode: WalkMode,
) -> Result<Option<ConfinedDir>, AdfontesError> {
    let Some(mut cur_dir) = open_or_prepare_root(root, shared_temp_roots, effective_uid, mode)?
    else {
        return Ok(None);
    };

    for segment in tail_segments {
        match mode {
            WalkMode::CreateAndOpen => {
                cur_dir = mkdirat_and_verify(&cur_dir, segment, display_path, effective_uid, true)?;
            }
            WalkMode::ValidateOnly | WalkMode::RequireExisting => {
                match openat(&cur_dir, segment.as_os_str(), DIR_OPEN_FLAGS, Mode::empty()) {
                    Ok(next_fd) => {
                        let next_dir = File::from(next_fd);
                        verify_dir_fd_owner_and_mode(
                            &next_dir,
                            display_path,
                            effective_uid,
                            false,
                        )?;
                        cur_dir = next_dir;
                    }
                    Err(Errno::NOENT) if mode == WalkMode::ValidateOnly => return Ok(None),
                    Err(errno) => return Err(map_openat_dir_error(errno, display_path, mode)),
                }
            }
        }
    }

    Ok(Some(ConfinedDir {
        dir_fd: cur_dir,
        canonical_path: display_path.to_path_buf(),
    }))
}

pub(super) fn read_confined_pdf(
    target: ConfinedPdfTarget<'_>,
) -> Result<ConfinedPdfBytes, AdfontesError> {
    let parent_dir = walk_confined_dir(
        target.root,
        target.shared_temp_roots,
        target.parent_dirs,
        target.parent_path,
        target.effective_uid,
        WalkMode::RequireExisting,
    )?
    .ok_or_else(|| {
        map_openat_dir_error(Errno::NOENT, target.parent_path, WalkMode::RequireExisting)
    })?;

    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(
        &parent_dir.dir_fd,
        target.file_name,
        file_flags,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|errno| {
        if matches!(errno, Errno::LOOP | Errno::ISDIR | Errno::NOTDIR) {
            AdfontesError::SafetyBlock {
                reason: format!(
                    "PDF path `{}` must be a regular non-symlink file ({errno})",
                    target.canonical_pdf.display()
                ),
            }
        } else {
            AdfontesError::Io {
                context: format!("opening PDF `{}`", target.canonical_pdf.display()),
                source: io::Error::from(errno),
            }
        }
    })?;

    let fstat = file.metadata().map_err(|source| AdfontesError::Io {
        context: format!("inspecting opened PDF `{}`", target.canonical_pdf.display()),
        source,
    })?;
    if !fstat.is_file() {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF path `{}` must be a regular file (rejected FIFO, device, or directory)",
                target.canonical_pdf.display()
            ),
        });
    }
    if fstat.len() > MAX_LOCAL_PDF_BYTES {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF file `{}` ({} bytes) exceeds {MAX_LOCAL_PDF_BYTES}-byte safety ceiling",
                target.canonical_pdf.display(),
                fstat.len()
            ),
        });
    }

    let mut bytes = Vec::new();
    file.take(MAX_LOCAL_PDF_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| AdfontesError::Io {
            context: format!("reading PDF `{}`", target.canonical_pdf.display()),
            source,
        })?;
    if bytes.len() as u64 > MAX_LOCAL_PDF_BYTES {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF `{}` grew beyond {MAX_LOCAL_PDF_BYTES}-byte safety ceiling while reading",
                target.canonical_pdf.display()
            ),
        });
    }
    Ok(ConfinedPdfBytes {
        canonical_path: target.canonical_pdf,
        bytes,
    })
}

struct ExclusiveTempFile {
    name: String,
    file: File,
}

fn validate_leaf_file_name(file_name: &str) -> Result<(), AdfontesError> {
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

fn create_exclusive_temp_file(
    dir_fd: &File,
    canonical_dir: &Path,
) -> Result<ExclusiveTempFile, AdfontesError> {
    let pid = std::process::id();
    let create_flags =
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..MAX_TEMP_FILE_ATTEMPTS {
        let sequence = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let entropy = RandomState::new().hash_one((pid, sequence));
        let name = format!(".adfontes-tmp-{pid}-{sequence}-{entropy:016x}");
        match openat(dir_fd, &name, create_flags, FILE_MODE_OWNER_ONLY) {
            Ok(fd) => {
                return Ok(ExclusiveTempFile {
                    name,
                    file: File::from(fd),
                });
            }
            Err(Errno::EXIST) => {}
            Err(errno) => {
                return Err(AdfontesError::Io {
                    context: format!("creating temp file in `{}`", canonical_dir.display()),
                    source: io::Error::from(errno),
                });
            }
        }
    }
    Err(AdfontesError::Io {
        context: format!(
            "exhausted unique temp filenames in `{}`",
            canonical_dir.display()
        ),
        source: io::Error::new(io::ErrorKind::AlreadyExists, "temp filename collision"),
    })
}

fn unlink_temp_best_effort(dir_fd: &File, tmp_name: &str) {
    let _ = unlinkat(dir_fd, tmp_name, AtFlags::empty());
}

fn open_or_prepare_root(
    root: &AllowedRoot,
    shared_temp_roots: &[PathBuf],
    effective_uid: u32,
    mode: WalkMode,
) -> Result<Option<File>, AdfontesError> {
    let mut cur_dir = match openat(CWD, &root.anchor, DIR_OPEN_FLAGS, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) if mode == WalkMode::ValidateOnly => return Ok(None),
        Err(errno) => return Err(map_openat_dir_error(errno, &root.anchor, mode)),
    };

    if root.root_segments.is_empty() {
        verify_dir_fd_for_root_kind(
            &cur_dir,
            &root.canonical,
            effective_uid,
            root.kind,
            mode == WalkMode::CreateAndOpen,
        )?;
        return Ok(Some(cur_dir));
    }

    verify_missing_root_ancestor(&cur_dir, &root.anchor, shared_temp_roots, effective_uid)?;

    let total_segments = root.root_segments.len();
    for (idx, segment) in root.root_segments.iter().enumerate() {
        let is_root_leaf = idx + 1 == total_segments;
        cur_dir = match mode {
            WalkMode::CreateAndOpen => {
                let next = create_or_open_segment(&cur_dir, segment, &root.canonical)?;
                if is_root_leaf {
                    verify_dir_fd_for_root_kind(
                        &next,
                        &root.canonical,
                        effective_uid,
                        root.kind,
                        true,
                    )?;
                } else {
                    verify_dir_fd_owner_and_mode(&next, &root.canonical, effective_uid, false)?;
                }
                next
            }
            WalkMode::ValidateOnly | WalkMode::RequireExisting => {
                match openat(&cur_dir, segment.as_os_str(), DIR_OPEN_FLAGS, Mode::empty()) {
                    Ok(next_fd) => {
                        let next = File::from(next_fd);
                        if is_root_leaf {
                            verify_dir_fd_for_root_kind(
                                &next,
                                &root.canonical,
                                effective_uid,
                                root.kind,
                                false,
                            )?;
                        } else {
                            verify_dir_fd_owner_and_mode(
                                &next,
                                &root.canonical,
                                effective_uid,
                                false,
                            )?;
                        }
                        next
                    }
                    Err(Errno::NOENT) if mode == WalkMode::ValidateOnly => return Ok(None),
                    Err(errno) => return Err(map_openat_dir_error(errno, &root.canonical, mode)),
                }
            }
        };
    }
    Ok(Some(cur_dir))
}

fn mkdirat_and_verify(
    parent_fd: &File,
    segment: &OsStr,
    full_path: &Path,
    effective_uid: u32,
    enforce_owner_only_mode: bool,
) -> Result<File, AdfontesError> {
    let next = create_or_open_segment(parent_fd, segment, full_path)?;
    verify_dir_fd_owner_and_mode(&next, full_path, effective_uid, enforce_owner_only_mode)?;
    Ok(next)
}

fn create_or_open_segment(
    parent_fd: &File,
    segment: &OsStr,
    full_path: &Path,
) -> Result<File, AdfontesError> {
    match mkdirat(parent_fd, segment, Mode::RWXU) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(errno) => {
            return Err(AdfontesError::Io {
                context: format!("creating staging directory `{}`", full_path.display()),
                source: io::Error::from(errno),
            });
        }
    }
    openat(parent_fd, segment, DIR_OPEN_FLAGS, Mode::empty())
        .map(File::from)
        .map_err(|errno| map_openat_dir_error(errno, full_path, WalkMode::CreateAndOpen))
}

fn verify_missing_root_ancestor(
    ancestor_fd: &File,
    ancestor_path: &Path,
    shared_temp_roots: &[PathBuf],
    effective_uid: u32,
) -> Result<(), AdfontesError> {
    let is_os_or_shared_temp = ancestor_path.components().count() <= 1
        || shared_temp_roots
            .iter()
            .any(|shared| shared == ancestor_path);
    if is_os_or_shared_temp {
        let meta = stat_dir_fd(ancestor_fd, ancestor_path)?;
        reject_non_sticky_world_writable(&meta, ancestor_path)
    } else {
        verify_dir_fd_owner_and_mode(ancestor_fd, ancestor_path, effective_uid, false)
    }
}

fn verify_dir_fd_for_root_kind(
    dir_file: &File,
    display_path: &Path,
    effective_uid: u32,
    kind: RootKind,
    allow_chmod: bool,
) -> Result<(), AdfontesError> {
    let meta = stat_dir_fd(dir_file, display_path)?;
    match kind {
        RootKind::SharedTemp => reject_non_sticky_world_writable(&meta, display_path),
        RootKind::AllowedParent => {
            verify_dir_fd_meta_owner_and_mode(dir_file, &meta, display_path, effective_uid, false)
        }
        RootKind::PrivateStagingRoot => {
            if meta.mode() & MODE_WORLD_WRITE_MASK != 0 {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "configured staging root `{}` must not be world-writable",
                        display_path.display()
                    ),
                });
            }
            verify_dir_fd_meta_owner_and_mode(
                dir_file,
                &meta,
                display_path,
                effective_uid,
                allow_chmod,
            )
        }
    }
}

fn verify_dir_fd_owner_and_mode(
    dir_file: &File,
    display_path: &Path,
    effective_uid: u32,
    enforce_owner_only_mode: bool,
) -> Result<(), AdfontesError> {
    let meta = stat_dir_fd(dir_file, display_path)?;
    verify_dir_fd_meta_owner_and_mode(
        dir_file,
        &meta,
        display_path,
        effective_uid,
        enforce_owner_only_mode,
    )
}

fn verify_dir_fd_meta_owner_and_mode(
    dir_file: &File,
    meta: &fs::Metadata,
    display_path: &Path,
    effective_uid: u32,
    enforce_owner_only_mode: bool,
) -> Result<(), AdfontesError> {
    reject_non_sticky_world_writable(meta, display_path)?;
    if meta.uid() != effective_uid {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "staging directory `{}` is owned by uid {}, expected uid {effective_uid}",
                display_path.display(),
                meta.uid()
            ),
        });
    }
    if enforce_owner_only_mode && meta.mode() & MODE_GROUP_OTHER_MASK != 0 {
        fchmod(dir_file, Mode::RWXU).map_err(|errno| AdfontesError::Io {
            context: format!(
                "restricting permissions on `{}` to 0700",
                display_path.display()
            ),
            source: io::Error::from(errno),
        })?;
    }
    Ok(())
}

fn stat_dir_fd(dir_file: &File, display_path: &Path) -> Result<fs::Metadata, AdfontesError> {
    let meta = dir_file.metadata().map_err(|source| AdfontesError::Io {
        context: format!("statting staging directory `{}`", display_path.display()),
        source,
    })?;
    if !meta.is_dir() {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "staging path `{}` is not a directory",
                display_path.display()
            ),
        });
    }
    Ok(meta)
}

fn reject_non_sticky_world_writable(
    meta: &fs::Metadata,
    display_path: &Path,
) -> Result<(), AdfontesError> {
    if meta.mode() & MODE_WORLD_WRITE_MASK != 0 && meta.mode() & MODE_STICKY_BIT == 0 {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "staging directory `{}` is world-writable without a sticky bit",
                display_path.display()
            ),
        });
    }
    Ok(())
}

fn map_openat_dir_error(errno: Errno, path: &Path, mode: WalkMode) -> AdfontesError {
    let is_symlink_or_race = matches!(errno, Errno::LOOP | Errno::NOTDIR)
        || (errno == Errno::NOENT && mode == WalkMode::CreateAndOpen);
    if is_symlink_or_race {
        return AdfontesError::SafetyBlock {
            reason: format!(
                "staging path `{}` traversed a symlink or non-directory component ({errno})",
                path.display()
            ),
        };
    }
    AdfontesError::Io {
        context: format!("opening staging directory `{}`", path.display()),
        source: io::Error::from(errno),
    }
}
