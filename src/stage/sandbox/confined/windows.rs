//! Tier 2 (best-effort) Windows filesystem confinement using `std::fs` symlink/junction checks,
//! canonical containment verification, and `FILE_FLAG_OPEN_REPARSE_POINT` temp file creation.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::super::policy::{AllowedRoot, PlatformConfinement, canonicalize_path, path_keys_equal};
use super::{
    ConfinedDir, ConfinedPdfBytes, ConfinedPdfTarget, MAX_TEMP_FILE_ATTEMPTS, WalkMode,
    next_temp_file_name, read_opened_pdf_bounded,
};
use crate::model::AdfontesError;

/// Win32 `FILE_FLAG_OPEN_REPARSE_POINT` so exclusive temp creation never follows a pre-planted
/// dangling symlink or junction.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Verified Windows confined staging directory handle.
#[derive(Debug)]
pub(super) struct ConfinedDirHandle {
    canonical_path: PathBuf,
}

impl ConfinedDirHandle {
    #[cfg(test)]
    #[must_use]
    pub(super) fn path(&self) -> &Path {
        &self.canonical_path
    }

    pub(super) fn write_file_atomic(
        &self,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<PathBuf, AdfontesError> {
        let mut temp = create_exclusive_temp_file(&self.canonical_path)?;
        let write_result = (|| -> Result<(), AdfontesError> {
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
            remove_temp_best_effort(&temp.path);
            return Err(error);
        }

        let destination = self.canonical_path.join(file_name);
        if let Err(error) = verify_destination_replaceable(&destination) {
            remove_temp_best_effort(&temp.path);
            return Err(error);
        }
        if let Err(source) = fs::rename(&temp.path, &destination) {
            remove_temp_best_effort(&temp.path);
            return Err(AdfontesError::Io {
                context: format!("persisting `{}`", destination.display()),
                source,
            });
        }
        Ok(destination)
    }

    pub(super) fn remove_file_if_present(&self, file_name: &str) -> Result<(), AdfontesError> {
        let target = self.canonical_path.join(file_name);
        let meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(AdfontesError::Io {
                    context: format!("inspecting stale staged file `{}`", target.display()),
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!("refusing to remove non-regular path `{}`", target.display()),
            });
        }
        match fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(AdfontesError::Io {
                context: format!("removing stale staged file `{}`", target.display()),
                source,
            }),
        }
    }
}

pub(super) fn walk_confined_dir(
    root: &AllowedRoot,
    _platform_state: &PlatformConfinement,
    tail_segments: &[OsString],
    display_path: &Path,
    mode: WalkMode,
) -> Result<Option<ConfinedDir>, AdfontesError> {
    if !verify_anchor_dir(&root.anchor, mode)? {
        return Ok(None);
    }

    let mut current = root.anchor.clone();
    if !root.root_segments.is_empty() {
        let mut advanced_root = false;
        for segment in &root.root_segments {
            let next = current.join(segment);
            match step_dir_component(&next, &root.canonical, mode)? {
                StepOutcome::Missing => {
                    if advanced_root {
                        verify_canonical_equals(&current, &current)?;
                    }
                    return Ok(None);
                }
                StepOutcome::Present => {
                    current = next;
                    advanced_root = true;
                }
            }
        }
        verify_canonical_equals(&current, &root.canonical)?;
    }

    let mut advanced_tail = false;
    for segment in tail_segments {
        let next = current.join(segment);
        match step_dir_component(&next, display_path, mode)? {
            StepOutcome::Missing => {
                if advanced_tail {
                    verify_canonical_equals(&current, &current)?;
                }
                return Ok(None);
            }
            StepOutcome::Present => {
                current = next;
                advanced_tail = true;
            }
        }
    }
    if advanced_tail {
        verify_canonical_equals(&current, display_path)?;
    }

    Ok(Some(ConfinedDir::from_handle(ConfinedDirHandle {
        canonical_path: display_path.to_path_buf(),
    })))
}

pub(super) fn read_confined_pdf(
    target: ConfinedPdfTarget<'_>,
) -> Result<ConfinedPdfBytes, AdfontesError> {
    let parent_dir = walk_confined_dir(
        target.root,
        target.platform,
        target.parent_dirs,
        target.parent_path,
        WalkMode::RequireExisting,
    )?
    .ok_or_else(|| AdfontesError::Io {
        context: format!(
            "opening staging directory `{}`",
            target.parent_path.display()
        ),
        source: io::Error::new(io::ErrorKind::NotFound, "staging directory not found"),
    })?;

    let leaf_path = parent_dir.0.canonical_path.join(target.file_name);
    let link_meta = fs::symlink_metadata(&leaf_path).map_err(|source| AdfontesError::Io {
        context: format!("opening PDF `{}`", target.canonical_pdf.display()),
        source,
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF path `{}` must be a regular non-symlink file",
                target.canonical_pdf.display()
            ),
        });
    }

    let file = File::open(&leaf_path).map_err(|source| AdfontesError::Io {
        context: format!("opening PDF `{}`", target.canonical_pdf.display()),
        source,
    })?;
    let meta = file.metadata().map_err(|source| AdfontesError::Io {
        context: format!("inspecting opened PDF `{}`", target.canonical_pdf.display()),
        source,
    })?;
    if !meta.is_file() {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF path `{}` must be a regular file",
                target.canonical_pdf.display()
            ),
        });
    }

    read_opened_pdf_bounded(file, target.canonical_pdf, &meta)
}

struct ExclusiveTempFile {
    path: PathBuf,
    file: File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepOutcome {
    Present,
    Missing,
}

fn create_exclusive_temp_file(canonical_dir: &Path) -> Result<ExclusiveTempFile, AdfontesError> {
    let pid = std::process::id();
    for _ in 0..MAX_TEMP_FILE_ATTEMPTS {
        let path = canonical_dir.join(next_temp_file_name(pid));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
        {
            Ok(file) => return Ok(ExclusiveTempFile { path, file }),
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(AdfontesError::Io {
                    context: format!("creating temp file in `{}`", canonical_dir.display()),
                    source,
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

fn verify_destination_replaceable(destination: &Path) -> Result<(), AdfontesError> {
    match fs::symlink_metadata(destination) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "refusing to overwrite non-regular path `{}`",
                    destination.display()
                ),
            })
        }
        Ok(_) => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(AdfontesError::Io {
            context: format!("inspecting destination `{}`", destination.display()),
            source,
        }),
    }
}

fn remove_temp_best_effort(path: &Path) {
    let _ = fs::remove_file(path);
}

fn verify_anchor_dir(anchor: &Path, mode: WalkMode) -> Result<bool, AdfontesError> {
    let meta = match fs::symlink_metadata(anchor) {
        Ok(meta) => meta,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return match mode {
                WalkMode::ValidateOnly => Ok(false),
                WalkMode::RequireExisting => Err(AdfontesError::Io {
                    context: format!("opening staging directory `{}`", anchor.display()),
                    source,
                }),
                WalkMode::CreateAndOpen => Err(AdfontesError::SafetyBlock {
                    reason: format!("staging root anchor `{}` disappeared", anchor.display()),
                }),
            };
        }
        Err(source) => {
            return Err(AdfontesError::Io {
                context: format!("opening staging directory `{}`", anchor.display()),
                source,
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "staging path `{}` traversed a symlink, junction, or non-directory component",
                anchor.display()
            ),
        });
    }
    verify_canonical_equals(anchor, anchor)?;
    Ok(true)
}

fn step_dir_component(
    current: &Path,
    display_path: &Path,
    mode: WalkMode,
) -> Result<StepOutcome, AdfontesError> {
    match fs::symlink_metadata(current) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "staging path `{}` traversed a symlink, junction, or non-directory component",
                        display_path.display()
                    ),
                });
            }
            Ok(StepOutcome::Present)
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => match mode {
            WalkMode::ValidateOnly => Ok(StepOutcome::Missing),
            WalkMode::RequireExisting => Err(AdfontesError::Io {
                context: format!("opening staging directory `{}`", display_path.display()),
                source,
            }),
            WalkMode::CreateAndOpen => {
                match fs::create_dir(current) {
                    Ok(()) => {}
                    Err(create_error) if create_error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(create_error) => {
                        return Err(AdfontesError::Io {
                            context: format!(
                                "creating staging directory `{}`",
                                display_path.display()
                            ),
                            source: create_error,
                        });
                    }
                }
                let created_meta =
                    fs::symlink_metadata(current).map_err(|metadata_error| AdfontesError::Io {
                        context: format!("opening staging directory `{}`", display_path.display()),
                        source: metadata_error,
                    })?;
                if created_meta.file_type().is_symlink() || !created_meta.is_dir() {
                    return Err(AdfontesError::SafetyBlock {
                        reason: format!(
                            "staging path `{}` traversed a symlink, junction, or non-directory component",
                            display_path.display()
                        ),
                    });
                }
                Ok(StepOutcome::Present)
            }
        },
        Err(source) => Err(AdfontesError::Io {
            context: format!("opening staging directory `{}`", display_path.display()),
            source,
        }),
    }
}

fn verify_canonical_equals(path: &Path, expected: &Path) -> Result<(), AdfontesError> {
    let canonical = canonicalize_path(path).map_err(|source| AdfontesError::Io {
        context: format!("canonicalizing staging directory `{}`", path.display()),
        source,
    })?;
    if !path_keys_equal(&canonical, expected) {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "staging path `{}` resolved to unexpected location `{}`",
                expected.display(),
                canonical.display()
            ),
        });
    }
    Ok(())
}
