//! Confined filesystem staging policy, symlink guards, and atomic `0600` file writes.

#[cfg(not(unix))]
compile_error!("adfontes supports Unix/POSIX platforms only");

use std::collections::hash_map::RandomState;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::hash::BuildHasher;
use std::io::{self, Read, Write as _};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, FileType, Mode, OFlags, fchmod, mkdirat, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;

use crate::model::{AdfontesError, MAX_ALLOWED_PDF_BYTES};

const MAX_LOCAL_PDF_BYTES: u64 = MAX_ALLOWED_PDF_BYTES as u64;
const DEFAULT_STAGING_NAME: &str = "adfontes";
const ENV_STAGING_DIR: &str = "ADFONTES_STAGING_DIR";
const LABEL_SYSTEM_TEMP_ROOT: &str = "system temp root";
const LABEL_CONFIGURED_ROOT: &str = "configured staging root";
const FILE_MODE_OWNER_ONLY: Mode = Mode::RUSR.union(Mode::WUSR);
const MODE_GROUP_OTHER_MASK: u32 = 0o077;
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

const FORBIDDEN_PATH_SEGMENTS: &[&str] = &[".git", ".jj", ".hg", ".ssh", ".gnupg", ".aws", ".kube"];
const FORBIDDEN_HOME_ROOTS: &[&[&str]] = &[&[".agents"], &[".config"], &[".local"]];

/// Boundary-parsed filesystem confinement and PDF slicing policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingPolicy {
    /// Process temp directory (`std::env::temp_dir()`).
    pub temp_dir: PathBuf,
    /// Conventional Unix `/tmp` root (resolves to `/private/tmp` on macOS).
    pub system_tmp_dir: PathBuf,
    /// User home directory (`HOME`), when available.
    pub home_dir: Option<PathBuf>,
    /// Optional operator-configured default staging root (`ADFONTES_STAGING_DIR`).
    pub configured_staging_dir: Option<PathBuf>,
    /// Additional operator-configured allowed staging roots (`ADFONTES_EXTRA_ALLOWED_ROOTS`).
    pub extra_allowed_roots: Vec<PathBuf>,
    /// Additional operator-configured absolute forbidden path prefixes
    /// (`ADFONTES_FORBIDDEN_PATH_PREFIXES`).
    pub forbidden_path_prefixes: Vec<PathBuf>,
    /// Disables local PDF slicing when `ADFONTES_DISABLE_PDF_SLICE` is truthy.
    pub disable_pdf_slice: bool,
    /// Effective Unix UID verified against existing staging directories.
    pub effective_uid: u32,
}

impl StagingPolicy {
    /// Constructs a [`StagingPolicy`] by reading environment variables once at startup.
    #[must_use]
    pub fn from_env() -> Self {
        let home_dir = std::env::var_os("HOME")
            .filter(|val| !val.is_empty())
            .map(PathBuf::from);
        let configured_staging_dir = std::env::var_os(ENV_STAGING_DIR)
            .filter(|val| !val.is_empty())
            .map(PathBuf::from);
        let extra_allowed_roots = split_path_list(std::env::var_os("ADFONTES_EXTRA_ALLOWED_ROOTS"));
        let forbidden_path_prefixes =
            split_path_list(std::env::var_os("ADFONTES_FORBIDDEN_PATH_PREFIXES"));
        let disable_pdf_slice =
            std::env::var("ADFONTES_DISABLE_PDF_SLICE").is_ok_and(|val| is_truthy_env(&val));

        Self {
            temp_dir: std::env::temp_dir(),
            system_tmp_dir: PathBuf::from("/tmp"),
            home_dir,
            configured_staging_dir,
            extra_allowed_roots,
            forbidden_path_prefixes,
            disable_pdf_slice,
            effective_uid: rustix::process::geteuid().as_raw(),
        }
    }
}

/// Pre-validated confined staging directory plan ready to materialize into a [`ConfinedDir`].
#[derive(Debug, Clone)]
pub struct ValidatedStagingPlan {
    root: AllowedRoot,
    shared_temp_roots: Vec<PathBuf>,
    relative_tail: Vec<OsString>,
    expected_path: PathBuf,
    effective_uid: u32,
}

impl ValidatedStagingPlan {
    /// Creates any missing directories below the matched allowed root with `0700` permissions and
    /// UID ownership enforcement, returning a pinned [`ConfinedDir`] handle.
    pub(super) fn materialize(&self) -> Result<ConfinedDir, AdfontesError> {
        let maybe_dir = walk_confined_dir(
            &self.root,
            &self.shared_temp_roots,
            &self.relative_tail,
            &self.expected_path,
            self.effective_uid,
            WalkMode::CreateAndOpen,
        )?;
        maybe_dir.ok_or_else(|| AdfontesError::SafetyBlock {
            reason: format!(
                "staging directory `{}` could not be materialized",
                self.expected_path.display()
            ),
        })
    }
}

/// Validates that `requested` (or the default staging directory) satisfies filesystem confinement
/// policy without creating any directories or files, returning a reusable [`ValidatedStagingPlan`].
///
/// Callers should invoke this before performing outbound network retrieval so forbidden paths or
/// misconfigured `ADFONTES_STAGING_DIR` values fail fast without leaking egress.
///
/// # Errors
///
/// Returns [`AdfontesError::SafetyBlock`] if the target path escapes allowed roots, targets
/// configured forbidden prefixes, VCS/credential directories, or forbidden config roots,
/// traverses an existing symlink or non-directory, or contains control characters or `..`
/// traversal segments.
pub fn validate_staging_dir_policy(
    requested: Option<&Path>,
    policy: &StagingPolicy,
) -> Result<ValidatedStagingPlan, AdfontesError> {
    let plan = plan_confined_staging_dir(requested, policy)?;
    let _ = walk_confined_dir(
        &plan.root,
        &plan.shared_temp_roots,
        &plan.relative_tail,
        &plan.expected_path,
        plan.effective_uid,
        WalkMode::ValidateOnly,
    )?;
    Ok(plan)
}

/// Verified, `O_NOFOLLOW`-opened confined staging directory capability.
///
/// Atomic `0600` writes and stale-file removals operate relative to the pinned directory file
/// descriptor (`openat`, `renameat`, `statat`, `unlinkat`), eliminating post-verification path
/// re-traversal TOCTOU races.
#[derive(Debug)]
pub(super) struct ConfinedDir {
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
    pub(super) fn write_file_atomic(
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
    pub(super) fn remove_file_if_present(&self, file_name: &str) -> Result<(), AdfontesError> {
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

/// Validates and creates (if needed) a confined staging directory with `0700` Unix permissions and
/// UID ownership enforcement on every directory below the allowed root, returning a pinned
/// [`ConfinedDir`] handle for TOCTOU-free file operations.
pub(super) fn resolve_confined_staging_dir(
    requested: Option<&Path>,
    policy: &StagingPolicy,
) -> Result<ConfinedDir, AdfontesError> {
    plan_confined_staging_dir(requested, policy)?.materialize()
}

pub(super) struct ConfinedPdfBytes {
    pub(super) canonical_path: PathBuf,
    pub(super) bytes: Vec<u8>,
}

pub(super) fn read_bounded_confined_pdf(
    pdf_path: &Path,
    policy: &StagingPolicy,
) -> Result<ConfinedPdfBytes, AdfontesError> {
    let abs_pdf = normalize_candidate_path(pdf_path)?;
    let resolved = ResolvedPolicy::build(policy)?;
    resolved.reject_forbidden_path(&abs_pdf)?;

    let matched = match_allowed_root(&abs_pdf, &resolved.allowed_roots)?;
    let Some((file_name, parent_dirs)) = matched.tail.split_last() else {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF path `{}` must point to a file inside a staging directory",
                abs_pdf.display()
            ),
        });
    };

    let canonical_pdf = join_normal_segments(&matched.root.canonical, &matched.tail);
    resolved.reject_forbidden_path(&canonical_pdf)?;
    let parent_path = join_normal_segments(&matched.root.canonical, parent_dirs);

    let parent_dir = walk_confined_dir(
        matched.root,
        &resolved.shared_temp_roots,
        parent_dirs,
        &parent_path,
        resolved.effective_uid,
        WalkMode::RequireExisting,
    )?
    .ok_or_else(|| map_openat_dir_error(Errno::NOENT, &parent_path, WalkMode::RequireExisting))?;

    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(
        &parent_dir.dir_fd,
        file_name.as_os_str(),
        file_flags,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|errno| {
        if matches!(errno, Errno::LOOP | Errno::ISDIR | Errno::NOTDIR) {
            AdfontesError::SafetyBlock {
                reason: format!(
                    "PDF path `{}` must be a regular non-symlink file ({errno})",
                    canonical_pdf.display()
                ),
            }
        } else {
            AdfontesError::Io {
                context: format!("opening PDF `{}`", canonical_pdf.display()),
                source: io::Error::from(errno),
            }
        }
    })?;

    let fstat = file.metadata().map_err(|source| AdfontesError::Io {
        context: format!("inspecting opened PDF `{}`", canonical_pdf.display()),
        source,
    })?;
    if !fstat.is_file() {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF path `{}` must be a regular file (rejected FIFO, device, or directory)",
                canonical_pdf.display()
            ),
        });
    }
    if fstat.len() > MAX_LOCAL_PDF_BYTES {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "PDF file `{}` ({} bytes) exceeds {MAX_LOCAL_PDF_BYTES}-byte safety ceiling",
                canonical_pdf.display(),
                fstat.len()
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

struct ExclusiveTempFile {
    name: String,
    file: File,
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

fn plan_confined_staging_dir(
    requested: Option<&Path>,
    policy: &StagingPolicy,
) -> Result<ValidatedStagingPlan, AdfontesError> {
    let raw_candidate = requested.map_or_else(
        || {
            policy
                .configured_staging_dir
                .clone()
                .unwrap_or_else(|| default_user_temp_subdir(policy))
        },
        Path::to_path_buf,
    );

    let abs_candidate = normalize_candidate_path(&raw_candidate)?;
    let resolved = ResolvedPolicy::build(policy)?;
    resolved.reject_forbidden_path(&abs_candidate)?;

    let matched = match_allowed_root(&abs_candidate, &resolved.allowed_roots)?;
    let mut relative_tail = matched.tail;

    // Never write directly into shared world-writable `/tmp` or non-private temp root; use a
    // private per-UID `0700` subdirectory automatically.
    if relative_tail.is_empty() && matched.root.kind == RootKind::SharedTemp {
        relative_tail.push(OsString::from(private_adfontes_subdir_name(policy)));
    }

    let expected_path = join_normal_segments(&matched.root.canonical, &relative_tail);
    resolved.reject_forbidden_path(&expected_path)?;

    Ok(ValidatedStagingPlan {
        root: matched.root.clone(),
        shared_temp_roots: resolved.shared_temp_roots,
        relative_tail,
        expected_path,
        effective_uid: resolved.effective_uid,
    })
}

struct MatchedRoot<'a> {
    root: &'a AllowedRoot,
    tail: Vec<OsString>,
}

struct ResolvedPolicy {
    allowed_roots: Vec<AllowedRoot>,
    shared_temp_roots: Vec<PathBuf>,
    home_variants: Vec<Vec<String>>,
    forbidden_prefixes: Vec<ForbiddenPrefix>,
    effective_uid: u32,
}

impl ResolvedPolicy {
    fn build(policy: &StagingPolicy) -> Result<Self, AdfontesError> {
        let home_variants = policy
            .home_dir
            .as_deref()
            .map(collect_home_segment_variants)
            .unwrap_or_default();
        let forbidden_prefixes = build_forbidden_prefixes(&policy.forbidden_path_prefixes)?;

        let mut resolved = Self {
            allowed_roots: Vec::new(),
            shared_temp_roots: Vec::new(),
            home_variants,
            forbidden_prefixes,
            effective_uid: policy.effective_uid,
        };

        let norm_system_tmp = normalize_lexical_only(&policy.system_tmp_dir);
        let canon_system_tmp = fs::canonicalize(&policy.system_tmp_dir).ok();
        if let Some(ref canonical) = canon_system_tmp {
            resolved.shared_temp_roots.push(canonical.clone());
            resolved.allowed_roots.push(AllowedRoot {
                anchor: canonical.clone(),
                root_segments: Vec::new(),
                canonical: canonical.clone(),
                aliases: unique_aliases(canonical, &norm_system_tmp),
                kind: RootKind::SharedTemp,
            });
        }

        resolved.add_temp_dir_root(
            &policy.temp_dir,
            &norm_system_tmp,
            canon_system_tmp.as_deref(),
        )?;

        for extra in &policy.extra_allowed_roots {
            let root = resolved.validate_configured_root(
                extra,
                "ADFONTES_EXTRA_ALLOWED_ROOTS entry",
                RootKind::AllowedParent,
            )?;
            push_unique_root(&mut resolved.allowed_roots, root);
        }

        if let Some(ref configured) = policy.configured_staging_dir {
            let root = resolved.validate_configured_root(
                configured,
                ENV_STAGING_DIR,
                RootKind::PrivateStagingRoot,
            )?;
            push_unique_root(&mut resolved.allowed_roots, root);
        }

        Ok(resolved)
    }

    fn add_temp_dir_root(
        &mut self,
        temp_dir: &Path,
        norm_system_tmp: &Path,
        canon_system_tmp: Option<&Path>,
    ) -> Result<(), AdfontesError> {
        if !temp_dir.is_absolute() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "system temp root `{}` must be an absolute path",
                    temp_dir.display()
                ),
            });
        }
        let abs_temp = normalize_candidate_path(temp_dir)?;
        let allow_home_ancestor = |candidate: &Path| {
            paths_equal_policy(candidate, norm_system_tmp)
                || canon_system_tmp.is_some_and(|canon| paths_equal_policy(candidate, canon))
        };
        self.reject_overbroad_root(
            &abs_temp,
            LABEL_SYSTEM_TEMP_ROOT,
            allow_home_ancestor(&abs_temp),
        )?;
        self.reject_forbidden_path(&abs_temp)?;

        if let Ok(canonical_temp) = fs::canonicalize(&abs_temp) {
            self.reject_overbroad_root(
                &canonical_temp,
                LABEL_SYSTEM_TEMP_ROOT,
                allow_home_ancestor(&canonical_temp),
            )?;
            self.reject_forbidden_path(&canonical_temp)?;
            let kind = if is_temp_dir_shared(&canonical_temp, canon_system_tmp, self.effective_uid)
            {
                if !self.shared_temp_roots.contains(&canonical_temp) {
                    self.shared_temp_roots.push(canonical_temp.clone());
                }
                RootKind::SharedTemp
            } else {
                RootKind::AllowedParent
            };
            push_unique_root(
                &mut self.allowed_roots,
                AllowedRoot {
                    anchor: canonical_temp.clone(),
                    root_segments: Vec::new(),
                    aliases: unique_aliases(&canonical_temp, &abs_temp),
                    canonical: canonical_temp,
                    kind,
                },
            );
        }
        Ok(())
    }

    fn validate_configured_root(
        &self,
        configured: &Path,
        label: &str,
        kind: RootKind,
    ) -> Result<AllowedRoot, AdfontesError> {
        if !configured.is_absolute() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "{label} `{}` must be an absolute path",
                    configured.display()
                ),
            });
        }
        let abs_configured = normalize_candidate_path(configured)?;
        self.reject_overbroad_root(&abs_configured, LABEL_CONFIGURED_ROOT, false)?;
        self.reject_forbidden_path(&abs_configured)?;

        let resolved_prefix = resolve_existing_prefix_canonical(&abs_configured, label)?;
        self.reject_overbroad_root(&resolved_prefix.canonical, LABEL_CONFIGURED_ROOT, false)?;
        self.reject_forbidden_path(&resolved_prefix.canonical)?;

        Ok(AllowedRoot {
            anchor: resolved_prefix.anchor,
            root_segments: resolved_prefix.uncreated_segments,
            aliases: unique_aliases(&resolved_prefix.canonical, &abs_configured),
            canonical: resolved_prefix.canonical,
            kind,
        })
    }

    fn reject_overbroad_root(
        &self,
        path: &Path,
        label: &str,
        allow_home_ancestor: bool,
    ) -> Result<(), AdfontesError> {
        let candidate_segs = collect_normal_segments(path);
        if candidate_segs.is_empty() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!("{label} `{}` cannot be the filesystem root", path.display()),
            });
        }
        for home_segs in &self.home_variants {
            let is_home_exact = segments_equal_ignore_case(&candidate_segs, home_segs);
            let is_home_ancestor =
                !allow_home_ancestor && segments_start_with_ignore_case(home_segs, &candidate_segs);
            if is_home_exact || is_home_ancestor {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "{label} `{}` cannot be the home directory or an ancestor of it",
                        path.display()
                    ),
                });
            }
        }
        Ok(())
    }

    fn reject_forbidden_path(&self, path: &Path) -> Result<(), AdfontesError> {
        let normal_segments = collect_normal_segments(path);

        if path.is_absolute() {
            for prefix in &self.forbidden_prefixes {
                let matched = prefix.variants.iter().any(|prefix_segments| {
                    prefix_segments.is_empty()
                        || segments_start_with_ignore_case(&normal_segments, prefix_segments)
                });
                if matched {
                    return Err(AdfontesError::SafetyBlock {
                        reason: format!(
                            "staging inside forbidden path prefix `{}` is blocked",
                            prefix.raw.display()
                        ),
                    });
                }
            }
        }

        for segment in &normal_segments {
            if FORBIDDEN_PATH_SEGMENTS
                .iter()
                .any(|forbidden| segment.eq_ignore_ascii_case(forbidden))
            {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!("staging inside sensitive directory `{segment}` is forbidden"),
                });
            }
        }

        for base_segments in &self.home_variants {
            if segments_start_with_ignore_case(&normal_segments, base_segments) {
                let tail = normal_segments
                    .get(base_segments.len()..)
                    .unwrap_or_default();
                for forbidden_rel in FORBIDDEN_HOME_ROOTS {
                    if segments_start_with_ignore_case(tail, forbidden_rel) {
                        return Err(AdfontesError::SafetyBlock {
                            reason: format!(
                                "staging inside configuration root `~/{}` is forbidden",
                                forbidden_rel.join("/")
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
struct AllowedRoot {
    /// Verified canonical directory that already existed when policy was evaluated.
    anchor: PathBuf,
    /// Forward-order segments from `anchor` to `canonical`, walked one hop at a time with `O_NOFOLLOW`.
    root_segments: Vec<OsString>,
    canonical: PathBuf,
    aliases: Vec<PathBuf>,
    kind: RootKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootKind {
    /// Shared temp root (`/tmp` or shared `$TMPDIR`): never `fchmod`'d or UID-checked; direct
    /// staging automatically descends into `adfontes-<uid>` (`0700`).
    SharedTemp,
    /// Operator-allowed parent root (`ADFONTES_EXTRA_ALLOWED_ROOTS` or private `$TMPDIR`):
    /// verified for owner UID and sticky-bit safety without rewriting permissions.
    AllowedParent,
    /// Dedicated configured staging directory (`ADFONTES_STAGING_DIR`): owned by `effective_uid`
    /// and enforced `0700`.
    PrivateStagingRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalkMode {
    /// Validate every existing directory component without creating directories or `fchmod`ing.
    ValidateOnly,
    /// Require every directory component to exist (for opening a confined PDF).
    RequireExisting,
    /// Create missing components and enforce `0700` on private root and tail directories.
    CreateAndOpen,
}

struct ForbiddenPrefix {
    raw: PathBuf,
    variants: Vec<Vec<String>>,
}

fn build_forbidden_prefixes(
    raw_prefixes: &[PathBuf],
) -> Result<Vec<ForbiddenPrefix>, AdfontesError> {
    let mut built = Vec::with_capacity(raw_prefixes.len());
    for raw_prefix in raw_prefixes {
        if !raw_prefix.is_absolute() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "ADFONTES_FORBIDDEN_PATH_PREFIXES entry `{}` must be an absolute path",
                    raw_prefix.display()
                ),
            });
        }
        let norm_prefix = normalize_candidate_path(raw_prefix)?;
        let mut variants = vec![collect_normal_segments(&norm_prefix)];
        if let Some(canon_prefix) = canonicalize_existing_prefix_best_effort(&norm_prefix) {
            let canon_segs = collect_normal_segments(&canon_prefix);
            if !variants.contains(&canon_segs) {
                variants.push(canon_segs);
            }
        }
        built.push(ForbiddenPrefix {
            raw: raw_prefix.clone(),
            variants,
        });
    }
    Ok(built)
}

fn push_unique_root(roots: &mut Vec<AllowedRoot>, candidate: AllowedRoot) {
    if let Some(existing) = roots
        .iter_mut()
        .find(|root| root.canonical == candidate.canonical)
    {
        for alias in candidate.aliases {
            if !existing.aliases.contains(&alias) {
                existing.aliases.push(alias);
            }
        }
        existing.kind = match (existing.kind, candidate.kind) {
            (RootKind::SharedTemp, _) | (_, RootKind::SharedTemp) => RootKind::SharedTemp,
            (RootKind::PrivateStagingRoot, _) | (_, RootKind::PrivateStagingRoot) => {
                RootKind::PrivateStagingRoot
            }
            (RootKind::AllowedParent, RootKind::AllowedParent) => RootKind::AllowedParent,
        };
        return;
    }
    roots.push(candidate);
}

fn unique_aliases(canonical: &Path, secondary: &Path) -> Vec<PathBuf> {
    let mut aliases = vec![canonical.to_path_buf()];
    if canonical != secondary {
        aliases.push(secondary.to_path_buf());
    }
    aliases
}

fn match_allowed_root<'a>(
    abs_candidate: &Path,
    allowed_roots: &'a [AllowedRoot],
) -> Result<MatchedRoot<'a>, AdfontesError> {
    let mut best_match: Option<(&'a AllowedRoot, usize, Vec<OsString>)> = None;
    for root in allowed_roots {
        for alias in &root.aliases {
            if let Some(tail) = strip_allowed_alias_prefix(abs_candidate, alias) {
                let depth = alias.components().count();
                if best_match
                    .as_ref()
                    .is_none_or(|(_, best_depth, _)| depth > *best_depth)
                {
                    best_match = Some((root, depth, tail));
                }
            }
        }
    }
    best_match
        .map(|(root, _, tail)| MatchedRoot { root, tail })
        .ok_or_else(|| AdfontesError::SafetyBlock {
            reason: format!(
                "path `{}` is outside allowed temp, ADFONTES_EXTRA_ALLOWED_ROOTS, and ADFONTES_STAGING_DIR roots",
                abs_candidate.display()
            ),
        })
}

fn walk_confined_dir(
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

struct ResolvedCanonicalPrefix {
    anchor: PathBuf,
    uncreated_segments: Vec<OsString>,
    canonical: PathBuf,
}

fn resolve_existing_prefix_canonical(
    path: &Path,
    label: &str,
) -> Result<ResolvedCanonicalPrefix, AdfontesError> {
    let found = split_existing_prefix(path, label)?;
    let target = fs::metadata(&found.existing).map_err(|error| AdfontesError::SafetyBlock {
        reason: format!(
            "{label} ancestor `{}` is dangling or inaccessible: {error}",
            found.existing.display()
        ),
    })?;
    if !target.is_dir() {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "{label} ancestor `{}` exists and is not a directory",
                found.existing.display()
            ),
        });
    }
    let anchor = fs::canonicalize(&found.existing).map_err(|source| AdfontesError::Io {
        context: format!(
            "canonicalizing {label} ancestor `{}`",
            found.existing.display()
        ),
        source,
    })?;
    let canonical = join_normal_segments(&anchor, &found.missing_tail);
    Ok(ResolvedCanonicalPrefix {
        anchor,
        uncreated_segments: found.missing_tail,
        canonical,
    })
}

fn canonicalize_existing_prefix_best_effort(path: &Path) -> Option<PathBuf> {
    let found = split_existing_prefix(path, "forbidden path").ok()?;
    let anchor = fs::canonicalize(&found.existing).ok()?;
    Some(join_normal_segments(&anchor, &found.missing_tail))
}

struct ExistingPrefix {
    existing: PathBuf,
    missing_tail: Vec<OsString>,
}

fn split_existing_prefix(path: &Path, label: &str) -> Result<ExistingPrefix, AdfontesError> {
    let mut existing = path.to_path_buf();
    let mut missing_tail = Vec::new();
    loop {
        match fs::symlink_metadata(&existing) {
            Ok(_) => {
                missing_tail.reverse();
                return Ok(ExistingPrefix {
                    existing,
                    missing_tail,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name() else {
                    return Err(AdfontesError::SafetyBlock {
                        reason: format!("{label} `{}` has no existing ancestor", path.display()),
                    });
                };
                missing_tail.push(name.to_os_string());
                if !existing.pop() {
                    return Err(AdfontesError::SafetyBlock {
                        reason: format!("{label} `{}` has no existing root", path.display()),
                    });
                }
            }
            Err(error) => {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "cannot inspect {label} ancestor `{}`: {error}",
                        existing.display()
                    ),
                });
            }
        }
    }
}

fn collect_home_segment_variants(home: &Path) -> Vec<Vec<String>> {
    let mut variants = vec![collect_normal_segments(&normalize_lexical_only(home))];
    if let Ok(canonical) = fs::canonicalize(home) {
        let canon_segs = collect_normal_segments(&canonical);
        if !variants.contains(&canon_segs) {
            variants.push(canon_segs);
        }
    }
    variants
}

fn normalize_candidate_path(path: &Path) -> Result<PathBuf, AdfontesError> {
    let raw_path = path.as_os_str();
    if raw_path.is_empty() {
        return Err(AdfontesError::SafetyBlock {
            reason: "filesystem path must be non-empty".to_owned(),
        });
    }
    if raw_path.as_encoded_bytes().contains(&0)
        || path.to_string_lossy().chars().any(char::is_control)
    {
        return Err(AdfontesError::SafetyBlock {
            reason: "filesystem path must not contain NUL or control characters".to_owned(),
        });
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "path `{}` must not contain `..` parent traversal segments",
                path.display()
            ),
        });
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|source| AdfontesError::Io {
                context: "resolving current working directory".to_owned(),
                source,
            })?
            .join(path)
    };
    Ok(normalize_lexical_only(&abs))
}

fn paths_equal_policy(lhs: &Path, rhs: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        lhs.is_absolute() == rhs.is_absolute()
            && segments_equal_ignore_case(
                &collect_normal_segments(lhs),
                &collect_normal_segments(rhs),
            )
    }
    #[cfg(not(target_os = "macos"))]
    {
        lhs == rhs
    }
}

// `None` means `candidate` is outside `alias`, whereas `Some([])` means an exact match on `alias`.
fn strip_allowed_alias_prefix(candidate: &Path, alias: &Path) -> Option<Vec<OsString>> {
    #[cfg(not(target_os = "macos"))]
    {
        let remainder = candidate.strip_prefix(alias).ok()?;
        let mut tail = Vec::new();
        for component in remainder.components() {
            match component {
                Component::Normal(segment) => tail.push(segment.to_os_string()),
                Component::CurDir => {}
                _ => return None,
            }
        }
        Some(tail)
    }

    #[cfg(target_os = "macos")]
    {
        let candidate_parts: Vec<Component<'_>> = candidate
            .components()
            .filter(|comp| !matches!(comp, Component::CurDir))
            .collect();
        let alias_parts: Vec<Component<'_>> = alias
            .components()
            .filter(|comp| !matches!(comp, Component::CurDir))
            .collect();
        if candidate_parts.len() < alias_parts.len() {
            return None;
        }
        for (lhs, rhs) in candidate_parts.iter().zip(alias_parts.iter()) {
            if !components_equal_ignore_case(*lhs, *rhs) {
                return None;
            }
        }
        let mut tail = Vec::new();
        for component in candidate_parts.iter().skip(alias_parts.len()) {
            match component {
                Component::Normal(segment) => tail.push(segment.to_os_string()),
                _ => return None,
            }
        }
        Some(tail)
    }
}

#[cfg(target_os = "macos")]
fn components_equal_ignore_case(lhs: Component<'_>, rhs: Component<'_>) -> bool {
    match (lhs, rhs) {
        (Component::RootDir, Component::RootDir) | (Component::CurDir, Component::CurDir) => true,
        (Component::Normal(left), Component::Normal(right)) => left
            .as_encoded_bytes()
            .eq_ignore_ascii_case(right.as_encoded_bytes()),
        _ => false,
    }
}

fn segments_equal_ignore_case(lhs: &[String], rhs: &[String]) -> bool {
    lhs.len() == rhs.len() && segments_start_with_ignore_case(lhs, rhs)
}

fn segments_start_with_ignore_case<S: AsRef<str>>(segments: &[String], prefix: &[S]) -> bool {
    segments.len() >= prefix.len()
        && segments
            .iter()
            .zip(prefix.iter())
            .all(|(left, right)| left.eq_ignore_ascii_case(right.as_ref()))
}

fn collect_normal_segments(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(segment) => Some(segment.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

fn normalize_lexical_only(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        if !matches!(component, Component::CurDir) {
            out.push(component.as_os_str());
        }
    }
    out
}

fn is_temp_dir_shared(
    canonical_temp: &Path,
    canon_system_tmp: Option<&Path>,
    effective_uid: u32,
) -> bool {
    if canon_system_tmp.is_some_and(|sys| sys == canonical_temp) {
        return true;
    }
    fs::metadata(canonical_temp)
        .is_ok_and(|meta| meta.uid() != effective_uid || meta.mode() & MODE_GROUP_OTHER_MASK != 0)
}

fn join_normal_segments(base: &Path, segments: &[OsString]) -> PathBuf {
    let mut out = base.to_path_buf();
    for segment in segments {
        out.push(segment);
    }
    out
}

fn default_user_temp_subdir(policy: &StagingPolicy) -> PathBuf {
    policy.temp_dir.join(private_adfontes_subdir_name(policy))
}

fn private_adfontes_subdir_name(policy: &StagingPolicy) -> String {
    format!("{DEFAULT_STAGING_NAME}-{}", policy.effective_uid)
}

fn split_path_list(raw: Option<OsString>) -> Vec<PathBuf> {
    raw.map_or_default(|value| {
        std::env::split_paths(&value)
            .filter(|path| !path.as_os_str().is_empty())
            .collect()
    })
}

fn is_truthy_env(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Temporary staging directory wrapper for isolated unit and CLI tests.
#[cfg(test)]
pub struct TestSandbox {
    _dir: tempfile::TempDir,
    stage: PathBuf,
}

#[cfg(test)]
impl TestSandbox {
    /// Creates an isolated temporary sandbox directory for testing.
    ///
    /// # Panics
    ///
    /// Panics if the OS temporary directory or staging subdirectory cannot be created.
    #[must_use]
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("temporary test sandbox must be creatable");
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).expect("temporary test staging root must be creatable");
        fs::set_permissions(&stage, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .expect("temporary test staging root mode must be settable");
        Self { _dir: dir, stage }
    }

    /// Returns the filesystem path to the temporary sandbox root.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.stage
    }

    /// Constructs a [`StagingPolicy`] confined to this sandbox root.
    #[must_use]
    pub fn policy(&self) -> StagingPolicy {
        StagingPolicy::for_sandbox(self.path())
    }
}

#[cfg(test)]
impl Default for TestSandbox {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl StagingPolicy {
    pub(crate) fn for_sandbox(root: &Path) -> Self {
        Self {
            temp_dir: root.to_path_buf(),
            system_tmp_dir: PathBuf::from("/tmp"),
            home_dir: Some(root.with_file_name("home")),
            configured_staging_dir: None,
            extra_allowed_roots: Vec::new(),
            forbidden_path_prefixes: Vec::new(),
            disable_pdf_slice: false,
            effective_uid: rustix::process::geteuid().as_raw(),
        }
    }

    pub(crate) fn write_test_pdf(
        &self,
        dir: &Path,
        file_name: &str,
        page_texts: &[&str],
    ) -> Result<PathBuf, AdfontesError> {
        let staging_dir = resolve_confined_staging_dir(Some(dir), self)?;
        let bytes = crate::pdf::build_test_pdf(page_texts);
        staging_dir.write_file_atomic(file_name, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;

    use rstest::rstest;

    use super::*;
    use crate::pdf::build_test_pdf;

    struct SandboxHarness {
        sandbox: TestSandbox,
        policy: StagingPolicy,
    }

    impl SandboxHarness {
        fn new() -> Self {
            let sandbox = TestSandbox::new();
            let policy = sandbox.policy();
            Self { sandbox, policy }
        }

        fn path(&self) -> &Path {
            self.sandbox.path()
        }
    }

    fn test_policy(temp_root: &Path, home: &Path) -> StagingPolicy {
        StagingPolicy {
            temp_dir: temp_root.to_path_buf(),
            system_tmp_dir: PathBuf::from("/tmp"),
            home_dir: Some(home.to_path_buf()),
            configured_staging_dir: None,
            extra_allowed_roots: Vec::new(),
            forbidden_path_prefixes: Vec::new(),
            disable_pdf_slice: false,
            effective_uid: rustix::process::geteuid().as_raw(),
        }
    }

    fn assert_unix_mode(path: &Path, expected_mode: u32) {
        let mode = fs::metadata(path).unwrap().mode() & 0o777;
        assert_eq!(mode, expected_mode);
    }

    #[rstest]
    #[case("/mnt/workspace/src/user/repo")]
    #[case("//mnt/./workspace/src/user/repo")]
    #[case("/Volumes/workspace/src/user/repo")]
    #[case("/Volumes/WORKSPACE/src/user/repo")]
    #[case("/workspace_src/user/repo")]
    fn rejects_configured_forbidden_path_prefixes_case_insensitively(#[case] raw_path: &str) {
        let mut harness = SandboxHarness::new();
        harness.policy.forbidden_path_prefixes = vec![
            PathBuf::from("/mnt/workspace/src"),
            PathBuf::from("/Volumes/workspace/src"),
            PathBuf::from("/workspace_src"),
        ];
        assert!(matches!(
            resolve_confined_staging_dir(Some(Path::new(raw_path)), &harness.policy).unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[test]
    fn rejects_relative_forbidden_prefix_and_relative_extra_allowed_root_fail_closed() {
        let harness = SandboxHarness::new();
        let valid_dir = harness.path().join("ok");
        let mut bad_forbidden = harness.policy.clone();
        bad_forbidden.forbidden_path_prefixes = vec![PathBuf::from("relative/workspace")];
        let mut bad_extra = harness.policy;
        bad_extra.extra_allowed_roots = vec![PathBuf::from("relative/scratch")];

        let forbidden_error =
            resolve_confined_staging_dir(Some(&valid_dir), &bad_forbidden).unwrap_err();
        let extra_error = resolve_confined_staging_dir(Some(&valid_dir), &bad_extra).unwrap_err();

        assert!(matches!(forbidden_error, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(extra_error, AdfontesError::SafetyBlock { .. }));
    }

    #[rstest]
    #[case(".agents/skills")]
    #[case(".AGENTS/new")]
    #[case(".config/adfontes")]
    #[case(".local/bin")]
    #[case("repo/.git/hooks")]
    #[case("repo/.GIT/hooks")]
    #[case(".ssh")]
    #[case(".SSH")]
    fn rejects_config_and_sensitive_staging_paths(#[case] rel: &str) {
        let home = tempfile::tempdir().unwrap();
        let mut harness = SandboxHarness::new();
        harness.policy.home_dir = Some(home.path().to_path_buf());
        let forbidden = home.path().join(rel);
        harness.policy.configured_staging_dir = Some(forbidden.clone());
        assert!(matches!(
            resolve_confined_staging_dir(Some(&forbidden), &harness.policy).unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[test]
    fn rejects_overbroad_configured_staging_root_and_control_chars() {
        let home = tempfile::tempdir().unwrap();
        let harness = SandboxHarness::new();
        let mut policy_root = test_policy(harness.path(), home.path());
        policy_root.configured_staging_dir = Some(PathBuf::from("/"));
        let mut policy_home = test_policy(harness.path(), home.path());
        policy_home.configured_staging_dir = Some(home.path().to_path_buf());
        let newline_dir = harness.path().join("bad\ndir");

        let root_failure = resolve_confined_staging_dir(None, &policy_root).unwrap_err();
        let home_failure = resolve_confined_staging_dir(None, &policy_home).unwrap_err();
        let newline_failure =
            resolve_confined_staging_dir(Some(&newline_dir), &harness.policy).unwrap_err();

        assert!(matches!(root_failure, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(home_failure, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(newline_failure, AdfontesError::SafetyBlock { .. }));
    }

    #[rstest]
    #[case(|p: &mut StagingPolicy, _: &Path| p.temp_dir = PathBuf::from("/"))]
    #[case(|p: &mut StagingPolicy, _: &Path| p.temp_dir = PathBuf::from("relative/tmp"))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.temp_dir = root.join("../outside"))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.home_dir = Some(root.to_path_buf()))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.home_dir = Some(root.join("users/alice")))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.temp_dir = root.join(".ssh"))]
    fn resolved_policy_rejects_invalid_temp_dirs(#[case] configure: fn(&mut StagingPolicy, &Path)) {
        let harness = SandboxHarness::new();
        let mut policy = harness.policy.clone();
        configure(&mut policy, harness.path());
        assert!(matches!(
            ResolvedPolicy::build(&policy).err().unwrap(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[test]
    fn resolved_policy_allows_sandbox_sibling_and_system_tmp_containing_home() {
        let harness = SandboxHarness::new();
        let sys_tmp = tempfile::tempdir().unwrap();
        let mut system_tmp_containing_home = harness.policy.clone();
        system_tmp_containing_home.system_tmp_dir = sys_tmp.path().to_path_buf();
        system_tmp_containing_home.temp_dir = sys_tmp.path().to_path_buf();
        system_tmp_containing_home.home_dir = Some(sys_tmp.path().join("runner/home"));

        assert!(ResolvedPolicy::build(&harness.policy).is_ok());
        assert!(ResolvedPolicy::build(&system_tmp_containing_home).is_ok());
    }

    #[test]
    fn configured_staging_dir_matching_extra_root_enforces_0700_mode() {
        let mut harness = SandboxHarness::new();
        let shared_root = harness.path().join("shared-stage");
        fs::create_dir(&shared_root).unwrap();
        fs::set_permissions(&shared_root, fs::Permissions::from_mode(0o755)).unwrap();
        harness.policy.extra_allowed_roots = vec![shared_root.clone()];
        harness.policy.configured_staging_dir = Some(shared_root.clone());

        let resolved = resolve_confined_staging_dir(None, &harness.policy).unwrap();
        assert_eq!(resolved.path(), fs::canonicalize(&shared_root).unwrap());
        assert_unix_mode(resolved.path(), 0o700);
    }

    #[test]
    fn symlink_to_regular_file_is_rejected() {
        let mut harness = SandboxHarness::new();
        let target_file = harness.path().join("regular-file");
        fs::write(&target_file, b"not a dir").unwrap();
        let home_link = harness.path().join("home-link");
        symlink(&target_file, &home_link).unwrap();
        harness.policy.home_dir = Some(home_link.clone());

        let failure = validate_staging_dir_policy(Some(&home_link.join("child")), &harness.policy)
            .unwrap_err();
        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn allows_extra_allowed_root_scratch_and_enforces_unix_0700_permissions() {
        let home = tempfile::tempdir().unwrap();
        let mut harness = SandboxHarness::new();
        harness.policy.home_dir = Some(home.path().to_path_buf());
        let extra_root = home.path().join(".agent-data/scratch");
        let agent_scratch = extra_root.join("conv-1/lit");
        fs::create_dir_all(&extra_root).unwrap();
        fs::set_permissions(&extra_root, fs::Permissions::from_mode(0o755)).unwrap();
        harness.policy.extra_allowed_roots = vec![extra_root];

        let resolved = resolve_confined_staging_dir(Some(&agent_scratch), &harness.policy).unwrap();
        assert!(resolved.path().is_dir());
        assert_unix_mode(resolved.path(), 0o700);
    }

    #[test]
    fn rejects_home_ancestor_extra_root_and_parent_dir_forbidden_prefix() {
        let outer = tempfile::tempdir().unwrap();
        let home_dir = outer.path().join("users/alice");
        fs::create_dir_all(&home_dir).unwrap();
        let harness = SandboxHarness::new();
        let mut ancestor_policy = test_policy(harness.path(), &home_dir);
        ancestor_policy.extra_allowed_roots = vec![outer.path().join("users")];

        let mut dotdot_policy = test_policy(harness.path(), &home_dir);
        dotdot_policy.forbidden_path_prefixes = vec![PathBuf::from("/mnt/foo/../secret")];

        let ancestor_error =
            resolve_confined_staging_dir(Some(&home_dir.join("sub")), &ancestor_policy)
                .unwrap_err();
        let dotdot_error =
            resolve_confined_staging_dir(Some(&harness.path().join("ok")), &dotdot_policy)
                .unwrap_err();

        assert!(matches!(ancestor_error, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(dotdot_error, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn canonicalizes_symlinked_forbidden_prefix_and_extra_root_while_blocking_subroot_symlinks() {
        let mut harness = SandboxHarness::new();
        let real_root = harness.path().join("real");
        let real_sub = real_root.join("sub");
        let ssh_dir = real_root.join(".ssh");
        fs::create_dir_all(&real_sub).unwrap();
        fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(&ssh_dir).unwrap();
        let link_root = harness.path().join("link");
        let ssh_link = harness.path().join("ssh-link");
        let escape_link = real_sub.join("escape");
        symlink(&real_root, &link_root).unwrap();
        symlink(&ssh_dir, &ssh_link).unwrap();
        symlink(&real_root, &escape_link).unwrap();

        harness.policy.forbidden_path_prefixes = vec![link_root.join("future_blocked")];
        let mut extra_policy = harness.sandbox.policy();
        extra_policy.extra_allowed_roots = vec![link_root.join("sub")];
        let mut ssh_extra_policy = harness.sandbox.policy();
        ssh_extra_policy.extra_allowed_roots = vec![ssh_link];

        let forbidden_error =
            validate_staging_dir_policy(Some(&real_root.join("future_blocked/x")), &harness.policy)
                .unwrap_err();
        let staged =
            resolve_confined_staging_dir(Some(&real_sub.join("out")), &extra_policy).unwrap();
        let subroot_symlink_error =
            validate_staging_dir_policy(Some(&escape_link.join("out")), &extra_policy).unwrap_err();
        let ssh_error =
            validate_staging_dir_policy(Some(&harness.path().join("ok")), &ssh_extra_policy)
                .unwrap_err();

        assert!(matches!(forbidden_error, AdfontesError::SafetyBlock { .. }));
        assert_eq!(
            staged.path(),
            fs::canonicalize(&real_sub).unwrap().join("out")
        );
        assert!(matches!(
            subroot_symlink_error,
            AdfontesError::SafetyBlock { .. }
        ));
        assert!(matches!(ssh_error, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn rejects_live_dangling_symlinks_and_non_dir_ancestors() {
        let harness = SandboxHarness::new();
        let real_dir = harness.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = harness.path().join("link");
        symlink(&real_dir, &link_dir).unwrap();
        let dangling = harness.path().join("dangling");
        symlink(harness.path().join("missing-target"), &dangling).unwrap();
        let regular_file = harness.path().join("regular");
        fs::write(&regular_file, b"not a dir").unwrap();

        let leaf_link = resolve_confined_staging_dir(Some(&link_dir), &harness.policy).unwrap_err();
        let mid_link = resolve_confined_staging_dir(Some(&link_dir.join("child")), &harness.policy)
            .unwrap_err();
        let dangling_mid =
            resolve_confined_staging_dir(Some(&dangling.join("child")), &harness.policy)
                .unwrap_err();
        let file_ancestor =
            resolve_confined_staging_dir(Some(&regular_file.join("sub")), &harness.policy)
                .unwrap_err();

        assert!(matches!(leaf_link, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(mid_link, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(dangling_mid, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(file_ancestor, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn rejects_foreign_uid_intermediate_directory_before_creating_child() {
        let mut harness = SandboxHarness::new();
        let shared = harness.path().join("foreign_parent");
        fs::create_dir(&shared).unwrap();
        harness.policy.effective_uid = harness.policy.effective_uid.wrapping_add(1);

        let failure =
            resolve_confined_staging_dir(Some(&shared.join("sub")), &harness.policy).unwrap_err();

        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
        assert!(!shared.join("sub").exists());
    }

    #[test]
    fn read_bounded_confined_pdf_blocks_unconfined_and_symlink_inputs() {
        let mut harness = SandboxHarness::new();
        let outside_dir = tempfile::tempdir().unwrap();
        harness.policy.system_tmp_dir = harness.path().join("fake-sys-tmp");

        let outside_pdf = outside_dir.path().join("secret.pdf");
        fs::write(&outside_pdf, build_test_pdf(&["Secret"])).unwrap();
        let real_pdf = harness.path().join("paper.pdf");
        fs::write(&real_pdf, build_test_pdf(&["Page 1"])).unwrap();
        let link_pdf = harness.path().join("link.pdf");
        symlink(&real_pdf, &link_pdf).unwrap();

        let outside_failure = read_bounded_confined_pdf(&outside_pdf, &harness.policy)
            .err()
            .unwrap();
        let link_failure = read_bounded_confined_pdf(&link_pdf, &harness.policy)
            .err()
            .unwrap();

        assert!(matches!(outside_failure, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(link_failure, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn read_bounded_confined_pdf_rejects_fifo_without_blocking() {
        let harness = SandboxHarness::new();
        let fifo_path = harness.path().join("trap.pdf");
        let status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();

        let failure = read_bounded_confined_pdf(&fifo_path, &harness.policy)
            .err()
            .unwrap();

        assert!(status.success());
        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn validate_staging_dir_policy_rejects_existing_intermediate_symlink() {
        let harness = SandboxHarness::new();
        let target_dir = harness.path().join("real");
        let sub_dir = target_dir.join("nested");
        fs::create_dir_all(&sub_dir).unwrap();
        let link_dir = harness.path().join("link");
        symlink(&target_dir, &link_dir).unwrap();

        let failure = validate_staging_dir_policy(Some(&link_dir.join("nested")), &harness.policy)
            .unwrap_err();
        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn remove_file_if_present_deletes_regular_files_and_ignores_missing() {
        let harness = SandboxHarness::new();
        let target_dir = harness.path().join("cleanup");
        let confined = resolve_confined_staging_dir(Some(&target_dir), &harness.policy).unwrap();
        let regular = confined.path().join("stale.extracted.md");
        fs::write(&regular, b"old text").unwrap();

        assert!(
            confined
                .remove_file_if_present("absent.extracted.md")
                .is_ok()
        );
        assert!(
            confined
                .remove_file_if_present("stale.extracted.md")
                .is_ok()
        );
        assert!(!regular.exists());
    }

    #[test]
    fn remove_file_if_present_blocks_directories_and_symlinks() {
        let harness = SandboxHarness::new();
        let target_dir = harness.path().join("cleanup-non-regular");
        let confined = resolve_confined_staging_dir(Some(&target_dir), &harness.policy).unwrap();
        let regular = confined.path().join("target.md");
        let subdir = confined.path().join("subdir");
        let link = confined.path().join("link.extracted.md");
        fs::write(&regular, b"keep").unwrap();
        fs::create_dir(&subdir).unwrap();
        symlink(&regular, &link).unwrap();

        let dir_error = confined.remove_file_if_present("subdir").unwrap_err();
        let link_error = confined
            .remove_file_if_present("link.extracted.md")
            .unwrap_err();

        assert!(matches!(dir_error, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(link_error, AdfontesError::SafetyBlock { .. }));
        assert!(regular.exists());
    }

    #[test]
    fn configured_staging_dir_on_shared_tmp_preserves_tmp_mode_and_uses_private_subdir() {
        let harness = SandboxHarness::new();
        let fake_sys_tmp = harness.path().join("fake-sys-tmp");
        fs::create_dir(&fake_sys_tmp).unwrap();
        fs::set_permissions(&fake_sys_tmp, fs::Permissions::from_mode(0o1777)).unwrap();
        let mut policy = harness.policy;
        policy.system_tmp_dir = fake_sys_tmp.clone();
        policy.temp_dir = fake_sys_tmp.clone();
        policy.configured_staging_dir = Some(fake_sys_tmp.clone());

        let plan = validate_staging_dir_policy(None, &policy).unwrap();
        let confined = plan.materialize().unwrap();
        let expected_subdir = fs::canonicalize(&fake_sys_tmp)
            .unwrap()
            .join(format!("adfontes-{}", policy.effective_uid));
        let root_mode = fs::metadata(&fake_sys_tmp).unwrap().mode() & 0o7777;

        assert_eq!(confined.path(), expected_subdir);
        assert_eq!(root_mode, 0o1777);
        assert_unix_mode(confined.path(), 0o700);
    }

    #[test]
    fn configured_staging_dir_on_foreign_owned_shared_tmp_validates_pre_network() {
        let harness = SandboxHarness::new();
        let fake_sys_tmp = harness.path().join("foreign-sys-tmp");
        let separate_tmp = harness.path().join("user-tmp");
        fs::create_dir(&fake_sys_tmp).unwrap();
        fs::create_dir(&separate_tmp).unwrap();
        fs::set_permissions(&fake_sys_tmp, fs::Permissions::from_mode(0o1777)).unwrap();
        fs::set_permissions(&separate_tmp, fs::Permissions::from_mode(0o700)).unwrap();

        let mut policy = harness.policy;
        policy.system_tmp_dir = fake_sys_tmp.clone();
        policy.temp_dir = separate_tmp;
        policy.configured_staging_dir = Some(fake_sys_tmp.clone());
        policy.effective_uid = policy.effective_uid.wrapping_add(1);

        assert!(validate_staging_dir_policy(None, &policy).is_ok());
        assert_eq!(fs::metadata(&fake_sys_tmp).unwrap().mode() & 0o7777, 0o1777);
    }

    #[test]
    fn rejects_world_writable_private_staging_root_without_chmodding_sticky_dir() {
        let harness = SandboxHarness::new();
        let shared_var_tmp = harness.path().join("var-tmp");
        let open_extra = harness.path().join("open-extra");
        let open_sys_tmp = harness.path().join("open-sys-tmp");
        fs::create_dir(&shared_var_tmp).unwrap();
        fs::create_dir(&open_extra).unwrap();
        fs::create_dir(&open_sys_tmp).unwrap();
        fs::set_permissions(&shared_var_tmp, fs::Permissions::from_mode(0o1777)).unwrap();
        fs::set_permissions(&open_extra, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(&open_sys_tmp, fs::Permissions::from_mode(0o777)).unwrap();

        let mut var_tmp_policy = harness.policy.clone();
        var_tmp_policy.configured_staging_dir = Some(shared_var_tmp.clone());
        let mut extra_policy = harness.policy.clone();
        extra_policy.extra_allowed_roots = vec![open_extra.clone()];
        let mut missing_under_open_sys = harness.policy;
        missing_under_open_sys.system_tmp_dir = open_sys_tmp.clone();
        missing_under_open_sys.configured_staging_dir = Some(open_sys_tmp.join("new-stage"));

        let var_tmp_error = resolve_confined_staging_dir(None, &var_tmp_policy).unwrap_err();
        let extra_error =
            validate_staging_dir_policy(Some(&open_extra.join("run")), &extra_policy).unwrap_err();
        let ancestor_error =
            validate_staging_dir_policy(None, &missing_under_open_sys).unwrap_err();

        assert!(matches!(var_tmp_error, AdfontesError::SafetyBlock { .. }));
        assert_eq!(
            fs::metadata(&shared_var_tmp).unwrap().mode() & 0o7777,
            0o1777
        );
        assert!(matches!(extra_error, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(ancestor_error, AdfontesError::SafetyBlock { .. }));
    }

    #[rstest]
    #[case("")]
    #[case(".")]
    #[case("..")]
    #[case("sub/file.md")]
    #[case("bad\nname.md")]
    fn confined_dir_rejects_invalid_leaf_file_names(#[case] invalid_name: &str) {
        let harness = SandboxHarness::new();
        let target_dir = harness.path().join("leaf-check");
        let confined = resolve_confined_staging_dir(Some(&target_dir), &harness.policy).unwrap();

        let write_error = confined
            .write_file_atomic(invalid_name, b"data")
            .unwrap_err();
        let remove_error = confined.remove_file_if_present(invalid_name).unwrap_err();

        assert!(matches!(write_error, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(remove_error, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn rejects_relative_configured_staging_dir_fail_closed() {
        let mut harness = SandboxHarness::new();
        harness.policy.configured_staging_dir = Some(PathBuf::from("relative/stage"));

        let validate_error = validate_staging_dir_policy(None, &harness.policy).unwrap_err();
        let resolve_error = resolve_confined_staging_dir(None, &harness.policy).unwrap_err();

        assert!(matches!(validate_error, AdfontesError::SafetyBlock { .. }));
        assert!(matches!(resolve_error, AdfontesError::SafetyBlock { .. }));
    }

    #[test]
    fn rejects_world_writable_non_sticky_shared_temp() {
        let harness = SandboxHarness::new();
        let unsafe_tmp = harness.path().join("open-tmp");
        let sticky_tmp = harness.path().join("sticky-tmp");
        fs::create_dir(&unsafe_tmp).unwrap();
        fs::create_dir(&sticky_tmp).unwrap();
        fs::set_permissions(&unsafe_tmp, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(&sticky_tmp, fs::Permissions::from_mode(0o1777)).unwrap();

        let mut unsafe_policy = harness.policy.clone();
        unsafe_policy.temp_dir = unsafe_tmp;
        let mut sticky_policy = harness.policy;
        sticky_policy.temp_dir = sticky_tmp;

        let unsafe_error = validate_staging_dir_policy(None, &unsafe_policy).unwrap_err();
        let sticky_ok = validate_staging_dir_policy(None, &sticky_policy);

        assert!(matches!(unsafe_error, AdfontesError::SafetyBlock { .. }));
        assert!(sticky_ok.is_ok());
    }

    #[test]
    fn confined_dir_writes_and_removes_through_pinned_fd_after_directory_rename() {
        let harness = SandboxHarness::new();
        let original_dir = harness.path().join("pinned");
        let moved_dir = harness.path().join("moved");
        let decoy_dir = harness.path().join("decoy");
        fs::create_dir(&decoy_dir).unwrap();

        let confined = resolve_confined_staging_dir(Some(&original_dir), &harness.policy).unwrap();
        fs::rename(&original_dir, &moved_dir).unwrap();
        symlink(&decoy_dir, &original_dir).unwrap();

        confined
            .write_file_atomic("paper.md", b"pinned content")
            .unwrap();
        let written_in_moved = fs::read_to_string(moved_dir.join("paper.md")).unwrap();
        let leaked_to_decoy = decoy_dir.join("paper.md").exists();
        confined.remove_file_if_present("paper.md").unwrap();

        assert_eq!(written_in_moved, "pinned content");
        assert!(!leaked_to_decoy);
        assert!(!moved_dir.join("paper.md").exists());
    }

    #[test]
    fn materialize_blocks_intermediate_symlink_created_after_policy_validation() {
        let mut harness = SandboxHarness::new();
        let forbidden_root = harness.path().join("forbidden-target");
        let forbidden_leaf = forbidden_root.join("skills");
        fs::create_dir_all(&forbidden_leaf).unwrap();
        fs::set_permissions(&forbidden_leaf, fs::Permissions::from_mode(0o755)).unwrap();

        let uncreated_mid = harness.path().join("raced-mid");
        let staged_root = uncreated_mid.join("skills");
        harness.policy.configured_staging_dir = Some(staged_root);

        let plan = validate_staging_dir_policy(None, &harness.policy).unwrap();
        // Simulate a local TOCTOU race inserting an intermediate symlink before `materialize()`.
        symlink(&forbidden_root, &uncreated_mid).unwrap();

        let failure = plan.materialize().unwrap_err();
        let leaf_mode = fs::metadata(&forbidden_leaf).unwrap().mode() & 0o777;

        assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
        assert_eq!(leaf_mode, 0o755);
    }

    #[test]
    fn read_bounded_confined_pdf_reports_io_not_found_for_missing_parent_dir() {
        let harness = SandboxHarness::new();
        let missing_pdf = harness.path().join("nonexistent-dir").join("paper.pdf");

        let Err(failure) = read_bounded_confined_pdf(&missing_pdf, &harness.policy) else {
            panic!("expected I/O error for missing parent directory");
        };

        assert!(matches!(
            failure,
            AdfontesError::Io { ref source, .. } if source.kind() == io::ErrorKind::NotFound
        ));
    }
}
