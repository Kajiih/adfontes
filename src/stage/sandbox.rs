//! Confined filesystem staging policy, symlink/junction guards, and atomic file writes.

#[cfg(not(any(unix, windows)))]
compile_error!("adfontes supports Unix/POSIX and Windows platforms only");

mod confined;
mod policy;
#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub(super) use self::confined::{ConfinedDir, ConfinedPdfBytes};
use self::confined::{ConfinedPdfTarget, WalkMode, read_confined_pdf, walk_confined_dir};
use self::policy::{
    AllowedRoot, PlatformConfinement, ResolvedPolicy, default_user_temp_subdir,
    direct_staging_subdir, join_normal_segments, match_allowed_root, normalize_candidate_path,
};
pub use self::policy::{
    ENV_EXTRA_ALLOWED_ROOTS, ENV_FORBIDDEN_PATH_PREFIXES, ENV_STAGING_DIR, StagingPolicy,
};
use crate::model::AdfontesError;

/// Pre-validated confined staging directory plan ready to materialize into a [`ConfinedDir`].
#[derive(Debug, Clone)]
pub struct ValidatedStagingPlan {
    root: AllowedRoot,
    platform: PlatformConfinement,
    relative_tail: Vec<OsString>,
    expected_path: PathBuf,
}

impl ValidatedStagingPlan {
    /// Creates any missing directories below the matched allowed root (enforcing `0700`
    /// permissions and UID ownership on Unix), returning a [`ConfinedDir`] handle.
    pub(super) fn materialize(&self) -> Result<ConfinedDir, AdfontesError> {
        let maybe_dir = walk_confined_dir(
            &self.root,
            &self.platform,
            &self.relative_tail,
            &self.expected_path,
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
/// traverses an existing symlink, junction, or non-directory, or contains control characters or
/// `..` traversal segments.
pub fn validate_staging_dir_policy(
    requested: Option<&Path>,
    policy: &StagingPolicy,
) -> Result<ValidatedStagingPlan, AdfontesError> {
    let plan = plan_confined_staging_dir(requested, policy)?;
    let _ = walk_confined_dir(
        &plan.root,
        &plan.platform,
        &plan.relative_tail,
        &plan.expected_path,
        WalkMode::ValidateOnly,
    )?;
    Ok(plan)
}

/// Temporary staging directory wrapper for isolated unit and application tests.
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
        std::fs::create_dir(&stage).expect("temporary test staging root must be creatable");
        #[cfg(unix)]
        std::fs::set_permissions(&stage, std::os::unix::fs::PermissionsExt::from_mode(0o700))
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

    /// Writes a synthetic single-font PDF with `page_texts` inside `dir` under sandbox confinement.
    ///
    /// # Errors
    ///
    /// Returns [`AdfontesError`] if `dir` fails confinement or file creation fails.
    pub fn write_test_pdf(
        &self,
        dir: &Path,
        file_name: &str,
        page_texts: &[&str],
    ) -> Result<PathBuf, AdfontesError> {
        let policy = self.policy();
        let staging_dir = resolve_confined_staging_dir(Some(dir), &policy)?;
        let bytes = crate::pdf::build_test_pdf(page_texts);
        staging_dir.write_file_atomic(file_name, &bytes)
    }
}

#[cfg(test)]
impl Default for TestSandbox {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates and creates (if needed) a confined staging directory (enforcing `0700` Unix
/// permissions and UID ownership on Unix), returning a [`ConfinedDir`] handle for confined file
/// operations.
pub(super) fn resolve_confined_staging_dir(
    requested: Option<&Path>,
    policy: &StagingPolicy,
) -> Result<ConfinedDir, AdfontesError> {
    plan_confined_staging_dir(requested, policy)?.materialize()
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

    read_confined_pdf(ConfinedPdfTarget {
        root: matched.root,
        platform: &resolved.platform,
        parent_dirs,
        parent_path: &parent_path,
        file_name: file_name.as_os_str(),
        canonical_pdf,
    })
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

    // On Unix, never write directly into shared world-writable `/tmp` or a non-private temp root;
    // descend into a private per-UID `0700` subdirectory automatically.
    if relative_tail.is_empty()
        && let Some(subdir) = direct_staging_subdir(matched.root, policy)
    {
        relative_tail.push(subdir);
    }

    let expected_path = join_normal_segments(&matched.root.canonical, &relative_tail);
    resolved.reject_forbidden_path(&expected_path)?;

    Ok(ValidatedStagingPlan {
        root: matched.root.clone(),
        platform: resolved.platform,
        relative_tail,
        expected_path,
    })
}
