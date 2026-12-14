//! Filesystem confinement policy resolution, allowed-root matching, and forbidden-path guards.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::model::AdfontesError;

pub(super) const MODE_GROUP_OTHER_MASK: u32 = 0o077;

const DEFAULT_STAGING_NAME: &str = "adfontes";
const ENV_STAGING_DIR: &str = "ADFONTES_STAGING_DIR";
const LABEL_SYSTEM_TEMP_ROOT: &str = "system temp root";
const LABEL_CONFIGURED_ROOT: &str = "configured staging root";
const FORBIDDEN_PATH_SEGMENTS: &[&str] = &[".git", ".jj", ".hg", ".ssh", ".gnupg", ".aws", ".kube"];
const FORBIDDEN_HOME_ROOTS: &[&[&str]] = &[&[".agents"], &[".config"], &[".local"]];

/// Boundary-parsed filesystem confinement policy.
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

        Self {
            temp_dir: std::env::temp_dir(),
            system_tmp_dir: PathBuf::from("/tmp"),
            home_dir,
            configured_staging_dir,
            extra_allowed_roots,
            forbidden_path_prefixes,
            effective_uid: rustix::process::geteuid().as_raw(),
        }
    }

    #[cfg(test)]
    pub(super) fn for_sandbox(root: &Path) -> Self {
        Self {
            temp_dir: root.to_path_buf(),
            system_tmp_dir: PathBuf::from("/tmp"),
            home_dir: Some(root.with_file_name("home")),
            configured_staging_dir: None,
            extra_allowed_roots: Vec::new(),
            forbidden_path_prefixes: Vec::new(),
            effective_uid: rustix::process::geteuid().as_raw(),
        }
    }
}

pub(super) struct MatchedRoot<'a> {
    pub(super) root: &'a AllowedRoot,
    pub(super) tail: Vec<OsString>,
}

pub(super) struct ResolvedPolicy {
    pub(super) allowed_roots: Vec<AllowedRoot>,
    pub(super) shared_temp_roots: Vec<PathBuf>,
    home_variants: Vec<Vec<String>>,
    forbidden_prefixes: Vec<ForbiddenPrefix>,
    pub(super) effective_uid: u32,
}

impl ResolvedPolicy {
    pub(super) fn build(policy: &StagingPolicy) -> Result<Self, AdfontesError> {
        let home_variants = policy
            .home_dir
            .as_deref()
            .map_or_default(collect_home_segment_variants);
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

    pub(super) fn reject_forbidden_path(&self, path: &Path) -> Result<(), AdfontesError> {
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
}

#[derive(Debug, Clone)]
pub(super) struct AllowedRoot {
    /// Verified canonical directory that already existed when policy was evaluated.
    pub(super) anchor: PathBuf,
    /// Forward-order segments from `anchor` to `canonical`, walked one hop at a time with `O_NOFOLLOW`.
    pub(super) root_segments: Vec<OsString>,
    pub(super) canonical: PathBuf,
    aliases: Vec<PathBuf>,
    pub(super) kind: RootKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RootKind {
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

pub(super) fn match_allowed_root<'a>(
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

pub(super) fn normalize_candidate_path(path: &Path) -> Result<PathBuf, AdfontesError> {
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

pub(super) fn join_normal_segments(base: &Path, segments: &[OsString]) -> PathBuf {
    let mut out = base.to_path_buf();
    for segment in segments {
        out.push(segment);
    }
    out
}

pub(super) fn default_user_temp_subdir(policy: &StagingPolicy) -> PathBuf {
    policy.temp_dir.join(private_adfontes_subdir_name(policy))
}

pub(super) fn private_adfontes_subdir_name(policy: &StagingPolicy) -> String {
    format!("{DEFAULT_STAGING_NAME}-{}", policy.effective_uid)
}

struct ForbiddenPrefix {
    raw: PathBuf,
    variants: Vec<Vec<String>>,
}

struct ResolvedCanonicalPrefix {
    anchor: PathBuf,
    uncreated_segments: Vec<OsString>,
    canonical: PathBuf,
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

fn split_path_list(raw: Option<OsString>) -> Vec<PathBuf> {
    raw.map_or_default(|value| {
        std::env::split_paths(&value)
            .filter(|path| !path.as_os_str().is_empty())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rstest::rstest;

    use super::*;

    fn create_private_stage_dir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, stage)
    }

    #[rstest]
    #[case(|p: &mut StagingPolicy, _: &Path| p.temp_dir = PathBuf::from("/"))]
    #[case(|p: &mut StagingPolicy, _: &Path| p.temp_dir = PathBuf::from("relative/tmp"))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.temp_dir = root.join("../outside"))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.home_dir = Some(root.to_path_buf()))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.home_dir = Some(root.join("users/alice")))]
    #[case(|p: &mut StagingPolicy, root: &Path| p.temp_dir = root.join(".ssh"))]
    fn resolved_policy_rejects_invalid_temp_dirs(#[case] configure: fn(&mut StagingPolicy, &Path)) {
        let (_dir, stage) = create_private_stage_dir();
        let mut policy = StagingPolicy::for_sandbox(&stage);
        configure(&mut policy, &stage);
        assert!(matches!(
            ResolvedPolicy::build(&policy).err().unwrap(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[test]
    fn resolved_policy_allows_sandbox_sibling_and_system_tmp_containing_home() {
        let (_dir, stage) = create_private_stage_dir();
        let base_policy = StagingPolicy::for_sandbox(&stage);
        let sys_tmp = tempfile::tempdir().unwrap();
        let mut system_tmp_containing_home = base_policy.clone();
        system_tmp_containing_home.system_tmp_dir = sys_tmp.path().to_path_buf();
        system_tmp_containing_home.temp_dir = sys_tmp.path().to_path_buf();
        system_tmp_containing_home.home_dir = Some(sys_tmp.path().join("runner/home"));

        assert!(ResolvedPolicy::build(&base_policy).is_ok());
        assert!(ResolvedPolicy::build(&system_tmp_containing_home).is_ok());
    }
}
