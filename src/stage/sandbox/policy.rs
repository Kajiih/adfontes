//! Filesystem confinement policy resolution, allowed-root matching, and forbidden-path guards.

use std::ffi::OsString;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(any(windows, test))]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};

use crate::model::AdfontesError;

#[cfg(unix)]
pub(super) const MODE_GROUP_OTHER_MASK: u32 = 0o077;

const DEFAULT_STAGING_NAME: &str = "adfontes";
/// Environment variable overriding the default staging directory (absolute path).
pub const ENV_STAGING_DIR: &str = "ADFONTES_STAGING_DIR";
/// Environment variable listing additional allowed staging roots (OS path list).
pub const ENV_EXTRA_ALLOWED_ROOTS: &str = "ADFONTES_EXTRA_ALLOWED_ROOTS";
/// Environment variable listing additional path prefixes blocked from staging (OS path list).
pub const ENV_FORBIDDEN_PATH_PREFIXES: &str = "ADFONTES_FORBIDDEN_PATH_PREFIXES";
const LABEL_SYSTEM_TEMP_ROOT: &str = "system temp root";
const LABEL_CONFIGURED_ROOT: &str = "configured staging root";
const FORBIDDEN_PATH_SEGMENTS: &[&str] = &[".git", ".jj", ".hg", ".ssh", ".gnupg", ".aws", ".kube"];
#[cfg(unix)]
const FORBIDDEN_HOME_ROOTS: &[&[&str]] = &[&[".agents"], &[".config"], &[".local"]];
#[cfg(windows)]
const FORBIDDEN_HOME_ROOTS: &[&[&str]] = &[
    &[".agents"],
    &[".config"],
    &[".local"],
    &["AppData", "Roaming"],
];

/// Boundary-parsed filesystem confinement policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingPolicy {
    /// Process temp directory (`std::env::temp_dir()`).
    pub temp_dir: PathBuf,
    /// Conventional Unix `/tmp` root (resolves to `/private/tmp` on macOS).
    #[cfg(unix)]
    pub system_tmp_dir: PathBuf,
    /// User home directory (`HOME` on Unix; `USERPROFILE` or absolute `HOME` on Windows), when
    /// available.
    pub home_dir: Option<PathBuf>,
    /// Optional operator-configured default staging root (`ADFONTES_STAGING_DIR`).
    pub configured_staging_dir: Option<PathBuf>,
    /// Additional operator-configured allowed staging roots (`ADFONTES_EXTRA_ALLOWED_ROOTS`).
    pub extra_allowed_roots: Vec<PathBuf>,
    /// Additional operator-configured absolute forbidden path prefixes
    /// (`ADFONTES_FORBIDDEN_PATH_PREFIXES`).
    pub forbidden_path_prefixes: Vec<PathBuf>,
    /// Effective Unix UID verified against existing staging directories.
    #[cfg(unix)]
    pub effective_uid: u32,
}

impl StagingPolicy {
    /// Constructs a [`StagingPolicy`] by reading environment variables once at startup.
    #[must_use]
    pub fn from_env() -> Self {
        #[cfg(unix)]
        let home_dir = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        #[cfg(windows)]
        let home_dir = std::env::var_os("USERPROFILE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
                    .filter(|path| path.is_absolute())
            });
        let configured_staging_dir = std::env::var_os(ENV_STAGING_DIR)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let extra_allowed_roots = split_path_list(std::env::var_os(ENV_EXTRA_ALLOWED_ROOTS));
        let forbidden_path_prefixes =
            split_path_list(std::env::var_os(ENV_FORBIDDEN_PATH_PREFIXES));

        Self {
            temp_dir: std::env::temp_dir(),
            #[cfg(unix)]
            system_tmp_dir: PathBuf::from("/tmp"),
            home_dir,
            configured_staging_dir,
            extra_allowed_roots,
            forbidden_path_prefixes,
            #[cfg(unix)]
            effective_uid: rustix::process::geteuid().as_raw(),
        }
    }

    #[cfg(test)]
    pub(super) fn for_sandbox(root: &Path) -> Self {
        Self {
            temp_dir: root.to_path_buf(),
            #[cfg(unix)]
            system_tmp_dir: PathBuf::from("/tmp"),
            home_dir: Some(root.with_file_name("home")),
            configured_staging_dir: None,
            extra_allowed_roots: Vec::new(),
            forbidden_path_prefixes: Vec::new(),
            #[cfg(unix)]
            effective_uid: rustix::process::geteuid().as_raw(),
        }
    }
}

/// Platform-specific confinement state passed opaquely from policy resolution to the filesystem
/// backend.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(super) struct PlatformConfinement {
    pub(super) shared_temp_roots: Vec<PathBuf>,
    pub(super) effective_uid: u32,
}

/// Zero-sized non-`Copy` platform confinement token on Windows.
#[cfg(windows)]
#[derive(Debug, Clone)]
pub(super) struct PlatformConfinement;

pub(super) struct MatchedRoot<'a> {
    pub(super) root: &'a AllowedRoot,
    pub(super) tail: Vec<OsString>,
}

pub(super) struct ResolvedPolicy {
    pub(super) allowed_roots: Vec<AllowedRoot>,
    pub(super) platform: PlatformConfinement,
    home_variants: Vec<PathKey>,
    forbidden_prefixes: Vec<ForbiddenPrefix>,
}

impl ResolvedPolicy {
    pub(super) fn build(policy: &StagingPolicy) -> Result<Self, AdfontesError> {
        let home_variants = policy
            .home_dir
            .as_deref()
            .map_or_default(collect_home_variants);
        let forbidden_prefixes = build_forbidden_prefixes(&policy.forbidden_path_prefixes)?;

        let mut resolved = Self {
            allowed_roots: Vec::new(),
            #[cfg(unix)]
            platform: PlatformConfinement {
                shared_temp_roots: Vec::new(),
                effective_uid: policy.effective_uid,
            },
            #[cfg(windows)]
            platform: PlatformConfinement,
            home_variants,
            forbidden_prefixes,
        };

        resolved.register_temp_roots(policy)?;

        for extra in &policy.extra_allowed_roots {
            let root = resolved.validate_configured_root(
                extra,
                "ADFONTES_EXTRA_ALLOWED_ROOTS entry",
                #[cfg(unix)]
                RootKind::AllowedParent,
            )?;
            push_unique_root(&mut resolved.allowed_roots, root);
        }

        if let Some(ref configured) = policy.configured_staging_dir {
            let root = resolved.validate_configured_root(
                configured,
                ENV_STAGING_DIR,
                #[cfg(unix)]
                RootKind::PrivateStagingRoot,
            )?;
            push_unique_root(&mut resolved.allowed_roots, root);
        }

        Ok(resolved)
    }

    pub(super) fn reject_forbidden_path(&self, path: &Path) -> Result<(), AdfontesError> {
        let key = require_absolute_path_key(path, "staging path")?;

        for prefix in &self.forbidden_prefixes {
            if prefix
                .variants
                .iter()
                .any(|prefix_key| key.starts_with_ignore_case(prefix_key))
            {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "staging inside forbidden path prefix `{}` is blocked",
                        prefix.raw.display()
                    ),
                });
            }
        }

        for segment in &key.segments {
            if FORBIDDEN_PATH_SEGMENTS
                .iter()
                .any(|forbidden| segment.eq_ignore_ascii_case(forbidden))
            {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!("staging inside sensitive directory `{segment}` is forbidden"),
                });
            }
        }

        for base_key in &self.home_variants {
            if let Some(tail) = key.tail_after_ignore_case(base_key) {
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

    #[cfg(unix)]
    fn register_temp_roots(&mut self, policy: &StagingPolicy) -> Result<(), AdfontesError> {
        let norm_system_tmp = normalize_lexical_only(&policy.system_tmp_dir);
        let canon_system_tmp = canonicalize_path(&policy.system_tmp_dir).ok();
        if let Some(ref canonical) = canon_system_tmp {
            self.platform.shared_temp_roots.push(canonical.clone());
            self.allowed_roots.push(AllowedRoot {
                anchor: canonical.clone(),
                root_segments: Vec::new(),
                canonical: canonical.clone(),
                aliases: unique_aliases(canonical, &norm_system_tmp),
                kind: RootKind::SharedTemp,
            });
        }

        let temp_dir = &policy.temp_dir;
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
            paths_equal_policy(candidate, &norm_system_tmp)
                || canon_system_tmp
                    .as_deref()
                    .is_some_and(|canon| paths_equal_policy(candidate, canon))
        };
        self.reject_overbroad_root(
            &abs_temp,
            LABEL_SYSTEM_TEMP_ROOT,
            allow_home_ancestor(&abs_temp),
        )?;
        self.reject_forbidden_path(&abs_temp)?;

        if let Ok(canonical_temp) = canonicalize_path(&abs_temp) {
            self.reject_overbroad_root(
                &canonical_temp,
                LABEL_SYSTEM_TEMP_ROOT,
                allow_home_ancestor(&canonical_temp),
            )?;
            self.reject_forbidden_path(&canonical_temp)?;
            let kind = if is_temp_dir_shared(
                &canonical_temp,
                canon_system_tmp.as_deref(),
                self.platform.effective_uid,
            ) {
                if !self.platform.shared_temp_roots.contains(&canonical_temp) {
                    self.platform.shared_temp_roots.push(canonical_temp.clone());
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

    #[cfg(windows)]
    fn register_temp_roots(&mut self, policy: &StagingPolicy) -> Result<(), AdfontesError> {
        let temp_dir = &policy.temp_dir;
        if !temp_dir.is_absolute() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!(
                    "system temp root `{}` must be an absolute path",
                    temp_dir.display()
                ),
            });
        }
        let abs_temp = normalize_candidate_path(temp_dir)?;
        self.reject_overbroad_root(&abs_temp, LABEL_SYSTEM_TEMP_ROOT, false)?;
        self.reject_forbidden_path(&abs_temp)?;

        if let Ok(canonical_temp) = canonicalize_path(&abs_temp) {
            self.reject_overbroad_root(&canonical_temp, LABEL_SYSTEM_TEMP_ROOT, false)?;
            self.reject_forbidden_path(&canonical_temp)?;
            push_unique_root(
                &mut self.allowed_roots,
                AllowedRoot {
                    anchor: canonical_temp.clone(),
                    root_segments: Vec::new(),
                    aliases: unique_aliases(&canonical_temp, &abs_temp),
                    canonical: canonical_temp,
                },
            );
        }
        Ok(())
    }

    fn validate_configured_root(
        &self,
        configured: &Path,
        label: &str,
        #[cfg(unix)] kind: RootKind,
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
            #[cfg(unix)]
            kind,
        })
    }

    fn reject_overbroad_root(
        &self,
        path: &Path,
        label: &str,
        allow_home_ancestor: bool,
    ) -> Result<(), AdfontesError> {
        let candidate_key = require_absolute_path_key(path, label)?;
        if candidate_key.is_root() {
            return Err(AdfontesError::SafetyBlock {
                reason: format!("{label} `{}` cannot be the filesystem root", path.display()),
            });
        }
        for home_key in &self.home_variants {
            let is_home_exact = candidate_key.equals_ignore_case(home_key);
            let is_home_ancestor =
                !allow_home_ancestor && home_key.starts_with_ignore_case(&candidate_key);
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
    /// Forward-order segments from `anchor` to `canonical`, walked one hop at a time.
    pub(super) root_segments: Vec<OsString>,
    pub(super) canonical: PathBuf,
    aliases: Vec<PathBuf>,
    #[cfg(unix)]
    pub(super) kind: RootKind,
}

#[cfg(unix)]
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

/// Canonicalizes `path`, simplifying Windows verbatim `\\?\` prefixes via `dunce` whenever safe.
pub(super) fn canonicalize_path(path: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    {
        fs::canonicalize(path)
    }
    #[cfg(windows)]
    {
        dunce::canonicalize(path)
    }
}

/// Returns an automatic private subdirectory name when staging directly into a shared Unix temp
/// root; returns `None` on Windows (where `%TEMP%` is per-user).
#[cfg(unix)]
pub(super) fn direct_staging_subdir(
    root: &AllowedRoot,
    policy: &StagingPolicy,
) -> Option<OsString> {
    (root.kind == RootKind::SharedTemp)
        .then(|| OsString::from(private_adfontes_subdir_name(policy)))
}

/// Returns `None` on Windows because `%TEMP%` is already per-user.
#[cfg(windows)]
pub(super) const fn direct_staging_subdir(
    _root: &AllowedRoot,
    _policy: &StagingPolicy,
) -> Option<OsString> {
    None
}

pub(super) fn match_allowed_root<'a>(
    abs_candidate: &Path,
    allowed_roots: &'a [AllowedRoot],
) -> Result<MatchedRoot<'a>, AdfontesError> {
    let matched = find_best_root_match(abs_candidate, allowed_roots);

    #[cfg(windows)]
    let matched = match matched {
        Some(found) => Some(found),
        None if has_matching_win_prefix(abs_candidate, allowed_roots) => {
            canonicalize_safe_windows_prefix(abs_candidate)
                .and_then(|resolved| find_best_root_match(&resolved, allowed_roots))
        }
        None => None,
    };

    let Some(matched) = matched else {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "path `{}` is outside allowed temp, ADFONTES_EXTRA_ALLOWED_ROOTS, and ADFONTES_STAGING_DIR roots",
                abs_candidate.display()
            ),
        });
    };

    #[cfg(windows)]
    let matched = if matched.root.root_segments.is_empty() && !matched.tail.is_empty() {
        let tail = canonicalize_windows_matched_tail(matched.root, &matched.tail)?;
        MatchedRoot {
            root: matched.root,
            tail,
        }
    } else {
        matched
    };

    Ok(matched)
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

    #[cfg(windows)]
    if !path.is_absolute()
        && path
            .components()
            .any(|component| matches!(component, Component::Prefix(_) | Component::RootDir))
    {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "path `{}` must not use drive-relative or root-relative Windows syntax",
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
    let normalized = normalize_lexical_only(&abs);

    #[cfg(windows)]
    validate_windows_normalized_path(&normalized)?;

    Ok(normalized)
}

pub(super) fn join_normal_segments(base: &Path, segments: &[OsString]) -> PathBuf {
    let mut out = base.to_path_buf();
    for segment in segments {
        out.push(segment);
    }
    out
}

pub(super) fn default_user_temp_subdir(policy: &StagingPolicy) -> PathBuf {
    #[cfg(unix)]
    {
        policy.temp_dir.join(private_adfontes_subdir_name(policy))
    }
    #[cfg(windows)]
    {
        policy.temp_dir.join(DEFAULT_STAGING_NAME)
    }
}

#[cfg(any(windows, test))]
pub(super) fn validate_windows_segment(
    segment: &str,
    context_label: &str,
) -> Result<(), AdfontesError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains('/')
        || segment.contains('\\')
        || segment.contains(':')
        || segment.chars().any(char::is_control)
        || segment.ends_with('.')
        || segment.ends_with(' ')
        || is_windows_reserved_device_name(segment)
    {
        return Err(AdfontesError::SafetyBlock {
            reason: format!("{context_label} `{segment}` is not a valid Windows path segment"),
        });
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn path_keys_equal(left: &Path, right: &Path) -> bool {
    PathKey::from_absolute(left)
        .zip(PathKey::from_absolute(right))
        .is_some_and(|(left_key, right_key)| left_key.equals_ignore_case(&right_key))
}

#[cfg(unix)]
fn private_adfontes_subdir_name(policy: &StagingPolicy) -> String {
    format!("{DEFAULT_STAGING_NAME}-{}", policy.effective_uid)
}

struct ForbiddenPrefix {
    raw: PathBuf,
    variants: Vec<PathKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathKey {
    #[cfg(windows)]
    prefix: WinPrefix,
    segments: Vec<String>,
}

impl PathKey {
    fn from_absolute(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            path.is_absolute().then(|| Self {
                segments: collect_normal_segments(path),
            })
        }
        #[cfg(windows)]
        {
            if !path.is_absolute() {
                return None;
            }
            let mut components = path.components();
            let Some(Component::Prefix(prefix_component)) = components.next() else {
                return None;
            };
            if !matches!(components.next(), Some(Component::RootDir)) {
                return None;
            }
            let prefix = WinPrefix::from_component(prefix_component.kind())?;
            Some(Self {
                prefix,
                segments: collect_normal_segments(path),
            })
        }
    }

    const fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    fn equals_ignore_case(&self, other: &Self) -> bool {
        #[cfg(windows)]
        if self.prefix != other.prefix {
            return false;
        }
        segments_equal_ignore_case(&self.segments, &other.segments)
    }

    // `None` means `self` does not lie under `base`, whereas `Some(&[])` means an exact match.
    fn tail_after_ignore_case(&self, base: &Self) -> Option<&[String]> {
        self.starts_with_ignore_case(base)
            .then(|| self.segments.get(base.segments.len()..).unwrap_or_default())
    }

    fn starts_with_ignore_case(&self, prefix: &Self) -> bool {
        #[cfg(windows)]
        if self.prefix != prefix.prefix {
            return false;
        }
        segments_start_with_ignore_case(&self.segments, &prefix.segments)
    }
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
        let norm_key =
            require_absolute_path_key(&norm_prefix, "ADFONTES_FORBIDDEN_PATH_PREFIXES entry")?;
        let mut variants = vec![norm_key];
        if let Some(canon_prefix) = canonicalize_existing_prefix_best_effort(&norm_prefix)
            && let Some(canon_key) = PathKey::from_absolute(&canon_prefix)
            && !variants.contains(&canon_key)
        {
            variants.push(canon_key);
        }
        built.push(ForbiddenPrefix {
            raw: raw_prefix.clone(),
            variants,
        });
    }
    Ok(built)
}

fn require_absolute_path_key(path: &Path, label: &str) -> Result<PathKey, AdfontesError> {
    PathKey::from_absolute(path).ok_or_else(|| AdfontesError::SafetyBlock {
        reason: format!(
            "{label} `{}` must be a supported absolute filesystem path",
            path.display()
        ),
    })
}

fn push_unique_root(roots: &mut Vec<AllowedRoot>, candidate: AllowedRoot) {
    if let Some(existing) = roots
        .iter_mut()
        .find(|root| paths_equal_policy(&root.canonical, &candidate.canonical))
    {
        for alias in candidate.aliases {
            if !existing
                .aliases
                .iter()
                .any(|known| paths_equal_policy(known, &alias))
            {
                existing.aliases.push(alias);
            }
        }
        #[cfg(unix)]
        {
            existing.kind = match (existing.kind, candidate.kind) {
                (RootKind::SharedTemp, _) | (_, RootKind::SharedTemp) => RootKind::SharedTemp,
                (RootKind::PrivateStagingRoot, _) | (_, RootKind::PrivateStagingRoot) => {
                    RootKind::PrivateStagingRoot
                }
                (RootKind::AllowedParent, RootKind::AllowedParent) => RootKind::AllowedParent,
            };
        }
        return;
    }
    roots.push(candidate);
}

fn unique_aliases(canonical: &Path, secondary: &Path) -> Vec<PathBuf> {
    let mut aliases = vec![canonical.to_path_buf()];
    if !paths_equal_policy(canonical, secondary) {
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
    let anchor = canonicalize_path(&found.existing).map_err(|source| AdfontesError::Io {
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

fn collect_home_variants(home: &Path) -> Vec<PathKey> {
    let mut variants = Vec::new();
    let lexical = normalize_lexical_only(home);
    if let Some(lexical_key) = PathKey::from_absolute(&lexical) {
        variants.push(lexical_key);
    }
    if let Some(canonical) = canonicalize_existing_prefix_best_effort(&lexical)
        && let Some(canon_key) = PathKey::from_absolute(&canonical)
        && !variants.contains(&canon_key)
    {
        variants.push(canon_key);
    }
    variants
}

fn canonicalize_existing_prefix_best_effort(path: &Path) -> Option<PathBuf> {
    let found = split_existing_prefix(path, "forbidden path").ok()?;
    let anchor = canonicalize_path(&found.existing).ok()?;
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

fn find_best_root_match<'a>(
    abs_candidate: &Path,
    allowed_roots: &'a [AllowedRoot],
) -> Option<MatchedRoot<'a>> {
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
    best_match.map(|(root, _, tail)| MatchedRoot { root, tail })
}

#[cfg(windows)]
fn has_matching_win_prefix(abs_candidate: &Path, allowed_roots: &[AllowedRoot]) -> bool {
    let Some(candidate_prefix) = extract_win_prefix(abs_candidate) else {
        return false;
    };
    allowed_roots.iter().any(|root| {
        root.aliases
            .iter()
            .any(|alias| extract_win_prefix(alias).as_ref() == Some(&candidate_prefix))
    })
}

#[cfg(windows)]
fn canonicalize_safe_windows_prefix(abs_candidate: &Path) -> Option<PathBuf> {
    let components: Vec<Component<'_>> = abs_candidate.components().collect();
    if components.len() < 2 {
        return None;
    }
    let mut current = PathBuf::new();
    current.push(components[0].as_os_str());
    current.push(components[1].as_os_str());
    let mut consumed = 2usize;

    for (index, component) in components.iter().enumerate().skip(2) {
        let Component::Normal(segment) = component else {
            break;
        };
        let next = current.join(segment);
        let Ok(meta) = fs::symlink_metadata(&next) else {
            break;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            break;
        }
        current = next;
        consumed = index + 1;
    }
    if consumed <= 2 {
        return None;
    }

    let mut canonical = canonicalize_path(&current).ok()?;
    for component in &components[consumed..] {
        canonical.push(component.as_os_str());
    }
    Some(canonical)
}

#[cfg(windows)]
fn canonicalize_windows_matched_tail(
    root: &AllowedRoot,
    tail: &[OsString],
) -> Result<Vec<OsString>, AdfontesError> {
    let mut current = root.canonical.clone();
    let mut consumed = 0usize;
    let total = tail.len();
    for (index, segment) in tail.iter().enumerate() {
        let next = current.join(segment);
        let Ok(meta) = fs::symlink_metadata(&next) else {
            break;
        };
        if meta.file_type().is_symlink() {
            break;
        }
        if meta.is_dir() {
            current = next;
            consumed = index + 1;
        } else if index + 1 == total && meta.is_file() {
            current = next;
            consumed = index + 1;
            break;
        } else {
            break;
        }
    }
    if consumed == 0 {
        return Ok(tail.to_vec());
    }

    let canonical_deepest = canonicalize_path(&current).map_err(|source| AdfontesError::Io {
        context: format!("canonicalizing staging path `{}`", current.display()),
        source,
    })?;
    let Some(mut canonical_tail) = strip_allowed_alias_prefix(&canonical_deepest, &root.canonical)
    else {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "staging path `{}` resolved outside allowed root `{}`",
                current.display(),
                root.canonical.display()
            ),
        });
    };
    canonical_tail.extend_from_slice(&tail[consumed..]);
    Ok(canonical_tail)
}

#[cfg(windows)]
fn validate_windows_normalized_path(normalized: &Path) -> Result<(), AdfontesError> {
    let mut components = normalized.components();
    let Some(Component::Prefix(prefix_component)) = components.next() else {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "path `{}` must start with a valid Windows drive or UNC prefix",
                normalized.display()
            ),
        });
    };
    if WinPrefix::from_component(prefix_component.kind()).is_none()
        || !matches!(components.next(), Some(Component::RootDir))
    {
        return Err(AdfontesError::SafetyBlock {
            reason: format!(
                "path `{}` uses an unsupported Windows device, raw-volume, or UNC prefix",
                normalized.display()
            ),
        });
    }
    for component in components {
        match component {
            Component::Normal(segment) => {
                let Some(text) = segment.to_str() else {
                    return Err(AdfontesError::SafetyBlock {
                        reason: format!(
                            "path `{}` contains non-UTF-8 Windows characters",
                            normalized.display()
                        ),
                    });
                };
                validate_windows_segment(text, "staging path segment")?;
            }
            Component::CurDir => {}
            _ => {
                return Err(AdfontesError::SafetyBlock {
                    reason: format!(
                        "path `{}` contains disallowed traversal components",
                        normalized.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

fn paths_equal_policy(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        path_keys_equal(left, right)
    }
    #[cfg(target_os = "macos")]
    {
        left.is_absolute() == right.is_absolute()
            && segments_equal_ignore_case(
                &collect_normal_segments(left),
                &collect_normal_segments(right),
            )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        left == right
    }
}

// `None` means `candidate` is outside `alias`, whereas `Some([])` means an exact match on `alias`.
fn strip_allowed_alias_prefix(candidate: &Path, alias: &Path) -> Option<Vec<OsString>> {
    #[cfg(all(unix, not(target_os = "macos")))]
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

    #[cfg(any(target_os = "macos", windows))]
    {
        let candidate_parts: Vec<Component<'_>> = candidate
            .components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect();
        let alias_parts: Vec<Component<'_>> = alias
            .components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect();
        if candidate_parts.len() < alias_parts.len() {
            return None;
        }
        for (left, right) in candidate_parts.iter().zip(alias_parts.iter()) {
            if !components_equal_ignore_case(*left, *right) {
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

#[cfg(any(target_os = "macos", windows))]
fn components_equal_ignore_case(left: Component<'_>, right: Component<'_>) -> bool {
    match (left, right) {
        #[cfg(windows)]
        (Component::Prefix(left_prefix), Component::Prefix(right_prefix)) => {
            WinPrefix::from_component(left_prefix.kind())
                .zip(WinPrefix::from_component(right_prefix.kind()))
                .is_some_and(|(left_norm, right_norm)| left_norm == right_norm)
        }
        (Component::RootDir, Component::RootDir) | (Component::CurDir, Component::CurDir) => true,
        (Component::Normal(left_seg), Component::Normal(right_seg)) => left_seg
            .as_encoded_bytes()
            .eq_ignore_ascii_case(right_seg.as_encoded_bytes()),
        _ => false,
    }
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum WinPrefix {
    Disk(u8),
    Unc { server: String, share: String },
}

#[cfg(any(windows, test))]
impl WinPrefix {
    fn from_component(prefix: Prefix<'_>) -> Option<Self> {
        match prefix {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive
                .is_ascii_alphabetic()
                .then(|| Self::Disk(drive.to_ascii_lowercase())),
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                let server = validate_windows_unc_part(server.to_str()?, false)?;
                let share = validate_windows_unc_part(share.to_str()?, true)?;
                Some(Self::Unc { server, share })
            }
            Prefix::DeviceNS(_) | Prefix::Verbatim(_) => None,
        }
    }
}

#[cfg(windows)]
fn extract_win_prefix(path: &Path) -> Option<WinPrefix> {
    match path.components().next()? {
        Component::Prefix(prefix) => WinPrefix::from_component(prefix.kind()),
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn validate_windows_unc_part(raw: &str, is_share: bool) -> Option<String> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw == "?"
        || raw.ends_with('.')
        || raw.ends_with(' ')
        || raw.chars().any(|character| {
            character.is_control() || matches!(character, '/' | '\\' | ':' | '?' | '*')
        })
        || (is_share && is_windows_reserved_device_name(raw))
    {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

#[cfg(any(windows, test))]
fn is_windows_reserved_device_name(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    matches!(
        base.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM¹"
            | "COM²"
            | "COM³"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT¹"
            | "LPT²"
            | "LPT³"
    )
}

fn segments_equal_ignore_case(left: &[String], right: &[String]) -> bool {
    left.len() == right.len() && segments_start_with_ignore_case(left, right)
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

#[cfg(unix)]
fn is_temp_dir_shared(
    canonical_temp: &Path,
    canon_system_tmp: Option<&Path>,
    effective_uid: u32,
) -> bool {
    if canon_system_tmp.is_some_and(|system_tmp| system_tmp == canonical_temp) {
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
    use std::ffi::OsStr;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use rstest::rstest;

    use super::*;

    fn create_private_stage_dir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).unwrap();
        (dir, stage)
    }

    fn os_filesystem_root() -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"C:\")
        }
        #[cfg(unix)]
        {
            PathBuf::from("/")
        }
    }

    #[rstest]
    #[case(|policy: &mut StagingPolicy, _: &Path| policy.temp_dir = os_filesystem_root())]
    #[case(|policy: &mut StagingPolicy, _: &Path| policy.temp_dir = PathBuf::from("relative/tmp"))]
    #[case(|policy: &mut StagingPolicy, root: &Path| policy.temp_dir = root.join("../outside"))]
    #[case(|policy: &mut StagingPolicy, root: &Path| policy.home_dir = Some(root.to_path_buf()))]
    #[case(|policy: &mut StagingPolicy, root: &Path| policy.home_dir = Some(root.join("users/alice")))]
    #[case(|policy: &mut StagingPolicy, root: &Path| policy.temp_dir = root.join(".ssh"))]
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
    fn resolved_policy_allows_sandbox_sibling() {
        let (_dir, stage) = create_private_stage_dir();
        let base_policy = StagingPolicy::for_sandbox(&stage);
        assert!(ResolvedPolicy::build(&base_policy).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn resolved_policy_allows_system_tmp_containing_home() {
        let (_dir, stage) = create_private_stage_dir();
        let sys_tmp = tempfile::tempdir().unwrap();
        let mut system_tmp_containing_home = StagingPolicy::for_sandbox(&stage);
        system_tmp_containing_home.system_tmp_dir = sys_tmp.path().to_path_buf();
        system_tmp_containing_home.temp_dir = sys_tmp.path().to_path_buf();
        system_tmp_containing_home.home_dir = Some(sys_tmp.path().join("runner/home"));

        assert!(ResolvedPolicy::build(&system_tmp_containing_home).is_ok());
    }

    #[rstest]
    #[case("CON")]
    #[case("con.pdf")]
    #[case("NUL.extracted.md")]
    #[case("aux .txt")]
    #[case("com1.pages.md")]
    #[case("LPT9")]
    #[case("com¹.pdf")]
    #[case("lpt³")]
    #[case("paper.pdf:stream")]
    #[case("trailing.")]
    #[case("trailing ")]
    #[case(r"sub\file.md")]
    #[case("sub/file.md")]
    #[case("..")]
    #[case(".")]
    #[case("")]
    fn validate_windows_segment_rejects_reserved_and_unsafe_names(#[case] raw: &str) {
        assert!(matches!(
            validate_windows_segment(raw, "segment").unwrap_err(),
            AdfontesError::SafetyBlock { .. }
        ));
    }

    #[rstest]
    #[case("paper.pdf")]
    #[case(".adfontes-tmp-123")]
    #[case("console.md")]
    #[case("auxiliary_2026.pdf")]
    #[case("com10.pdf")]
    fn validate_windows_segment_allows_normal_filenames(#[case] raw: &str) {
        assert!(validate_windows_segment(raw, "segment").is_ok());
    }

    #[test]
    fn win_prefix_normalizes_disk_and_unc_case_insensitively() {
        assert_eq!(
            WinPrefix::from_component(Prefix::Disk(b'c')),
            WinPrefix::from_component(Prefix::VerbatimDisk(b'C'))
        );
        assert_ne!(
            WinPrefix::from_component(Prefix::Disk(b'c')),
            WinPrefix::from_component(Prefix::VerbatimDisk(b'D'))
        );
        assert_eq!(
            WinPrefix::from_component(Prefix::UNC(OsStr::new("FileSrv"), OsStr::new("Papers"))),
            WinPrefix::from_component(Prefix::VerbatimUNC(
                OsStr::new("filesrv"),
                OsStr::new("papers")
            ))
        );
    }

    #[rstest]
    #[case(Prefix::DeviceNS(OsStr::new("pipe")))]
    #[case(Prefix::Verbatim(OsStr::new("GLOBALROOT")))]
    #[case(Prefix::UNC(OsStr::new("?"), OsStr::new("GLOBALROOT")))]
    #[case(Prefix::VerbatimUNC(OsStr::new("."), OsStr::new("pipe")))]
    #[case(Prefix::UNC(OsStr::new("server"), OsStr::new("")))]
    #[case(Prefix::UNC(OsStr::new("server"), OsStr::new("CON")))]
    fn win_prefix_rejects_device_opaque_verbatim_and_malformed_unc(#[case] prefix: Prefix<'_>) {
        assert!(WinPrefix::from_component(prefix).is_none());
    }
}
