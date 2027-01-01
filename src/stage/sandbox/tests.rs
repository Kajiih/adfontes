use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use rstest::rstest;

use super::policy::canonicalize_path;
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

    fn new_without_system_tmp() -> Self {
        #[cfg(unix)]
        {
            let mut harness = Self::new();
            harness.policy.system_tmp_dir = harness.path().join("fake-sys-tmp");
            harness
        }
        #[cfg(not(unix))]
        Self::new()
    }

    fn path(&self) -> &Path {
        self.sandbox.path()
    }
}

fn test_policy(temp_root: &Path, home: &Path) -> StagingPolicy {
    let mut policy = StagingPolicy::for_sandbox(temp_root);
    policy.home_dir = Some(home.to_path_buf());
    policy
}

fn os_abs_path(relative: &str) -> PathBuf {
    #[cfg(windows)]
    {
        Path::new(r"C:\").join(relative)
    }
    #[cfg(unix)]
    {
        Path::new("/").join(relative)
    }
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

#[cfg(unix)]
fn assert_unix_mode(path: &Path, expected_mode: u32) {
    let mode = fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!(mode, expected_mode);
}

#[cfg(windows)]
fn create_windows_junction(link: &Path, target: &Path) -> std::process::ExitStatus {
    Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .unwrap()
}

#[cfg(unix)]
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

#[cfg(windows)]
#[rstest]
#[case(r"C:\mnt\workspace\src\user\repo")]
#[case(r"C:\mnt\.\workspace\src\user\repo")]
#[case(r"C:\Volumes\workspace\src\user\repo")]
#[case(r"c:\volumes\WORKSPACE\src\user\repo")]
#[case(r"\\?\C:\workspace_src\user\repo")]
fn rejects_configured_forbidden_path_prefixes_case_insensitively(#[case] raw_path: &str) {
    let mut harness = SandboxHarness::new();
    harness.policy.forbidden_path_prefixes = vec![
        PathBuf::from(r"C:\mnt\workspace\src"),
        PathBuf::from(r"C:\Volumes\workspace\src"),
        PathBuf::from(r"C:\workspace_src"),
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
    policy_root.configured_staging_dir = Some(os_filesystem_root());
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

#[cfg(unix)]
#[test]
fn configured_staging_dir_matching_extra_root_enforces_0700_mode() {
    let mut harness = SandboxHarness::new();
    let shared_root = harness.path().join("shared-stage");
    fs::create_dir(&shared_root).unwrap();
    fs::set_permissions(&shared_root, fs::Permissions::from_mode(0o755)).unwrap();
    harness.policy.extra_allowed_roots = vec![shared_root.clone()];
    harness.policy.configured_staging_dir = Some(shared_root.clone());

    let resolved = resolve_confined_staging_dir(None, &harness.policy).unwrap();
    assert_eq!(resolved.path(), canonicalize_path(&shared_root).unwrap());
    assert_unix_mode(resolved.path(), 0o700);
}

#[cfg(unix)]
#[test]
fn symlink_to_regular_file_is_rejected() {
    let mut harness = SandboxHarness::new();
    let target_file = harness.path().join("regular-file");
    fs::write(&target_file, b"not a dir").unwrap();
    let home_link = harness.path().join("home-link");
    symlink(&target_file, &home_link).unwrap();
    harness.policy.home_dir = Some(home_link.clone());

    let failure =
        validate_staging_dir_policy(Some(&home_link.join("child")), &harness.policy).unwrap_err();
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
    #[cfg(unix)]
    fs::set_permissions(&extra_root, fs::Permissions::from_mode(0o755)).unwrap();
    harness.policy.extra_allowed_roots = vec![extra_root];

    let resolved = resolve_confined_staging_dir(Some(&agent_scratch), &harness.policy).unwrap();
    assert!(resolved.path().is_dir());
    #[cfg(unix)]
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
    dotdot_policy.forbidden_path_prefixes = vec![os_abs_path("mnt/foo/../secret")];

    let ancestor_error =
        resolve_confined_staging_dir(Some(&home_dir.join("sub")), &ancestor_policy).unwrap_err();
    let dotdot_error =
        resolve_confined_staging_dir(Some(&harness.path().join("ok")), &dotdot_policy).unwrap_err();

    assert!(matches!(ancestor_error, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(dotdot_error, AdfontesError::SafetyBlock { .. }));
}

#[cfg(unix)]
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
    let staged = resolve_confined_staging_dir(Some(&real_sub.join("out")), &extra_policy).unwrap();
    let subroot_symlink_error =
        validate_staging_dir_policy(Some(&escape_link.join("out")), &extra_policy).unwrap_err();
    let ssh_error =
        validate_staging_dir_policy(Some(&harness.path().join("ok")), &ssh_extra_policy)
            .unwrap_err();

    assert!(matches!(forbidden_error, AdfontesError::SafetyBlock { .. }));
    assert_eq!(
        staged.path(),
        canonicalize_path(&real_sub).unwrap().join("out")
    );
    assert!(matches!(
        subroot_symlink_error,
        AdfontesError::SafetyBlock { .. }
    ));
    assert!(matches!(ssh_error, AdfontesError::SafetyBlock { .. }));
}

#[cfg(unix)]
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
    let mid_link =
        resolve_confined_staging_dir(Some(&link_dir.join("child")), &harness.policy).unwrap_err();
    let dangling_mid =
        resolve_confined_staging_dir(Some(&dangling.join("child")), &harness.policy).unwrap_err();
    let file_ancestor =
        resolve_confined_staging_dir(Some(&regular_file.join("sub")), &harness.policy).unwrap_err();

    assert!(matches!(leaf_link, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(mid_link, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(dangling_mid, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(file_ancestor, AdfontesError::SafetyBlock { .. }));
}

#[test]
fn rejects_regular_file_ancestor_when_staging() {
    let harness = SandboxHarness::new();
    let regular_file = harness.path().join("regular-ancestor");
    fs::write(&regular_file, b"not a dir").unwrap();

    let file_ancestor =
        resolve_confined_staging_dir(Some(&regular_file.join("sub")), &harness.policy).unwrap_err();
    assert!(matches!(file_ancestor, AdfontesError::SafetyBlock { .. }));
}

#[cfg(unix)]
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
fn read_bounded_confined_pdf_blocks_unconfined_inputs() {
    let harness = SandboxHarness::new_without_system_tmp();
    let outside_dir = tempfile::tempdir().unwrap();

    let outside_pdf = outside_dir.path().join("secret.pdf");
    fs::write(&outside_pdf, build_test_pdf(&["Secret"])).unwrap();

    let outside_failure = read_bounded_confined_pdf(&outside_pdf, &harness.policy)
        .err()
        .unwrap();

    assert!(matches!(outside_failure, AdfontesError::SafetyBlock { .. }));
}

#[cfg(unix)]
#[test]
fn read_bounded_confined_pdf_blocks_symlink_inputs() {
    let harness = SandboxHarness::new();
    let real_pdf = harness.path().join("paper.pdf");
    fs::write(&real_pdf, build_test_pdf(&["Page 1"])).unwrap();
    let link_pdf = harness.path().join("link.pdf");
    symlink(&real_pdf, &link_pdf).unwrap();

    let link_failure = read_bounded_confined_pdf(&link_pdf, &harness.policy)
        .err()
        .unwrap();

    assert!(matches!(link_failure, AdfontesError::SafetyBlock { .. }));
}

#[cfg(unix)]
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

#[cfg(unix)]
#[test]
fn validate_staging_dir_policy_rejects_existing_intermediate_symlink() {
    let harness = SandboxHarness::new();
    let target_dir = harness.path().join("real");
    let sub_dir = target_dir.join("nested");
    fs::create_dir_all(&sub_dir).unwrap();
    let link_dir = harness.path().join("link");
    symlink(&target_dir, &link_dir).unwrap();

    let failure =
        validate_staging_dir_policy(Some(&link_dir.join("nested")), &harness.policy).unwrap_err();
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
fn remove_file_if_present_blocks_directories() {
    let harness = SandboxHarness::new();
    let target_dir = harness.path().join("cleanup-dir");
    let confined = resolve_confined_staging_dir(Some(&target_dir), &harness.policy).unwrap();
    let subdir = confined.path().join("subdir");
    fs::create_dir(&subdir).unwrap();

    let dir_error = confined.remove_file_if_present("subdir").unwrap_err();

    assert!(matches!(dir_error, AdfontesError::SafetyBlock { .. }));
    assert!(subdir.is_dir());
}

#[cfg(unix)]
#[test]
fn remove_file_if_present_blocks_symlinks() {
    let harness = SandboxHarness::new();
    let target_dir = harness.path().join("cleanup-non-regular");
    let confined = resolve_confined_staging_dir(Some(&target_dir), &harness.policy).unwrap();
    let regular = confined.path().join("target.md");
    let link = confined.path().join("link.extracted.md");
    fs::write(&regular, b"keep").unwrap();
    symlink(&regular, &link).unwrap();

    let link_error = confined
        .remove_file_if_present("link.extracted.md")
        .unwrap_err();

    assert!(matches!(link_error, AdfontesError::SafetyBlock { .. }));
    assert!(regular.exists());
}

#[cfg(unix)]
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
    let expected_subdir = canonicalize_path(&fake_sys_tmp)
        .unwrap()
        .join(format!("adfontes-{}", policy.effective_uid));
    let root_mode = fs::metadata(&fake_sys_tmp).unwrap().mode() & 0o7777;

    assert_eq!(confined.path(), expected_subdir);
    assert_eq!(root_mode, 0o1777);
    assert_unix_mode(confined.path(), 0o700);
}

#[cfg(unix)]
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

#[cfg(unix)]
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
    let ancestor_error = validate_staging_dir_policy(None, &missing_under_open_sys).unwrap_err();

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

#[cfg(unix)]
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

#[cfg(unix)]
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

#[cfg(unix)]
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

#[cfg(windows)]
#[test]
fn windows_rejects_ntfs_junctions_in_staging_and_pdf_reads() {
    let harness = SandboxHarness::new();
    let target_dir = harness.path().join("real-target");
    fs::create_dir(&target_dir).unwrap();
    let real_pdf = target_dir.join("paper.pdf");
    fs::write(&real_pdf, build_test_pdf(&["Page 1"])).unwrap();
    let junction = harness.path().join("junction-dir");
    let status = create_windows_junction(&junction, &target_dir);

    let validate_error =
        validate_staging_dir_policy(Some(&junction.join("child")), &harness.policy).unwrap_err();
    let resolve_error = resolve_confined_staging_dir(Some(&junction), &harness.policy).unwrap_err();
    let pdf_error = read_bounded_confined_pdf(&junction.join("paper.pdf"), &harness.policy)
        .err()
        .unwrap();

    assert!(status.success());
    assert!(matches!(validate_error, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(resolve_error, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(pdf_error, AdfontesError::SafetyBlock { .. }));
}

#[cfg(windows)]
#[test]
fn windows_materialize_blocks_intermediate_junction_created_after_validation() {
    let mut harness = SandboxHarness::new();
    let target_dir = harness.path().join("outside-target");
    fs::create_dir_all(target_dir.join("skills")).unwrap();

    let uncreated_mid = harness.path().join("raced-mid");
    harness.policy.configured_staging_dir = Some(uncreated_mid.join("skills"));

    let plan = validate_staging_dir_policy(None, &harness.policy).unwrap();
    let status = create_windows_junction(&uncreated_mid, &target_dir);

    let failure = plan.materialize().unwrap_err();
    assert!(status.success());
    assert!(matches!(failure, AdfontesError::SafetyBlock { .. }));
}

#[cfg(windows)]
#[test]
fn windows_handles_uncreated_multi_segment_configured_root_and_drive_isolation() {
    let mut harness = SandboxHarness::new();
    let deep_root = harness.path().join("nested").join("deep").join("stage");
    harness.policy.configured_staging_dir = Some(deep_root.clone());
    harness.policy.forbidden_path_prefixes = vec![PathBuf::from(r"Z:\")];
    let pdf_bytes = build_test_pdf(&["Windows PDF"]);

    let plan = validate_staging_dir_policy(None, &harness.policy).unwrap();
    let confined = plan.materialize().unwrap();
    let pdf_path = confined.write_file_atomic("paper.pdf", &pdf_bytes).unwrap();
    let loaded = read_bounded_confined_pdf(&pdf_path, &harness.policy).unwrap();

    assert_eq!(confined.path(), canonicalize_path(&deep_root).unwrap());
    assert_eq!(loaded.bytes, pdf_bytes);
}

#[cfg(windows)]
#[test]
fn windows_refuses_to_overwrite_or_remove_ntfs_junction_or_directory() {
    let harness = SandboxHarness::new();
    let stage_dir = harness.path().join("dest-guard");
    let target_dir = harness.path().join("junction-target");
    fs::create_dir(&target_dir).unwrap();
    let confined = resolve_confined_staging_dir(Some(&stage_dir), &harness.policy).unwrap();
    let junction = confined.path().join("link.md");
    let subdir = confined.path().join("subdir");
    fs::create_dir(&subdir).unwrap();
    let status = create_windows_junction(&junction, &target_dir);

    let write_junction = confined.write_file_atomic("link.md", b"data").unwrap_err();
    let remove_junction = confined.remove_file_if_present("link.md").unwrap_err();
    let write_dir = confined.write_file_atomic("subdir", b"data").unwrap_err();

    assert!(status.success());
    assert!(matches!(write_junction, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(remove_junction, AdfontesError::SafetyBlock { .. }));
    assert!(matches!(write_dir, AdfontesError::SafetyBlock { .. }));
}

#[cfg(windows)]
#[rstest]
#[case(r"\\?\C:\stage\..\secret")]
#[case(r"\\?\C:\stage\a/..\b")]
#[case("//?/GLOBALROOT/Device/HarddiskVolume1")]
#[case(r"\\.\pipe\adfontes")]
#[case(r"\\?\C:")]
#[case("C:relative")]
#[case(r"\root_relative")]
fn windows_rejects_verbatim_traversal_device_raw_volume_and_drive_relative_paths(
    #[case] raw_path: &str,
) {
    let harness = SandboxHarness::new();
    assert!(matches!(
        validate_staging_dir_policy(Some(Path::new(raw_path)), &harness.policy).unwrap_err(),
        AdfontesError::SafetyBlock { .. }
    ));
}

#[cfg(windows)]
#[test]
fn windows_blocks_appdata_roaming_and_allows_local_temp_under_home() {
    let home = tempfile::tempdir().unwrap();
    let local_temp = home.path().join("AppData").join("Local").join("Temp");
    fs::create_dir_all(&local_temp).unwrap();
    let policy = test_policy(&local_temp, home.path());

    let roaming = home.path().join("AppData").join("Roaming").join("adfontes");
    let mut roaming_policy = policy.clone();
    roaming_policy.configured_staging_dir = Some(roaming.clone());

    let roaming_error = validate_staging_dir_policy(Some(&roaming), &roaming_policy).unwrap_err();
    let local_temp_ok = resolve_confined_staging_dir(None, &policy);

    assert!(matches!(roaming_error, AdfontesError::SafetyBlock { .. }));
    assert!(local_temp_ok.is_ok());
}
