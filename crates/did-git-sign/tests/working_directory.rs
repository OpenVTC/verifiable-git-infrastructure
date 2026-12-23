//! The tests that change the process's working directory, in a binary of their
//! own.
//!
//! The working directory belongs to the whole process, and `cargo test` runs a
//! binary's tests in one. Beside these tests, any other that starts `git`
//! could start it in a temporary directory that is deleted a moment later, and
//! git then fails with "Unable to read current working directory".

use std::process::Command;

use did_git_sign::enable;
use did_git_sign::init::{COMMIT_MSG_HOOK, CommitMsgHookStatus, commit_msg_hook_status};

/// Changes the process CWD on construction, restores it on drop (panic-safe).
/// Requires `#[serial_test::serial]` — CWD is process-global.
/// **Every test in this file must be serial**, or it runs in whichever
/// directory another test is in.
struct CwdGuard {
    original: std::path::PathBuf,
}

impl CwdGuard {
    fn change_to(path: &std::path::Path) -> Self {
        let original = std::env::current_dir().unwrap();
        std::env::set_current_dir(path).unwrap();
        CwdGuard { original }
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        // Best-effort restore; ignore errors (e.g. if the temp dir was already removed).
        let _ = std::env::set_current_dir(&self.original);
    }
}

/// Health finds the hook through `core.hooksPath`, as git does.
#[test]
#[serial_test::serial]
fn commit_msg_hook_status_follows_core_hooks_path() {
    let dir = tempfile::tempdir().unwrap();
    let hooks = dir.path().join("my-hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["config", "core.hooksPath", hooks.to_str().unwrap()],
    ] {
        assert!(
            Command::new("git")
                .args(["-C", dir.path().to_str().unwrap()])
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
    }
    let _cwd = CwdGuard::change_to(dir.path());
    let status = commit_msg_hook_status().unwrap();
    let CommitMsgHookStatus::Missing { path } = status else {
        panic!("expected Missing, got {status:?}");
    };
    assert_eq!(
        path.parent().unwrap().canonicalize().unwrap(),
        hooks.canonicalize().unwrap()
    );

    std::fs::write(hooks.join("commit-msg"), COMMIT_MSG_HOOK).unwrap();
    assert!(matches!(
        commit_msg_hook_status().unwrap(),
        CommitMsgHookStatus::Current { .. }
    ));
}

/// `core.hooksPath` is a single slot that husky, lefthook and pre-commit
/// also claim. The dispatcher's delegating hooks fall back to
/// `$git_dir/hooks`, never to a previously configured path, so taking the
/// slot would silently stop every hook that tool installed.
#[test]
#[serial_test::serial]
fn enable_refuses_to_take_a_local_hooks_path_it_does_not_own() {
    let dir = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    Command::new("git")
        .args(["-C", dir.path().to_str().unwrap()])
        .args(["config", "core.hooksPath", ".husky"])
        .output()
        .unwrap();

    let err = {
        let _cwd = CwdGuard::change_to(dir.path());
        let include = enable::include_path("test").unwrap();
        enable::enable_repo(&include).unwrap_err().to_string()
    };
    assert!(err.contains(".husky"), "names the path it refused: {err}");

    // It left that configuration alone, and added no include.
    let get = |key: &str| {
        let out = Command::new("git")
            .args(["-C", dir.path().to_str().unwrap()])
            .args(["config", "--local", "--get-all", key])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    assert_eq!(get("core.hooksPath"), ".husky");
    assert_eq!(get("include.path"), "");
}

/// Enabling a repository adds exactly one `include.path` line; enabling
/// another identity replaces it; disabling removes it and leaves every
/// other setting, other includes included, as it was.
#[test]
#[serial_test::serial]
fn enable_and_disable_touch_only_their_own_include_line() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap().to_string();
    let git = |args: &[&str]| {
        Command::new("git")
            .args(["-C", &d])
            .args(args)
            .output()
            .unwrap()
    };
    git(&["init", "-q"]);
    git(&["config", "user.signingKey", "~/.ssh/id_ed25519.pub"]);
    git(&["config", "--add", "include.path", "/somewhere/else.inc"]);
    let local =
        || String::from_utf8_lossy(&git(&["config", "--local", "--list"]).stdout).to_string();
    let before = local();

    let bob = enable::include_path("bob").unwrap();
    let carol = enable::include_path("carol").unwrap();
    let _cwd = CwdGuard::change_to(dir.path());

    enable::enable_repo(&bob).unwrap();
    assert_eq!(enable::repo_include(), Some(bob.clone()));
    enable::enable_repo(&carol).unwrap();
    assert_eq!(enable::repo_include(), Some(carol.clone()));
    let includes =
        String::from_utf8_lossy(&git(&["config", "--local", "--get-all", "include.path"]).stdout)
            .to_string();
    assert_eq!(
        includes.lines().collect::<Vec<_>>(),
        vec!["/somewhere/else.inc", carol.to_str().unwrap()],
        "one did-git-sign include, and the other include kept"
    );

    assert!(enable::disable_repo().unwrap());
    assert_eq!(local(), before, "disable restores the config exactly");
    assert!(!enable::disable_repo().unwrap());
}
