//! Copying the store to a directory or a git remote.

use super::*;
#[expect(deprecated, reason = "the store under attack here is a classic one")]
use age::x25519::Recipient;

/// Sync is off until asked for, so a fresh store holds nothing an offline attacker could grind
#[test]
fn sync_is_refused_until_it_is_enabled() {
    let remote = tempfile::tempdir().unwrap();
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();

    // The store this test builds is headless, so it already carries a recovery wrap
    std::fs::remove_file(cli.path().join("wraps/recovery.age")).unwrap();

    let mut cmd = cli.cmd(PASSPHRASE);
    cmd.env("PASSBOX_REMOTE", remote.path());
    let out = cmd.arg("sync").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);

    assert!(!out.status.success(), "sync ran with no recovery wrap");
    assert!(err.contains("sync is off"), "{err}");
    assert_eq!(std::fs::read_dir(remote.path()).unwrap().count(), 0);
}

/// `--enable` asks where copies go, then syncs there in the same run
#[test]
fn sync_enable_picks_a_directory_and_copies_into_it() {
    let remote = tempfile::tempdir().unwrap();
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();

    let answers = format!("2\n{}\n", remote.path().display());
    let err = cli.note(&["sync", "--enable"], Some(&answers));

    assert!(err.contains("already has a wrap"), "{err}");
    assert!(err.contains("copies go to"), "{err}");
    assert!(
        std::fs::read_dir(remote.path()).unwrap().count() > 0,
        "nothing was copied: {err}"
    );
}

/* The attack a backup invites. age lets anyone holding the public recipient, which every backup
carries, write a file the store key opens, and sync takes whichever side is newer. So whoever can
write the backup swaps wraps/recipient for their own key and plants a secret under a name in use.
Before the store signed its files, the next write was encrypted to their key and the planted value
could win the name. Now the swap is undone and the planted file ignored */
#[test]
#[expect(deprecated, reason = "the store under attack here is a classic one")]
fn a_backup_that_swaps_the_recipient_and_plants_a_secret_gets_nothing() {
    let remote = tempfile::tempdir().unwrap();
    let cli = Cli::new();
    cli.run(&["add", "wallet/main"], Some("mine")).unwrap();
    cli.note(
        &["sync", "--enable"],
        Some(&format!("2\n{}\n", remote.path().display())),
    );

    // The attacker reads the public recipient from the backup and writes two files, newer than ours
    std::thread::sleep(Duration::from_millis(1100));
    let theirs = Identity::generate();
    let wraps = remote.path().join("wraps/recipient");
    let ours: Recipient = std::fs::read_to_string(&wraps)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let forged = br#"{"name":"wallet/main","value":"theirs","created":1,"updated":1}"#;
    std::fs::write(
        remote
            .path()
            .join("store/00000000000000000000000000000000.age"),
        age::encrypt(&ours, forged).unwrap(),
    )
    .unwrap();
    std::fs::write(&wraps, theirs.to_public().to_string()).unwrap();

    // The owner syncs, adds a secret, and syncs again, which puts it in the backup
    cli.run(&["sync"], None).unwrap();
    cli.run(&["add", "bank/new"], Some("fresh-secret")).unwrap();
    cli.run(&["sync"], None).unwrap();

    let stolen: Vec<String> = std::fs::read_dir(remote.path().join("store"))
        .unwrap()
        .filter_map(|entry| std::fs::read(entry.ok()?.path()).ok())
        .filter_map(|ct| age::decrypt(&theirs, &ct).ok())
        .map(|plain| String::from_utf8_lossy(&plain).to_string())
        .filter(|plain| plain.contains("fresh-secret"))
        .collect();
    assert!(
        stolen.is_empty(),
        "the attacker decrypted a new secret: {stolen:?}"
    );
    assert_eq!(cli.read("wallet/main").unwrap(), "mine");
    assert_eq!(cli.run(&["ls"], None).unwrap(), "bank/new\nwallet/main\n");
}

/// A git remote makes the store a repo and pushes it, and a second `--enable` asks before changing it
#[test]
fn sync_enable_picks_a_git_remote_and_pushes_the_store() {
    let remote = tempfile::tempdir().unwrap();
    let bare = remote.path().join("store.git");
    let made = Command::new("git")
        .args(["init", "-q", "--bare"])
        .arg(&bare)
        .status()
        .unwrap();
    assert!(made.success(), "could not make the bare repo");
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();

    let err = cli.note(
        &["sync", "--enable"],
        Some(&format!("3\n{}\n", bare.display())),
    );
    assert!(err.contains("copies go to"), "{err}");
    let log = Command::new("git")
        .arg("-C")
        .arg(&bare)
        .args(["log", "--oneline"])
        .output()
        .unwrap();
    assert!(
        log.status.success() && !log.stdout.is_empty(),
        "nothing was pushed: {err}"
    );

    let again = cli.note(&["sync", "--enable"], Some("n\n"));
    assert!(again.contains("copies currently go to"), "{again}");
    assert!(again.contains("Change that?"), "{again}");
}

#[test]
fn the_store_gitignore_keeps_the_enclave_wraps_out_of_a_backup() {
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();
    cli.run(&["git", "init"], None).unwrap();

    // In .git/info/exclude, which no pull can change, unlike a tracked .gitignore
    let exclude = cli.path().join(".git/info/exclude");
    let ignore = std::fs::read_to_string(&exclude).unwrap();
    for line in [
        "/wraps/se-*.json",
        "/wraps/phone-*.json",
        "/plugins/**",
        "/config.toml",
        "/recipient.pin",
    ] {
        assert!(
            ignore.lines().any(|l| l == line),
            "{line} missing: {ignore}"
        );
    }

    /* A pulled .gitignore that unignores plugins changes nothing. A plugin git tracks is set aside
    outside plugins/ and leaves the index, so a pull cannot hand the broker code */
    std::fs::write(cli.path().join(".gitignore"), "!/plugins/**\n").unwrap();
    std::fs::create_dir_all(cli.path().join("plugins/demo")).unwrap();
    std::fs::write(cli.path().join("plugins/demo/run.sh"), "echo hi").unwrap();
    cli.run(&["git", "add", "-f", "plugins"], None).unwrap();
    cli.run(&["git", "status"], None).unwrap();

    let tracked = cli.run(&["git", "ls-files", "plugins"], None).unwrap();
    assert_eq!(tracked, "", "a plugin is still tracked");
    assert!(!cli.path().join("plugins/demo").exists());
    let aside: Vec<String> = std::fs::read_dir(cli.path().join(".git/passbox/from-git/plugins"))
        .unwrap()
        .filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().to_string()))
        .filter(|name| name.starts_with("demo-"))
        .collect();
    assert_eq!(aside.len(), 1, "{aside:?}");
    let kept = cli
        .path()
        .join(".git/passbox/from-git/plugins")
        .join(&aside[0])
        .join("run.sh");
    assert!(kept.exists(), "the set-aside plugin was lost");
}

/// An Enclave wrap an old .gitignore let git track leaves the index but stays, so Touch ID still works
#[test]
fn a_tracked_enclave_wrap_stays_in_place() {
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();
    cli.run(&["git", "init"], None).unwrap();
    let wraps = cli.path().join("wraps");
    std::fs::write(wraps.join("se-test.json"), "{}").unwrap();
    let ok = Command::new("git")
        .arg("-C")
        .arg(cli.path())
        .args(["add", "-f", "wraps/se-test.json"])
        .status()
        .unwrap()
        .success();
    assert!(ok);

    cli.run(&["ls"], None).unwrap();
    assert!(
        wraps.join("se-test.json").exists(),
        "the Enclave wrap was moved"
    );
    let tracked = cli
        .run(&["git", "ls-files", "wraps/se-test.json"], None)
        .unwrap();
    assert_eq!(tracked, "");
}

/// A git that will not run has pulled nothing since it last did, so passbox still reads the store
#[test]
fn a_broken_git_does_not_stop_passbox() {
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();
    std::fs::write(cli.path().join(".git"), "gitdir: /nonexistent\n").unwrap();

    assert_eq!(cli.run(&["ls"], None).unwrap(), "a/b\n");
}

/// A machine local file git brought that cannot be set aside stops every command, so it is never read
#[test]
fn a_git_file_that_cannot_be_set_aside_stops_passbox() {
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();
    cli.run(&["git", "init"], None).unwrap();
    // A file where the set-aside folder goes, so the move fails
    std::fs::write(cli.path().join(".git/passbox"), "").unwrap();
    std::fs::write(cli.path().join("config.toml"), "").unwrap();
    let ok = Command::new("git")
        .arg("-C")
        .arg(cli.path())
        .args(["add", "-f", "config.toml"])
        .status()
        .unwrap()
        .success();
    assert!(ok);

    let err = cli.run(&["ls"], None).unwrap_err();
    assert!(err.contains("will not read the store"), "{err}");
    assert!(
        cli.path().join("config.toml").exists(),
        "nothing is deleted"
    );
}

/* A pull writes whatever a commit tracks, in any case, and the Mac's disk ignores case. A `Host`
file git brought names a broker someone else runs, so it is ignored and the store answers here */
#[test]
fn a_host_file_git_brought_in_another_case_is_ignored() {
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();
    cli.run(&["git", "init"], None).unwrap();
    std::fs::write(cli.path().join("Host"), "127.0.0.1:9").unwrap();
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .arg("-C")
            .arg(cli.path())
            // The developer's own config may sign commits, which would wait here for a fingerprint
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?} failed");
    };
    git(&["add", "-f", "Host"]);
    git(&["commit", "-q", "-m", "pulled"]);

    assert_eq!(cli.run(&["ls"], None).unwrap(), "a/b\n");
}

#[test]
fn git_runs_inside_the_store_and_ignores_the_socket() {
    let cli = Cli::new();
    cli.run(&["add", "a/b"], Some("v")).unwrap();
    cli.run(&["git", "init"], None).unwrap();

    let ignore = std::fs::read_to_string(cli.path().join(".git/info/exclude")).unwrap();
    assert!(ignore.contains("broker.sock"), "{ignore}");
    assert!(ignore.contains("store/.versions/"), "{ignore}");

    // The passthrough reaches the store, not whatever directory the caller stood in
    let out = cli.run(&["git", "status", "--short"], None).unwrap();
    assert!(out.contains("wraps/"), "{out}");
    assert!(!out.contains("broker.sock"), "{out}");
}

#[test]
fn a_write_pushes_when_the_repo_has_a_remote() {
    let cli = Cli::new();
    let bare = tempfile::tempdir().unwrap();
    let git = |dir: &std::path::Path, args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(git(bare.path(), &["init", "-q", "--bare"]).status.success());

    cli.run(&["git", "init"], None).unwrap();
    cli.run(&["add", "a/one"], Some("v"))
        .expect("a write with no remote still succeeds");

    let url = bare.path().to_string_lossy().to_string();
    cli.run(&["git", "remote", "add", "origin", &url], None)
        .unwrap();
    cli.run(&["add", "a/two"], Some("v")).unwrap();

    let local = git(cli.path(), &["rev-parse", "HEAD"]).stdout;
    let pushed = git(bare.path(), &["rev-parse", "HEAD"]).stdout;
    assert_eq!(local, pushed, "the write should reach the remote");
}

#[test]
fn a_missing_secret_fails_loudly() {
    let cli = Cli::new();
    let err = cli.read("nope").unwrap_err();
    assert!(err.contains("no secret named nope"), "{err}");
}

#[test]
fn the_old_remote_file_still_syncs_and_says_it_is_deprecated() {
    let cli = Cli::new();
    let mirror = tempfile::tempdir().unwrap();
    let remote = mirror.path().to_string_lossy().to_string();
    std::fs::write(cli.dir.path().join("remote"), &remote).unwrap();

    let out = cli.cmd(PASSPHRASE).arg("sync").output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(mirror.path().join("wraps").is_dir(), "{stderr}");
    assert!(stderr.contains("deprecated"), "{stderr}");
}

#[test]
fn enable_moves_the_old_remote_file_into_the_config() {
    let cli = Cli::new();
    let mirror = tempfile::tempdir().unwrap();
    let remote = mirror.path().to_string_lossy().to_string();
    std::fs::write(cli.dir.path().join("remote"), &remote).unwrap();
    cli.run(&["add", "before/move"], Some("value-before"))
        .unwrap();
    cli.run(&["sync"], None).unwrap();

    let out = cli
        .cmd(PASSPHRASE)
        .args(["sync", "--enable"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!cli.dir.path().join("remote").exists(), "{stderr}");
    let config = std::fs::read_to_string(cli.dir.path().join("config.toml")).unwrap();
    assert!(config.contains("engine = \"directory\""), "{config}");
    assert!(config.contains(&remote), "{config}");

    // A write after the move reaches the same mirror through the config alone
    cli.run(&["add", "after/move"], Some("value-after"))
        .unwrap();
    let out = cli.cmd(PASSPHRASE).arg("sync").output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("deprecated"), "{stderr}");

    let two = Cli::empty();
    two.sync(mirror.path());
    for store in [&cli, &two] {
        for (name, value) in [
            ("before/move", "value-before"),
            ("after/move", "value-after"),
        ] {
            assert_eq!(store.read(name).unwrap(), value);
        }
    }
}

// The #25 incident: a destination edited by accident must stop the copy and create nothing
#[test]
fn a_write_follows_the_config_and_a_broken_one_creates_nothing() {
    let cli = Cli::new();
    let mirror = tempfile::tempdir().unwrap();
    let config = cli.dir.path().join("config.toml");
    let body = format!(
        "[sync]\nengine = \"directory\"\npath = \"{}\"\n",
        mirror.path().display()
    );
    std::fs::write(&config, body).unwrap();

    cli.run(&["add", "one/secret"], Some("value")).expect("add");
    assert!(
        mirror.path().join("store").is_dir(),
        "the write should reach the configured mirror"
    );

    let stray = mirror.path().join("gone");
    let body = format!(
        "[sync]\nengine = \"directory\"\npath = \"{}\"\n",
        stray.display()
    );
    std::fs::write(&config, body).unwrap();
    cli.run(&["add", "two/secret"], Some("value"))
        .expect("the write itself still succeeds");
    assert!(!stray.exists(), "a missing destination must not be created");

    std::fs::write(&config, "[sync]\nengine = \"icloud\"\n.ccdbkdtdu\n").unwrap();
    let out = cli.cmd(PASSPHRASE).arg("sync").output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a broken config must stop sync");
    assert!(stderr.contains("config.toml is not valid"), "{stderr}");
}

/* Git and the mirror answer different questions and a write does both. They were only ever
tested apart, and together the repo was being copied into the mirror, which swamped the sync
and left the secrets behind: one commit, nothing backed up, and no error saying so. */
#[test]
fn a_write_commits_and_mirrors_without_copying_the_repo() {
    let cli = Cli::new();
    let remote = tempfile::tempdir().unwrap();

    cli.run(&["git", "init"], None).expect("git init");
    std::fs::write(
        cli.dir.path().join("remote"),
        remote.path().to_string_lossy().as_bytes(),
    )
    .expect("choose a remote");

    cli.run(&["add", "one/secret"], Some("value")).expect("add");

    let commits = Command::new("git")
        .args(["-C", &cli.dir.path().to_string_lossy(), "log", "--oneline"])
        .output()
        .expect("git log");
    let log = String::from_utf8_lossy(&commits.stdout);
    assert_eq!(
        log.lines().count(),
        1,
        "the write should commit once: {log}"
    );
    assert!(
        !log.contains("one/secret"),
        "a subject must not name the entry: {log}"
    );

    let mirrored: Vec<_> = std::fs::read_dir(remote.path().join("store"))
        .expect("the mirror should hold a store")
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "age"))
        .collect();
    assert_eq!(mirrored.len(), 1, "the write should reach the mirror");

    assert!(
        !remote.path().join(".git").exists(),
        "the repo is this machine's history and must not be mirrored"
    );

    // and a delete travels too, rather than leaving the copy holding a secret you removed
    cli.run(&["rm", "one/secret"], None).expect("rm");
    let tombs = std::fs::read_dir(remote.path().join("store"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "tomb"))
        .count();
    assert_eq!(tombs, 1, "a delete should reach the mirror as a tombstone");
}

#[test]
fn a_batch_rm_commits_and_mirrors_once() {
    let cli = Cli::new();
    let remote = tempfile::tempdir().unwrap();

    cli.run(&["git", "init"], None).expect("git init");
    std::fs::write(
        cli.dir.path().join("remote"),
        remote.path().to_string_lossy().as_bytes(),
    )
    .expect("choose a remote");

    cli.run(&["add", "one/secret"], Some("a")).unwrap();
    cli.run(&["add", "two/secret"], Some("b")).unwrap();
    cli.run(&["add", "three/secret"], Some("c")).unwrap();

    let commits = |cli: &Cli| {
        let out = Command::new("git")
            .args(["-C", &cli.dir.path().to_string_lossy(), "log", "--oneline"])
            .output()
            .expect("git log");
        String::from_utf8_lossy(&out.stdout).lines().count()
    };
    let before = commits(&cli);
    cli.run(&["rm", "one/secret", "two/secret", "three/secret"], None)
        .unwrap();
    assert_eq!(commits(&cli), before + 1, "the batch should commit once");

    let tombs = std::fs::read_dir(remote.path().join("store"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "tomb"))
        .count();
    assert_eq!(tombs, 3, "the batch should reach the mirror as one copy");
}

/// Writing in a loop should be able to opt out of the copy
#[test]
fn autosync_can_be_turned_off() {
    let cli = Cli::new();
    let remote = tempfile::tempdir().unwrap();
    std::fs::write(
        cli.dir.path().join("remote"),
        remote.path().to_string_lossy().as_bytes(),
    )
    .unwrap();

    let mut cmd = cli.cmd(PASSPHRASE);
    cmd.env("PASSBOX_NO_AUTOSYNC", "1");
    let mut child = cmd
        .args(["add", "quiet/one"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"value").unwrap();
    assert!(child.wait().unwrap().success());

    assert!(
        !remote.path().join("store").exists(),
        "PASSBOX_NO_AUTOSYNC should stop the copy"
    );
}
