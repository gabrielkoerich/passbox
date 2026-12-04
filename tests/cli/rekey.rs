//! The post-quantum store key: a new store made with it, and a classic store moved to it.

use super::*;

fn recipient(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("wraps/recipient")).unwrap()
}

#[test]
fn init_post_quantum_makes_a_hybrid_store() {
    let cli = Cli::empty();
    cli.run(&["init", "--post-quantum"], None).expect("init");
    cli.run(&["add", "github/token"], Some("ghp_abc")).unwrap();

    assert!(recipient(cli.path()).starts_with("age1pq1"));
    assert_eq!(cli.read("github/token").unwrap(), "ghp_abc");
}

/// A classic store is the default, and stays one until its owner asks
#[test]
fn a_store_is_classic_until_it_is_rekeyed() {
    let cli = Cli::new();
    cli.run(&["add", "mail/work"], Some("first")).unwrap();
    cli.run(&["add", "--replace", "mail/work"], Some("second"))
        .unwrap();
    cli.run(&["add", "old/login"], Some("bye")).unwrap();
    cli.run(&["rm", "old/login"], None).unwrap();
    assert!(!recipient(cli.path()).starts_with("age1pq1"));

    let said = cli.note(&["rekey"], Some("y\n"));
    assert!(
        said.contains("rekeyed 1 secrets, 2 versions and 1 tombstones"),
        "{said}"
    );

    assert!(recipient(cli.path()).starts_with("age1pq1"));
    assert_eq!(cli.read("mail/work").unwrap(), "second");
    assert_eq!(cli.run(&["ls"], None).unwrap(), "mail/work\n");
    cli.run(&["restore", "mail/work", "--index", "0"], None)
        .unwrap();
    assert_eq!(cli.read("mail/work").unwrap(), "first");
    cli.run(&["restore", "old/login", "--index", "0"], None)
        .unwrap();
    assert_eq!(cli.read("old/login").unwrap(), "bye");

    // The store it replaced is kept whole, and a second rekey has nothing to do
    let kept = std::fs::read_dir(cli.path().join("classic"))
        .unwrap()
        .count();
    assert_eq!(kept, 1);
    let again = cli.run(&["rekey"], Some("y\n")).unwrap_err();
    assert!(again.contains("already has a post-quantum key"), "{again}");
}

#[test]
#[cfg_attr(
    not(feature = "mock-enclave"),
    ignore = "needs --features mock-enclave"
)]
fn a_rekey_under_a_running_broker_keeps_reads_working() {
    let bound = Bound::new();
    assert_eq!(bound.read("demo/one").unwrap(), "value-one");

    bound.run(&["rekey"], Some("y\n")).unwrap();

    assert!(recipient(bound.cli.path()).starts_with("age1pq1"));
    assert_eq!(bound.read("demo/one").unwrap(), "value-one");
    assert_eq!(bound.read("demo/two").unwrap(), "value-two");
    // The Enclave wrap is the new key's, and it is where a copy never takes it
    let local: Vec<String> = std::fs::read_dir(bound.cli.path().join("wraps-local"))
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    assert!(
        local.iter().any(|name| name.starts_with("se-")),
        "{local:?}"
    );
    let synced: Vec<String> = std::fs::read_dir(bound.cli.path().join("wraps"))
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    assert_eq!(synced, ["recipient"]);
}

/// A swap that was cut off leaves the store between two keys, so every other command says so
#[test]
fn every_command_but_rekey_refuses_a_store_mid_swap() {
    let remote = tempfile::tempdir().unwrap();
    let cli = Cli::new();
    cli.run(&["add", "mail/work"], Some("v")).unwrap();
    cli.note(
        &["sync", "--enable"],
        Some(&format!("2\n{}\n", remote.path().display())),
    );
    let ready = cli.path().join("rekey/ready");
    std::fs::create_dir_all(ready.parent().unwrap()).unwrap();
    std::fs::write(&ready, "7").unwrap();

    for args in [&["ls"][..], &["sync"], &["init"], &["add", "x/y"]] {
        let refused = cli.run(args, Some("v")).unwrap_err();
        assert!(refused.contains("passbox rekey"), "{args:?}: {refused}");
    }
    assert!(cli.read("mail/work").unwrap_err().contains("passbox rekey"));

    cli.run(&["rekey"], None).unwrap();
    assert_eq!(cli.read("mail/work").unwrap(), "v");
}

/// What another machine wrote to the copy is pulled before the rekey, so the rewrite cannot beat it
#[test]
fn a_rekey_brings_the_copy_in_first() {
    let remote = tempfile::tempdir().unwrap();
    let (one, two) = (Cli::new(), Cli::empty());
    one.run(&["add", "mail/work"], Some("first")).unwrap();
    one.note(
        &["sync", "--enable"],
        Some(&format!("2\n{}\n", remote.path().display())),
    );
    two.sync(remote.path());
    std::thread::sleep(Duration::from_millis(1100));
    two.run(&["add", "bank/new"], Some("from-two")).unwrap();
    two.sync(remote.path());

    one.note(&["rekey"], Some("y\n"));

    assert_eq!(one.read("bank/new").unwrap(), "from-two");
    assert_eq!(one.read("mail/work").unwrap(), "first");
}

/// The pull before a rekey is what shows a second Mac's wrap, so the check runs after it
#[test]
fn a_rekey_refuses_a_second_mac_that_the_copy_brings_in() {
    let remote = tempfile::tempdir().unwrap();
    let cli = Cli::new();
    cli.run(&["add", "mail/work"], Some("v")).unwrap();
    cli.note(
        &["sync", "--enable"],
        Some(&format!("2\n{}\n", remote.path().display())),
    );
    std::fs::write(remote.path().join("wraps/se-othermac.json"), "{}").unwrap();

    let refused = cli.run(&["rekey"], Some("y\n")).unwrap_err();
    assert!(refused.contains("also bound to othermac"), "{refused}");
    assert!(!recipient(cli.path()).starts_with("age1pq1"));
    assert!(!cli.path().join("rekey").exists());
    assert!(remote.path().join("wraps/se-othermac.json").exists());
    assert_eq!(cli.read("mail/work").unwrap(), "v");
}
