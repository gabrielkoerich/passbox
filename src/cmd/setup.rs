//! Ways into the store: init, a recovery passphrase, a YubiKey, another Mac, and where sync copies go.

#[cfg(feature = "host")]
use super::git::{ensure_store_gitignore, git_push, git_quietly, written};
use crate::crypto::StoreKey;
#[cfg(feature = "host")]
use crate::store::Rekeyed;
use crate::store::Store;
#[cfg(feature = "host")]
use crate::unlock;
use crate::{ask, headless};
#[cfg(feature = "host")]
use crate::{sync, yubikey};
#[cfg(feature = "host")]
use anyhow::Context;
use anyhow::{Result, bail};
use secrecy::SecretString;
#[cfg(feature = "host")]
use std::path::PathBuf;

const MIN_PASSPHRASE: usize = 12;

#[cfg(feature = "host")]
pub(crate) fn run_sync(store: &Store, remote: Option<&str>) -> Result<()> {
    // A machine joining takes its whole store from the copy, so it adopts nothing unsealed in it
    let joining = !store.is_initialised();
    // An empty directory is a machine joining, and the wrap it needs arrives with the pull
    if store.is_initialised() && !store.has_portable_wrap() {
        if store.is_hybrid() {
            bail!(
                "sync is off. No other machine could open this store, because nothing that opens \
                 it leaves this Mac. Add a recovery passphrase first: `passbox sync --enable`."
            );
        }
        bail!(
            "sync is off. No other machine could open this store, because the key is held by \
             this Mac's Secure Enclave alone. Add a way in first: `passbox sync --enable` for \
             a recovery passphrase, or `passbox yubikey-add` for a token."
        );
    }

    let sync::Destination { kind, target } = match remote {
        Some(given) => sync::Destination::guess(given),
        None => sync::default_destination(store)?,
    };
    let copied = copy(store, &kind, &target);
    // Joining even when the copy was cut off, so the next unlock adopts nothing unsealed it brought
    if joining && store.is_initialised() {
        store.join()?;
    }
    copied
}

#[cfg(feature = "host")]
fn copy(store: &Store, kind: &sync::Kind, remote: &str) -> Result<()> {
    match kind {
        // git carries its own history, so there is no directory to copy into
        sync::Kind::Git => git_push(store),
        sync::Kind::Rclone => {
            sync::sync_via_rclone(store, remote)?;
            git_push(store);
        }
        sync::Kind::Directory => {
            let report = sync::sync(store, std::path::Path::new(remote))?;
            eprintln!(
                "{} sent, {} received, {remote}",
                report.pushed, report.pulled
            );
            git_push(store);
        }
    }
    Ok(())
}

/// What `init --post-quantum` asks for, the hybrid store key
#[derive(Clone, Copy)]
pub(crate) struct PostQuantum;

pub(crate) fn init(store: &Store, asked: Option<PostQuantum>) -> Result<()> {
    let key = &match asked {
        Some(PostQuantum) => store.init_hybrid()?,
        None => store.init()?,
    };
    eprintln!("store ready at {}", store.dir.display());
    // A Mac joining later compares this, and a replacement Mac has nothing else to compare it with
    eprintln!("its key is {}, keep a note of it", key.to_public());

    // Without an Enclave there is nothing holding the key, so a passphrase is the only option
    #[cfg(not(feature = "host"))]
    let bound = false;
    #[cfg(feature = "host")]
    let bound = bind_machine(store, key);
    if headless() || !bound {
        new_passphrase(store, key)?;
    } else {
        eprintln!();
        eprintln!("This store opens on this Mac only. Lose it and the secrets are gone.");
        eprintln!("`passbox sync --enable` adds a passphrase and a copy on another machine.");
    }
    Ok(())
}

#[cfg(feature = "host")]
pub(crate) fn enable_sync(store: &Store) -> Result<()> {
    // How the copy is opened and where it goes are separate questions
    if store.has_portable_wrap() {
        eprintln!("the store already has a wrap that opens it elsewhere");
        return choose_remote(store);
    }

    eprintln!("Syncing puts a copy of this store where another machine can read it.");
    // A YubiKey holds a P-256 key, so its wrap would be the weak way into a post-quantum copy
    if store.is_hybrid() {
        eprintln!("That copy needs a way in, and for a post-quantum store that is a passphrase.");
        let key = unlock(store, "turn on sync")?;
        new_passphrase(store, &key)?;
        eprintln!("sync is on, wraps/recovery.age now travels with the store");
        return choose_remote(store);
    }
    eprintln!("That copy needs a way in. Two choices:");
    eprintln!();
    eprintln!("  1) A YubiKey. Nothing in the copy can be attacked, and you keep the token.");
    eprintln!("  2) A passphrase. Works anywhere, and anyone holding the copy can grind it.");
    eprintln!();
    eprint!("Which? [1/2] ");

    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    match answer.trim() {
        "1" => enable_with_yubikey(store)?,
        "2" => {
            let key = unlock(store, "turn on sync")?;
            new_passphrase(store, &key)?;
            eprintln!("sync is on, wraps/recovery.age now travels with the store");
        }
        other => bail!("expected 1 or 2, got {other}"),
    }
    choose_remote(store)
}

/// Asked once and remembered, so a later bare `passbox sync` cannot surprise you with iCloud
#[cfg(feature = "host")]
fn choose_remote(store: &Store) -> Result<()> {
    if let Some(moved) = sync::migrate(store)? {
        eprintln!(
            "{} now names {}, the old remote file is gone",
            sync::config_path(store).display(),
            moved.target
        );
        return Ok(());
    }

    // Only `sync --enable` reaches here, so a destination already set is one to offer changing
    // A broken file is one to replace, so it does not block choosing again
    if let Some(already) = sync::configured(store).unwrap_or(None) {
        eprintln!("copies currently go to {}", already.target);
        eprint!("Change that? [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
            return Ok(());
        }
    }

    eprintln!();
    eprintln!("Where should the copy go?");
    eprintln!();
    eprintln!("  1) iCloud Drive, a folder on this Mac that Apple replicates");
    eprintln!("  2) A directory you name, such as a USB stick or Dropbox");
    eprintln!("  3) A git remote, which also gives you history");
    eprintln!("  4) An rclone remote, for S3, B2, Drive and the rest");
    eprintln!();
    eprint!("Which? [1/2/3/4] ");

    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;

    let engine = match answer.trim() {
        "1" => sync::Engine::Icloud { directory: None },
        "2" => {
            let dir = prompt("directory: ")?;
            let path = match (dir.strip_prefix("~/"), std::env::var_os("HOME")) {
                (Some(rest), Some(home)) => std::path::Path::new(&home)
                    .join(rest)
                    .to_string_lossy()
                    .to_string(),
                _ => dir,
            };
            sync::Engine::Directory { path }
        }
        "3" => sync::Engine::Git {
            remote: prompt("git remote, such as git@github.com:you/passbox-store.git: ")?,
        },
        "4" => sync::Engine::Rclone {
            remote: prompt("rclone remote, such as b2:passbox: ")?,
        },
        other => bail!("expected 1 to 4, got {other}"),
    };

    // Checked before anything is created, so a bad answer leaves no folder or repo behind
    let destination = engine.resolve()?;
    match destination.kind {
        sync::Kind::Directory => std::fs::create_dir_all(&destination.target)?,
        sync::Kind::Git => {
            ensure_store_gitignore(store)?;
            git_quietly(store, &["init"]);
            git_quietly(store, &["remote", "add", "origin", &destination.target]);
        }
        sync::Kind::Rclone => {}
    }
    sync::choose(store, engine)?;
    eprintln!(
        "copies go to {}, set in {}",
        destination.target,
        sync::config_path(store).display()
    );
    Ok(())
}

#[cfg(feature = "host")]
fn prompt(label: &str) -> Result<String> {
    eprint!("{label}");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let answer = answer.trim().to_string();
    if answer.is_empty() {
        bail!("nothing given");
    }
    Ok(answer)
}

#[cfg(feature = "host")]
fn enable_with_yubikey(store: &Store) -> Result<()> {
    let recipient = new_token(store)?;
    let key = unlock(store, "turn on sync with a YubiKey")?;
    let total = wrap_with(store, &key, recipient)?;
    eprintln!("sync is on, and the copy is useless without one of those {total} token(s)");
    eprintln!("add a second with `passbox yubikey-add`, or losing it loses the way back");
    Ok(())
}

/**
 * The plugged token the store does not hold yet. Setup runs only when no plugged token has an
 * identity, since generating on a token already added spends a slot and backs up nothing
 **/
#[cfg(feature = "host")]
fn new_token(store: &Store) -> Result<String> {
    yubikey::offer_install()?;
    let stored = store.yubikey_recipients();

    let plugged = yubikey::recipients()?;
    let found = if plugged.is_empty() {
        set_up_token()?;
        yubikey::recipients()?
    } else {
        plugged
    };
    let seen = found.len();
    let found = yubikey::not_added(found, &stored);
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    yubikey::choose(
        found,
        seen,
        terminal.then_some(|| {
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            Ok(answer)
        }),
    )
}

#[cfg(feature = "host")]
fn set_up_token() -> Result<()> {
    eprintln!("No age identity on the token yet. Generating one uses a PIV slot.");
    match yubikey::piv_slots_in_use() {
        Some(slots) if !slots.is_empty() => {
            eprintln!("The PIV applet already holds:");
            for slot in &slots {
                eprintln!("  {slot}");
            }
            eprintln!("A free slot is used, and your OpenPGP keys are a separate applet.");
        }
        Some(_) => eprintln!("The PIV applet is empty, and OpenPGP is a separate applet."),
        None => eprintln!("Could not read the PIV applet. Install ykman to check it first."),
    }
    // Fail here rather than after the plugin has asked for a PIN it cannot use
    yubikey::management_key_is_supported()?;
    eprint!("Generate one now? [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
        bail!("run `age-plugin-yubikey --generate` when ready, then try again");
    }
    yubikey::offer_to_stop_scdaemon()?;
    yubikey::generate()
}

/// Sync needs this: no other machine can open the store without it
fn new_passphrase(store: &Store, key: &StoreKey) -> Result<()> {
    let pass = fresh_passphrase()?;
    store.create_recovery_wrap_with_factor(key, SecretString::from(pass), test_work_factor())
}

fn fresh_passphrase() -> Result<String> {
    let pass = ask("recovery passphrase: ")?;
    if pass.chars().count() < MIN_PASSPHRASE {
        bail!("use at least {MIN_PASSPHRASE} characters, a copy of this leaves the Mac");
    }
    if !headless() && ask("again: ")? != pass {
        bail!("passphrases do not match");
    }
    Ok(pass)
}

/// Only a debug build will weaken the KDF, so a release binary cannot be talked into it
fn test_work_factor() -> Option<u8> {
    #[cfg(debug_assertions)]
    {
        std::env::var("PASSBOX_SCRYPT_LOG_N")
            .ok()
            .and_then(|v| v.parse().ok())
    }
    #[cfg(not(debug_assertions))]
    {
        None
    }
}

/// True when the Enclave took the key. An older Mac or CI cannot, and falls back to a passphrase.
#[cfg(feature = "host")]
fn bind_machine(store: &Store, key: &StoreKey) -> bool {
    if headless() {
        return false;
    }
    match store.create_se_wrap(key) {
        Ok(()) => {
            eprintln!("bound to this Mac, reads will ask for your fingerprint");
            true
        }
        Err(e) => {
            eprintln!("no Secure Enclave here ({e:#}), reads will ask for the passphrase");
            false
        }
    }
}

/**
 * A YubiKey wrap replaces the passphrase for recovery. Nothing in a synced copy can then be
 * attacked offline, because the private half never leaves the token
 **/
#[cfg(feature = "host")]
pub(crate) fn yubikey_add(store: &Store, recipient: Option<&str>) -> Result<()> {
    let recipient = match recipient {
        Some(r) => {
            yubikey::offer_install()?;
            r.to_string()
        }
        None => new_token(store)?,
    };
    let key = unlock(store, "wrap the store key to a YubiKey")?;
    let total = wrap_with(store, &key, recipient.clone())?;
    eprintln!("wrapped to {recipient}");
    if store.is_hybrid() {
        eprintln!("{total} token(s) can now open this store on this Mac, the wrap does not sync");
    } else {
        eprintln!("{total} token(s) can now open this store on any machine");
        if total == 1 {
            eprintln!("add a second with `passbox yubikey-add`, or losing it loses the way back");
        }
    }
    check_token(store, &key, &recipient)
}

/* The list syncs, so before the store key is wrapped to it a person sees every token it names,
unless its seal shows this store wrote it */
#[cfg(feature = "host")]
fn wrap_with(store: &Store, key: &StoreKey, recipient: String) -> Result<usize> {
    let (mut all, sealed) = store.yubikey_list(key)?;
    if !all.contains(&recipient) {
        all.push(recipient);
    }
    if !sealed && all.len() > 1 {
        confirm_tokens(&all)?;
    }
    store.wrap_to_yubikeys(key, &all)?;
    Ok(all.len())
}

/// Opens the wrap with the new token alone, the one proof that it is a way back
#[cfg(feature = "host")]
fn check_token(store: &Store, key: &StoreKey, recipient: &str) -> Result<()> {
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Ok(());
    }
    eprint!("Check the new token now? Unplug every other YubiKey first. [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
        return Ok(());
    }

    // The plugin opens with whichever token it finds, so a second one would pass for this one
    let plugged = yubikey::recipients()?;
    if plugged.len() != 1 || plugged[0].recipient != recipient {
        bail!("plug in only the new token, then run `passbox yubikey-add {recipient}` again");
    }
    eprintln!("Touch the YubiKey.");
    if store.unlock_with_yubikey()?.to_public() != key.to_public() {
        bail!("the new token opened a different key, do not rely on it");
    }
    eprintln!("the new token opens this store");
    Ok(())
}

/**
 * Replaces the store key with age's post-quantum hybrid and writes every secret again under it.
 * Opt-in, since it costs a larger file per secret and a passphrase as the only way into a copy.
 * Copies made before it still open with the old key, so a rekey protects what is written after
 **/
#[cfg(feature = "host")]
pub(crate) fn rekey(store: &Store) -> Result<()> {
    if store.rekey_pending() {
        let _lock = store.rekey_lock()?;
        let kept = store.finish_rekey()?;
        eprintln!("finished the rekey that was cut off");
        eprintln!("the store it replaced is in {}", kept.display());
        return Ok(());
    }
    let _lock = store.rekey_lock()?;
    store.abandon_unready_rekey()?;
    if store.is_hybrid() {
        bail!("this store already has a post-quantum key");
    }
    let others = store.other_machines();
    if !others.is_empty() {
        bail!(
            "this store is also bound to {}. A rekey does not carry another Mac across yet, so \
             nothing was changed",
            others.join(", ")
        );
    }

    eprintln!("This replaces the store key with a post-quantum one, ML-KEM-768 with X25519.");
    eprintln!("Every secret and version is written again, and the old store is kept beside it.");
    eprintln!("Approved projects, plugin and SSH windows and an enrolled phone are asked again.");
    eprintln!("Any other machine that opens this store, with the passphrase or a YubiKey, will");
    eprintln!("refuse it afterwards. Stop using the store there first.");
    if !matches!(
        prompt("Go ahead? [y/N] ")?.to_lowercase().as_str(),
        "y" | "yes"
    ) {
        bail!("nothing was changed");
    }

    // What another machine wrote to the copy comes in first, or the rewritten files would beat it
    match sync::configured(store) {
        Ok(Some(copy)) if copy.kind == sync::Kind::Directory => {
            sync::sync(store, std::path::Path::new(&copy.target))
                .context("could not bring the copy in first, so nothing was changed")?;
        }
        Ok(Some(_)) => eprintln!("Run `passbox sync` first if another machine wrote to the copy."),
        _ => {}
    }
    // Again, since the pull is what brings another Mac's wrap in
    let others = store.other_machines();
    if !others.is_empty() {
        bail!(
            "the copy shows this store is also bound to {}, so nothing was changed",
            others.join(", ")
        );
    }
    let old = unlock(store, "replace the store key with a post-quantum one")?;
    // Everything a person types is asked before any file is written
    let pass = if store.has_recovery_wrap() {
        let pass = ask("recovery passphrase: ")?;
        store.unlock_with_passphrase(SecretString::from(pass.clone()))?;
        Some(pass)
    } else if store.has_portable_wrap() {
        eprintln!("A YubiKey wrap is opened by a P-256 key, so from now on it stays on this Mac.");
        eprintln!("The synced copy needs a passphrase in its place.");
        Some(fresh_passphrase()?)
    } else {
        None
    };
    let tokens = if store.has_yubikey_wrap() {
        let (all, sealed) = store.yubikey_list(&old)?;
        if !sealed && !all.is_empty() {
            confirm_tokens(&all)?;
        }
        all
    } else {
        Vec::new()
    };

    let new = StoreKey::generate_hybrid();
    let swapped = stage_and_swap(store, &old, &new, &tokens, pass);
    if swapped.is_err() {
        // What a failed rekey staged holds the new key's wraps, so it does not stay on disk
        let _ = store.abandon_unready_rekey();
    }
    let (done, kept) = swapped?;

    eprintln!(
        "rekeyed {} secrets, {} versions and {} tombstones",
        done.secrets, done.versions, done.tombstones
    );
    if done.unopened > 0 {
        eprintln!(
            "{} files did not open with the old key and were copied as they were",
            done.unopened
        );
    }
    eprintln!("the store's key is now {}", new.to_public());
    eprintln!("the store it replaced is in {}", kept.display());
    eprintln!("Check your secrets open, then trash that folder: it still opens with the old key.");
    eprintln!("An enrolled phone held the old key, so run `passbox phone add` again.");
    written(store, "rekey the store");
    Ok(())
}

/// A client holds no Enclave wrap to make again, so its store is rekeyed on a Mac
#[cfg(not(feature = "host"))]
pub(crate) fn rekey(_: &Store) -> Result<()> {
    bail!("this build cannot rekey a store, run `passbox rekey` on a Mac")
}

#[cfg(feature = "host")]
fn stage_and_swap(
    store: &Store,
    old: &StoreKey,
    new: &StoreKey,
    tokens: &[String],
    pass: Option<String>,
) -> Result<(Rekeyed, PathBuf)> {
    let (staged, done) = store.begin_rekey(old, new)?;
    if store.has_se_wrap() {
        staged.create_se_wrap(new)?;
    }
    if !tokens.is_empty() {
        staged.wrap_to_yubikeys(new, tokens)?;
    }
    if let Some(pass) = pass {
        staged.create_recovery_wrap_with_factor(
            new,
            SecretString::from(pass.clone()),
            test_work_factor(),
        )?;
        staged.check_recovery_wrap(SecretString::from(pass), new)?;
    }
    // Each new wrap is opened before the old store is retired, a YubiKey's aside, which needs a touch
    if store.has_se_wrap() {
        staged.check_se_wrap(new, "check the new store key opens on this Mac")?;
    }
    let kept = store.commit_rekey(&staged, old, new)?;
    Ok((done, kept))
}

#[cfg(feature = "host")]
fn confirm_tokens(all: &[String]) -> Result<()> {
    eprintln!("The store key will be wrapped to every one of these YubiKeys:");
    for one in all {
        eprintln!("  {one}");
    }
    if !matches!(
        ask("Are all of them yours? [y/N] ")?
            .trim()
            .to_lowercase()
            .as_str(),
        "y" | "yes"
    ) {
        bail!("nothing was wrapped");
    }
    Ok(())
}

#[cfg(feature = "host")]
pub(crate) fn machine_add(store: &Store) -> Result<()> {
    if store.has_se_wrap() {
        bail!(
            "this Mac is already bound, its wrap is {}",
            store.se_wrap_path().display()
        );
    }
    /* This Mac takes the store from a copy, which may hold a wrap anyone could have made for a key of
    their own. Only a person comparing the key with a Mac already using the store can tell, so it is
    shown and confirmed before it is pinned, and nothing unsealed in the copy is adopted */
    eprintln!("This store's key is {}", store.fingerprint()?);
    eprintln!(
        "It must match `cat ~/.passbox/recipient.pin` on a Mac already using it, or the key `init` showed."
    );
    if !matches!(
        ask("Same key? [y/N] ")?.trim().to_lowercase().as_str(),
        "y" | "yes"
    ) {
        bail!("not bound, the store key did not match");
    }
    store.join()?;
    let key = if store.has_yubikey_wrap() && yubikey::installed() {
        eprintln!("Touch the YubiKey to bind this Mac.");
        store.unlock_with_yubikey()?
    } else {
        eprintln!("Binding this Mac needs the recovery passphrase once.");
        store.unlock_with_passphrase(SecretString::from(ask("recovery passphrase: ")?))?
    };
    /* A copy last written by passbox 2.4.1 or older has no seal, and one whose sync was cut off has
    some. So has one someone planted files in or took seals out of, which only the person can tell
    by the names, so they are shown before anything is adopted */
    let (unsealed, any_sealed) = store.by_seal(&key)?;
    if !unsealed.is_empty() {
        if any_sealed {
            eprintln!(
                "{} secrets in this copy are not sealed. A backup whose sync was cut off looks like \
                 this, and so does one someone planted files in:",
                unsealed.len()
            );
        } else {
            eprintln!(
                "None of the {} secrets in this copy is sealed. A copy last written by passbox 2.4.1 \
                 or older looks like this, and so does one whose seals someone took out:",
                unsealed.len()
            );
        }
        // A planted copy of a real name is the one to doubt, and escaping stops a name rewriting the prompt
        let sealed: Vec<String> = store
            .secrets(&key)?
            .into_iter()
            .map(|(_, s)| s.name.clone())
            .collect();
        for (_, secret) in &unsealed {
            let twin = if sealed.contains(&secret.name) {
                "  (a sealed secret already has this name)"
            } else {
                ""
            };
            eprintln!("  {:?}{twin}", secret.name);
        }
        if !matches!(
            ask(&format!(
                "Are all {} of these yours? Adopt them? [y/N] ",
                unsealed.len()
            ))?
            .trim()
            .to_lowercase()
            .as_str(),
            "y" | "yes"
        ) {
            bail!("not bound and nothing adopted, run `passbox machine add` again to choose again");
        }
        store.seal_files(&unsealed, &key, |_| true)?;
    }
    store.create_se_wrap(&key)?;
    eprintln!("bound, reads on this Mac will ask for your fingerprint");
    Ok(())
}
