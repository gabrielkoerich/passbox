//! A phone as a second approver: enrolling it, the request it is shown, and its race with Touch ID.

use super::audit::{Entry, append_audit_to};
use super::caller::Asker;
use super::{Broker, Origin, Request, Shared, UNNAMED, clock};
use crate::crypto::StoreKey;
use crate::store::{self, Store, write_private};
use crate::{project, se, sync};
use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// How long `passbox phone add` waits for the phone to dial in with the code
pub(crate) const ENROLL_SECS: u64 = 120;
/// Wrong codes before the window closes, so six digits cannot be walked
const ENROLL_TRIES: u8 = 5;
/// Seconds Touch ID goes unanswered before the phone is asked as well
const DEFAULT_DELAY_SECS: u64 = 10;
/// Seconds the phone has when it is the only approver, as with the lid closed
const DEFAULT_TIMEOUT_SECS: u64 = 60;
/// The longest `delay` or `timeout` may be, so a stray number in the config cannot overflow a deadline
const MAX_TIMING_SECS: u64 = 86_400;
/// How often a waiting prompt checks that whoever asked is still there
const ASKER_CHECK: Duration = Duration::from_secs(1);
/// How long the next prompt waits after one whose caller hung up
const SWAP_PAUSE: Duration = Duration::from_secs(1);
/// The longest a phone may hold one `pending` call open, so an idle app is one connection in a while
const MAX_HOLD_SECS: u64 = 30;
/// Why a prompt ended with nobody left to answer to
const HUNG_UP: &str = "the caller hung up before an answer";
/// What the audit log names in place of a secret for a line about the phone itself
pub(crate) const SUBJECT: &str = "<phone>";

/**
 * The store key under a key in the phone's Secure Enclave, sealed the way the Mac's own wrap is.
 * What is sealed is the key masked with `mask`, which never leaves this file, so the phone only
 * ever holds a masked copy. Deleting the file deletes the mask, which is the whole of removing the
 * phone, even one that kept the ciphertext from a `pending` reply
 **/
#[derive(Serialize, Deserialize)]
pub(crate) struct PhoneWrap {
    /// The tailnet node as `tailscale whois` named it at enrollment, which every later call must match
    pub(crate) node: String,
    public_key: String,
    ephemeral: String,
    ciphertext: String,
    /// SHA-256 of the bearer the phone presents, so this file cannot be replayed as the phone
    token: String,
    /// Hex bytes the store key is masked with, by exclusive or, before it is sealed to the phone
    mask: String,
    /// Set once the phone answers its test round, and no prompt asks a phone before that
    pub(crate) proved: bool,
    /// Where the broker asks for a notification, once the app has registered with the relay
    #[serde(default, skip_serializing_if = "Option::is_none")]
    push: Option<Push>,
    added: u64,
}

/// The relay that wakes the phone, and the id and secret the relay gave it. They let the broker
/// make the phone buzz and nothing else, so they sit in the wrap, which is never synced
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
struct Push {
    relay: String,
    id: String,
    secret: String,
}

impl Push {
    fn from(request: &Request) -> Result<Self> {
        let relay = param(request, "relay")?.trim_end_matches('/');
        // A relay on loopback carries nothing off the Mac, which is how the tests run one
        if !(relay.starts_with("https://") || relay.starts_with("http://127.0.0.1:")) {
            bail!("the relay must be an https address");
        }

        let id = param(request, "id")?;
        let secret = param(request, "secret")?;
        let hex = |text: &str, len: usize| {
            text.len() == len && text.bytes().all(|b| b.is_ascii_hexdigit())
        };
        if !hex(id, 32) || !hex(secret, 64) {
            bail!("the relay id and secret are not the relay's own");
        }

        Ok(Push {
            relay: relay.to_string(),
            id: id.to_string(),
            secret: secret.to_string(),
        })
    }
}

impl PhoneWrap {
    /// None when no phone is enrolled, which leaves every prompt exactly as it was
    pub(crate) fn load(store: &Store) -> Option<Self> {
        let raw = std::fs::read(store.phone_wrap_path()).ok()?;
        match serde_json::from_slice(&raw) {
            Ok(wrap) => Some(wrap),
            Err(e) => {
                eprintln!("{} ignoring an unreadable phone wrap: {e}", clock());
                None
            }
        }
    }

    /// The enrolled phone, if it has proved it can approve
    fn approver(store: &Store) -> Option<Self> {
        PhoneWrap::load(store).filter(|wrap| wrap.proved)
    }

    fn save(&self, store: &Store) -> Result<()> {
        write_private(&store.phone_wrap_path(), &serde_json::to_vec(self)?)
    }

    /// The store key from what the phone opened, with this wrap's mask taken off
    fn unmask(&self, opened: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mask = Zeroizing::new(hex::decode(&self.mask).context("the phone wrap's mask")?);
        if mask.len() != opened.len() {
            bail!("the phone opened something the length of no store key");
        }
        Ok(Zeroizing::new(
            opened.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect(),
        ))
    }
}

/// `[phone]` in `config.toml`: when the phone is asked, and how long it has when it is alone
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Timing {
    pub(crate) delay: Duration,
    timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            delay: Duration::from_secs(DEFAULT_DELAY_SECS),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        }
    }
}

impl Timing {
    pub(crate) fn read(store: &Store) -> Result<Self> {
        let path = sync::config_path(store);
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Ok(Timing::default());
        };
        Timing::parse(&text).with_context(|| format!("{} is not valid", path.display()))
    }

    fn parse(text: &str) -> Result<Self> {
        let config: toml::Table = toml::from_str(text)?;
        let mut timing = Timing::default();
        let Some(phone) = config.get("phone") else {
            return Ok(timing);
        };
        for (key, value) in phone.as_table().context("phone must be a table")? {
            let secs = value
                .as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .with_context(|| format!("phone.{key} must be a number of seconds"))?;
            match key.as_str() {
                "delay" | "timeout" if secs > MAX_TIMING_SECS => {
                    bail!("phone.{key} is at most {MAX_TIMING_SECS} seconds")
                }
                "delay" => timing.delay = Duration::from_secs(secs),
                "timeout" if secs > 0 => timing.timeout = Duration::from_secs(secs),
                "timeout" => bail!("phone.timeout must be at least a second"),
                other => bail!("unknown key phone.{other}, the keys are delay and timeout"),
            }
        }
        Ok(timing)
    }
}

/// What ends a wait: the Mac's own prompt, or the phone
enum Event {
    Mac(Result<StoreKey>),
    Phone(Result<StoreKey>),
}

/// The one request a phone can see. A prompt holds the broker's lock, so there is never a second
struct Pending {
    id: String,
    reason: String,
    since: u64,
    /// Made for this request alone. The phone seals the store key to its public half
    secret: StaticSecret,
    answer: Sender<Event>,
}

/// An open `passbox phone add`
struct Enrolling {
    code: String,
    until: u64,
    tries: u8,
}

/// Reachable without the broker's lock, which a waiting prompt holds, so the phone is never stuck
/// behind the request it is answering
#[derive(Default)]
pub(super) struct Phones {
    pending: Mutex<Option<Pending>>,
    /// Signalled when a request appears, for a phone holding a `pending` call open
    arrived: Condvar,
    enrolling: Mutex<Option<Enrolling>>,
}

/**
 * The answer travels in a box only this request's key opens: X25519 with a key the phone makes
 * for the one message, HKDF-SHA256 salted with both public keys and bound to the request id, then
 * ChaCha20-Poly1305 with the id as associated data. The nonce is zero because the key is used once.
 * The tailnet already encrypts the hop. This holds when the answer travels some other way
 **/
fn open_box(
    secret: &StaticSecret,
    id: &str,
    ephemeral: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let theirs: [u8; 32] = ephemeral
        .try_into()
        .map_err(|_| anyhow!("the answer's key is not 32 bytes"))?;
    let shared = secret.diffie_hellman(&PublicKey::from(theirs));
    if !shared.was_contributory() {
        bail!("the answer's key is not a usable point");
    }
    let mut salt = theirs.to_vec();
    salt.extend_from_slice(PublicKey::from(secret).as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
        .expand(format!("passbox-phone-v1 {id}").as_bytes(), &mut *key)
        .map_err(|_| anyhow!("could not derive the answer's key"))?;
    ChaCha20Poly1305::new(Key::from_slice(&*key))
        .decrypt(
            &Nonce::default(),
            Payload {
                msg: sealed,
                aad: id.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("the answer does not open, it was sealed for another request"))
}

/// The code the app shows while it pairs, so the owner can tell its key from one a local process sent
fn fingerprint(public_key: &[u8]) -> String {
    Sha256::digest(public_key)[..3]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn param<'a>(request: &'a Request, key: &str) -> Result<&'a str> {
    request
        .params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .with_context(|| format!("the request has no {key}"))
}

/**
 * The enrolled phone's name, for a call from the address it enrolled with that `tailscale whois`
 * could not name. Since 1.106.3 the Tailscale CLI on macOS runs only for the admin group, so a
 * broker under a standard user never gets a name. The node label ends with the address, which the
 * PROXY header gives without the CLI. The bearer is still checked, so this names a caller and
 * admits nothing. What is lost is the control plane's word that the address still belongs to the
 * same node
 **/
pub(super) fn known(store: &Store, peer: std::net::IpAddr) -> Option<String> {
    let wrap = PhoneWrap::load(store)?;
    enrolled_from(&wrap.node, peer).then_some(wrap.node)
}

/// A node label is `name (owner, address)` or `name (address)`, so the address closes it
fn enrolled_from(node: &str, peer: std::net::IpAddr) -> bool {
    node.ends_with(&format!(", {peer})")) || node.ends_with(&format!(" ({peer})"))
}

/// The enrolled phone, when the call comes from its node and carries its bearer. The node is
/// the half the control plane vouches for, and the bearer is the half a forged header lacks
fn enrolled(store: &Store, request: &Request, caller: &str) -> Result<PhoneWrap> {
    let wrap = PhoneWrap::load(store).context("no phone is enrolled on this Mac")?;
    if wrap.token != project::hash(request.token.as_bytes()) {
        bail!("this is not the phone enrolled on this Mac");
    }
    // A failed whois says nothing about the pairing, so it must not read as a changed phone
    if caller.starts_with(UNNAMED) {
        bail!("tailscale could not name the caller just now, try again");
    }

    if wrap.node != caller {
        bail!(
            "the phone enrolled as {} and now dials in as {caller}, enroll it again",
            wrap.node
        );
    }
    Ok(wrap)
}

/// No request is waiting any more, which also ends a `pending` call held open on the old one
fn withdraw(phones: &Phones) {
    *phones.pending.lock().expect("pending") = None;
    phones.arrived.notify_all();
}

/// Every phone step, none of which waits on the broker's lock except enrolling, which prompts
pub(super) fn handle(
    shared: &Shared,
    request: &Request,
    caller: &str,
    origin: Origin,
) -> Result<String> {
    match (request.action.as_str(), origin) {
        ("open", Origin::Local) => open(shared),
        ("test", Origin::Local) => shared.broker.lock().expect("broker").test_phone(),
        ("enroll", Origin::Tailnet) => enroll(shared, request, caller),
        ("pending", Origin::Tailnet) => pending(shared, request, caller),
        ("answer", Origin::Tailnet) => {
            let outcome = answer(shared, request, caller);
            match &outcome {
                Ok(_) => eprintln!("{} took the answer from {caller}", clock()),
                Err(e) => eprintln!("{} refused the answer from {caller}: {e:#}", clock()),
            }
            outcome
        }
        ("notify", Origin::Tailnet) => notify(shared, request, caller),
        ("open" | "test", Origin::Tailnet) => bail!("only the Mac itself starts an enrollment"),
        ("enroll" | "pending" | "answer" | "notify", Origin::Local) => {
            bail!("a phone reaches the broker over the tailnet, not this socket")
        }
        (other, _) => bail!("no phone step named {other}"),
    }
}

/// `passbox phone add` opens the window and shows the code this returns
fn open(shared: &Shared) -> Result<String> {
    match PhoneWrap::load(&shared.store) {
        Some(wrap) if wrap.proved => bail!(
            "{} is already enrolled, remove it first with `passbox phone rm`",
            wrap.node
        ),
        // Left by a `phone add` that ended before the proof. It never approved anything
        Some(_) => std::fs::remove_file(shared.store.phone_wrap_path())?,
        None => {}
    }
    let code = format!("{:06}", rand::random::<u32>() % 1_000_000);
    *shared.phones.enrolling.lock().expect("enrolling") = Some(Enrolling {
        code: code.clone(),
        until: store::now() + ENROLL_SECS,
        tries: 0,
    });
    Ok(code)
}

/// The phone's first call: the code from the Mac's terminal and the public half of its new key
fn enroll(shared: &Shared, request: &Request, caller: &str) -> Result<String> {
    // The wrap pins the node's name, so a phone whois cannot name has nothing to be pinned to
    if caller.starts_with(UNNAMED) {
        bail!("tailscale could not name this phone just now, try again");
    }

    let until = {
        let mut slot = shared.phones.enrolling.lock().expect("enrolling");
        let Some(window) = slot.as_mut().filter(|w| store::now() < w.until) else {
            *slot = None;
            bail!("no enrollment is open, run `passbox phone add` on the Mac");
        };
        window.tries += 1;
        if window.tries > ENROLL_TRIES {
            *slot = None;
            bail!("too many wrong codes, run `passbox phone add` again");
        }
        if window.code != param(request, "code")? {
            bail!("that is not the code the Mac is showing");
        }
        let until = window.until;
        // One code enrolls one phone, whether or not the fingerprint that follows is given
        *slot = None;
        until
    };

    let public_key = param(request, "public_key")?;
    // An uncompressed P-256 point, the form the Enclave hands out and the helper seals to
    let Some(raw) = se::unbase64(public_key).filter(|raw| raw.len() == 65 && raw[0] == 4) else {
        bail!("the public key is not an uncompressed P-256 point");
    };
    shared.broker.lock().expect("broker").enroll_phone(
        caller,
        public_key,
        &fingerprint(&raw),
        until,
    )
}

/**
 * What the phone shows and what it needs to answer, or nothing when no prompt is waiting. With
 * `wait` the call stays open that many seconds for the waiting request to differ from `seen`, the
 * id the app has on screen, so an open app hears of a new request or a withdrawn one at once
 * without asking every second, which would also fill the broker's log
 **/
fn pending(shared: &Shared, request: &Request, caller: &str) -> Result<String> {
    let wrap = enrolled(&shared.store, request, caller)?;
    let hold = match param(request, "wait") {
        Ok(secs) => secs
            .parse::<u64>()
            .context("wait is not a number of seconds")?,
        Err(_) => 0,
    };
    let seen = param(request, "seen").ok();
    let (slot, _) = shared
        .phones
        .arrived
        .wait_timeout_while(
            shared.phones.pending.lock().expect("pending"),
            Duration::from_secs(hold.min(MAX_HOLD_SECS)),
            |slot| slot.as_ref().map(|w| w.id.as_str()) == seen,
        )
        .expect("pending");
    let Some(waiting) = slot.as_ref() else {
        return Ok(String::new());
    };
    Ok(serde_json::json!({
        "id": waiting.id,
        "reason": waiting.reason,
        "since": waiting.since,
        "key": se::base64(PublicKey::from(&waiting.secret).as_bytes()),
        "ephemeral": wrap.ephemeral,
        "ciphertext": wrap.ciphertext,
    })
    .to_string())
}

/// The phone's decision. A release carries the store key, which is checked before anything waits on it
fn answer(shared: &Shared, request: &Request, caller: &str) -> Result<String> {
    let wrap = enrolled(&shared.store, request, caller)?;
    let mut slot = shared.phones.pending.lock().expect("pending");
    let gone = || anyhow!("that request is no longer waiting");
    let waiting = slot
        .as_ref()
        .filter(|w| w.id == request.name)
        .ok_or_else(gone)?;

    let event = if request.params.iter().any(|(k, _)| k == "deny") {
        Event::Phone(Err(anyhow!("denied: refused on {}", wrap.node)))
    } else {
        let ephemeral =
            se::unbase64(param(request, "ephemeral")?).context("ephemeral is not base64")?;
        let sealed = se::unbase64(param(request, "sealed")?).context("sealed is not base64")?;
        let opened = open_box(&waiting.secret, &waiting.id, &ephemeral, &sealed)?;
        Event::Phone(Ok(shared.store.key_from_phone(&wrap.unmask(&opened)?)?))
    };
    // Taken only now, so an answer that does not open leaves the request up for a real one
    let waiting = slot.take().ok_or_else(gone)?;
    shared.phones.arrived.notify_all();
    waiting.answer.send(event).map_err(|_| gone())?;
    Ok("ok".to_string())
}

/// The app's relay registration, sent again whenever iOS gives it a new device token. `off`
/// clears it, for a phone whose owner turned notifications off
fn notify(shared: &Shared, request: &Request, caller: &str) -> Result<String> {
    let mut wrap = enrolled(&shared.store, request, caller)?;
    wrap.push = if request.params.iter().any(|(k, _)| k == "off") {
        None
    } else {
        Some(Push::from(request)?)
    };
    wrap.save(&shared.store)?;
    Ok("ok".to_string())
}

/**
 * Asks the relay to make the phone buzz, on a thread of its own so a slow relay never holds the
 * prompt. The request carries the relay's id and secret on stdin, never in argv, and nothing about
 * the read: the phone shows the Mac's own sentence once the owner opens the app
 **/
fn wake(phone: &PhoneWrap) {
    eprintln!(
        "{} waiting for {} to answer in passbox",
        clock(),
        phone.node
    );
    let Some(push) = phone.push.clone() else {
        return;
    };
    let node = phone.node.clone();
    std::thread::spawn(move || {
        let body = serde_json::json!({ "id": push.id, "secret": push.secret }).to_string();
        let outcome = std::process::Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--fail-with-body",
                "--max-time",
                "10",
            ])
            .args([
                "--header",
                "content-type: application/json",
                "--data-binary",
                "@-",
            ])
            .arg(format!("{}/push", push.relay))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(body.as_bytes())?;
                }

                child.wait_with_output()
            });
        match outcome {
            Ok(out) if out.status.success() => eprintln!("{} notified {node}", clock()),
            Ok(out) => eprintln!(
                "{} could not notify {node}: {} {}",
                clock(),
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(e) => eprintln!("{} could not notify {node}: {e}", clock()),
        }
    });
}

fn show(phones: &Phones, phone: &PhoneWrap, reason: &str, answer: Sender<Event>) {
    *phones.pending.lock().expect("pending") = Some(Pending {
        id: store::new_id(),
        reason: reason.to_string(),
        since: store::now(),
        secret: StaticSecret::from(rand::random::<[u8; 32]>()),
        answer,
    });
    phones.arrived.notify_all();
    wake(phone);
}

/**
 * Whoever answers first decides. With a prompt on the Mac the phone is asked after `delay` and
 * both then stay open for as long as the prompt would have, which is until someone answers. With
 * no prompt possible the phone is asked at once and has `timeout`, since nothing on screen says a
 * request is hanging. `asked_after` of None is the phone alone, for the round that proves an
 * enrollment. A caller that hangs up ends the wait, since nothing would receive the answer
 **/
fn wait(
    phones: &Phones,
    phone: &PhoneWrap,
    reason: &str,
    (answers, sender): (&Receiver<Event>, Sender<Event>),
    timing: Timing,
    asked_after: Option<Duration>,
    caller: Option<&Asker>,
) -> Result<(StoreKey, Option<String>)> {
    let mut sender = Some(sender);
    let mut ask = |phones: &Phones| {
        if let Some(sender) = sender.take() {
            show(phones, phone, reason, sender);
        }
    };
    let mut no_sensor = None;
    let mut asked = false;
    let mut deadline = Some(Instant::now() + asked_after.unwrap_or(timing.timeout));
    if asked_after.is_none() {
        ask(phones);
        asked = true;
    }

    loop {
        let left = deadline.map(|at| at.saturating_duration_since(Instant::now()));
        let event = answers.recv_timeout(left.map_or(ASKER_CHECK, |left| left.min(ASKER_CHECK)));
        match event {
            Ok(Event::Mac(Ok(key))) => return Ok((key, None)),
            Ok(Event::Phone(Ok(key))) => return Ok((key, Some(phone.node.clone()))),
            Ok(Event::Mac(Err(e))) if e.downcast_ref::<se::Unavailable>().is_some() => {
                ask(phones);
                asked = true;
                no_sensor = Some(e);
                deadline = Some(Instant::now() + timing.timeout);
            }
            Ok(Event::Mac(Err(e)) | Event::Phone(Err(e))) => return Err(e),
            Err(RecvTimeoutError::Timeout) if caller.is_some_and(Asker::gone) => bail!(HUNG_UP),
            Err(RecvTimeoutError::Timeout) if deadline.is_none_or(|at| Instant::now() < at) => {}
            Err(RecvTimeoutError::Timeout) if !asked => {
                ask(phones);
                asked = true;
                deadline = None;
            }
            Err(RecvTimeoutError::Timeout) => {
                let secs = timing.timeout.as_secs();
                return Err(match no_sensor {
                    Some(e) => anyhow!("{e:#} {} did not answer within {secs}s either", phone.node),
                    None => anyhow!("{} did not answer within {secs}s", phone.node),
                });
            }
            Err(RecvTimeoutError::Disconnected) => bail!("the prompt ended with no answer"),
        }
    }
}

/// The store key and, when it was the phone that released it, the phone's name. With no phone
/// enrolled this is `unlock_with_se` and nothing else
pub(super) fn unlock(
    store: &Store,
    phones: &Phones,
    reason: &str,
    asker: Option<&Asker>,
) -> Result<(StoreKey, Option<String>)> {
    // It may have hung up while another prompt held the broker's lock
    if asker.is_some_and(Asker::gone) {
        bail!(HUNG_UP);
    }

    let Some(phone) = PhoneWrap::approver(store) else {
        return Ok((store.unlock_with_se(reason)?, None));
    };
    // A typo in config.toml must not take Touch ID down with it, so the defaults stand in
    let timing = Timing::read(store).unwrap_or_else(|e| {
        eprintln!("{} using the default phone timing: {e:#}", clock());
        Timing::default()
    });
    let (sender, answers) = channel();
    let mac = sender.clone();
    let prompt = store
        .unlock_with_se_in_background(reason, move |outcome| {
            let _ = mac.send(Event::Mac(outcome));
        })
        // A Mac that cannot start the prompt at all is one the phone answers for, as with the lid shut
        .map_err(|e| {
            let unavailable = se::Unavailable(format!("{e:#}"));
            let _ = sender.send(Event::Mac(Err(unavailable.into())));
        })
        .ok();
    let outcome = wait(
        phones,
        &phone,
        reason,
        (&answers, sender),
        timing,
        Some(timing.delay),
        asker,
    );
    if let Err(e) = &outcome {
        eprintln!("{} nothing released: {e:#}", clock());
    }
    // Whichever lost is taken down, so neither a dialog nor a request outlives the decision
    if let Some(prompt) = prompt {
        prompt.cancel();
    }
    withdraw(phones);
    // A finger already on its way to the dialog that just closed must not land on the next one
    if asker.is_some_and(Asker::gone) {
        std::thread::sleep(SWAP_PAUSE);
    }
    outcome
}

impl Broker {
    /// Touch ID on the Mac and never the phone, since this is what makes a phone an approver
    fn enroll_phone(
        &mut self,
        caller: &str,
        public_key: &str,
        code: &str,
        until: u64,
    ) -> Result<String> {
        // Anything on this Mac can forge the caller's name on loopback, but not the key the phone shows
        let key = self
            .store
            .unlock_with_se(&format!(
                "let {caller} with key {code} approve reads from now on"
            ))
            .map_err(|e| self.refused(caller, &[SUBJECT], e, caller))?;
        // `passbox phone add` has given up by now, so nothing would run the proof or remove a failure
        if store::now() >= until {
            let late = anyhow!("the enrollment window closed before the fingerprint");
            return Err(self.refused(caller, &[SUBJECT], late, caller));
        }

        let mut text = secrecy::ExposeSecret::expose_secret(&key.to_string()).to_string();
        let mask = Zeroizing::new(
            (0..text.len())
                .map(|_| rand::random::<u8>())
                .collect::<Vec<_>>(),
        );
        let masked = Zeroizing::new(
            text.bytes()
                .zip(mask.iter())
                .map(|(a, b)| a ^ b)
                .collect::<Vec<_>>(),
        );
        text.zeroize();
        let sealed = se::seal_to(public_key, &masked)?;

        let token = hex::encode(rand::random::<[u8; 32]>());
        let wrap = PhoneWrap {
            node: caller.to_string(),
            public_key: public_key.to_string(),
            ephemeral: sealed.ephemeral,
            ciphertext: sealed.ciphertext,
            token: project::hash(token.as_bytes()),
            mask: hex::encode(&*mask),
            proved: false,
            push: None,
            added: store::now(),
        };
        wrap.save(&self.store)?;
        // A wrap with no audit line would be an approver nobody can trace, and no phone holds its bearer
        if let Err(e) = self.audit(&key, caller, SUBJECT, "enrolled", caller) {
            let _ = std::fs::remove_file(self.store.phone_wrap_path());
            return Err(e);
        }
        // The names are for the phone to show its owner. Only the bearer is ever sent back
        Ok(serde_json::json!({
            "token": token,
            "mac": store::hostname(),
            "phone": caller,
        })
        .to_string())
    }

    /// One round with the phone alone, so a pairing that cannot approve fails while the owner is
    /// still at the Mac. The key it returns is checked and dropped, it opens nothing here. The
    /// broker settles the outcome itself, so a `phone add` that is interrupted changes nothing
    fn test_phone(&mut self) -> Result<String> {
        let phone = PhoneWrap::load(&self.store).context("no phone is enrolled on this Mac")?;
        let timing = Timing::read(&self.store)?;
        let (sender, answers) = channel();
        let outcome = wait(
            &self.phones,
            &phone,
            "confirm this phone can approve reads",
            (&answers, sender),
            timing,
            None,
            None,
        );
        withdraw(&self.phones);
        if let Err(e) = outcome {
            std::fs::remove_file(self.store.phone_wrap_path())?;
            append_audit_to(
                &self.store,
                &self.store.recipient()?,
                &Entry {
                    agent: &phone.node,
                    secret: SUBJECT,
                    decision: "removed",
                    caller: &phone.node,
                    args: "it did not prove it can approve",
                    ..Entry::default()
                },
            )?;
            return Err(e);
        }
        // Read again, since the app registers for notifications while this round is still open
        let mut fresh = PhoneWrap::load(&self.store).unwrap_or(phone);
        fresh.proved = true;
        fresh.save(&self.store)?;
        Ok(fresh.node)
    }

    /// The line that says a prompt was answered on the phone, ahead of whatever it released
    pub(super) fn approved_on_phone(&self, key: &StoreKey, node: &str, reason: &str) -> Result<()> {
        append_audit_to(
            &self.store,
            &key.to_public(),
            &Entry {
                agent: node,
                secret: SUBJECT,
                decision: "approved on phone",
                caller: node,
                args: reason,
                ..Entry::default()
            },
        )
    }
}

pub(super) type PhoneState = Arc<Phones>;

#[cfg(test)]
mod tests {
    use super::*;

    /// The phone's half of the box, written out here the way the app has to write it
    fn seal(to: &PublicKey, id: &str, plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let ephemeral = StaticSecret::from(rand::random::<[u8; 32]>());
        let public = PublicKey::from(&ephemeral);
        let shared = ephemeral.diffie_hellman(to);
        let mut salt = public.as_bytes().to_vec();
        salt.extend_from_slice(to.as_bytes());
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
            .expand(format!("passbox-phone-v1 {id}").as_bytes(), &mut key)
            .unwrap();
        let sealed = ChaCha20Poly1305::new(Key::from_slice(&key))
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: plaintext,
                    aad: id.as_bytes(),
                },
            )
            .unwrap();
        (public.as_bytes().to_vec(), sealed)
    }

    #[test]
    fn an_answer_opens_only_for_the_request_it_was_sealed_for() {
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let (ephemeral, sealed) = seal(&PublicKey::from(&secret), "request-1", b"the store key");
        assert_eq!(
            &open_box(&secret, "request-1", &ephemeral, &sealed).unwrap()[..],
            b"the store key"
        );
        assert!(open_box(&secret, "request-2", &ephemeral, &sealed).is_err());

        let other = StaticSecret::from(rand::random::<[u8; 32]>());
        assert!(open_box(&other, "request-1", &ephemeral, &sealed).is_err());
        assert!(open_box(&secret, "request-1", &ephemeral[..31], &sealed).is_err());
        assert!(open_box(&secret, "request-1", &[0u8; 32], &sealed).is_err());
    }

    /**
     * The bytes the iOS app produces from these fixed keys, pinned in its own tests as well, in
     * `ios/Core/Tests`. They came from a third implementation, Python's `cryptography`, so the app
     * and the broker are each checked against something neither of them wrote
     **/
    /// The same key and code are pinned in `ios/Core/Tests`, so the two screens agree
    #[test]
    fn the_pairing_code_is_the_first_three_bytes_of_the_keys_hash() {
        let key = [&[4u8][..], &[7u8; 64][..]].concat();
        assert_eq!(fingerprint(&key), "EE 5C 83");
    }

    #[test]
    fn a_node_is_known_only_from_the_address_it_enrolled_with() {
        let peer = "100.64.0.7".parse().unwrap();
        assert!(enrolled_from(
            "phone (someone@example.com, 100.64.0.7)",
            peer
        ));
        assert!(enrolled_from("phone (100.64.0.7)", peer));
        // Another address, and one that only ends with the same digits
        assert!(!enrolled_from(
            "phone (someone@example.com, 100.64.0.8)",
            peer
        ));
        assert!(!enrolled_from(
            "phone (someone@example.com, 100.64.0.77)",
            peer
        ));
        assert!(!enrolled_from(
            "phone (someone@example.com, 1100.64.0.7)",
            peer
        ));
        assert!(!enrolled_from("100.64.0.7", peer));
        assert!(!enrolled_from("", peer));
    }

    #[test]
    fn a_wrap_unmasks_only_what_its_own_mask_covers() {
        let wrap = PhoneWrap {
            node: String::new(),
            public_key: String::new(),
            ephemeral: String::new(),
            ciphertext: String::new(),
            token: String::new(),
            mask: hex::encode([0x0f, 0xf0, 0xaa]),
            proved: true,
            push: None,
            added: 0,
        };
        assert_eq!(
            &wrap
                .unmask(&[0x0f ^ b'a', 0xf0 ^ b'b', 0xaa ^ b'c'])
                .unwrap()[..],
            b"abc"
        );
        assert!(wrap.unmask(b"ab").is_err());
    }

    #[test]
    fn the_apps_answer_opens() {
        let request = StaticSecret::from([0x11; 32]);
        let ephemeral =
            hex::decode("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")
                .unwrap();
        let sealed = hex::decode(
            "81bfa93789e621bd66606d5110cb79bffa48ebcbdeec9e69278b8b7cffdcf951ff41f600f798d7",
        )
        .unwrap();
        assert_eq!(
            &open_box(&request, "request-1", &ephemeral, &sealed).unwrap()[..],
            b"AGE-SECRET-KEY-1EXAMPLE"
        );
    }

    #[test]
    fn the_timing_defaults_and_reads_its_two_keys() {
        assert_eq!(Timing::parse("").unwrap(), Timing::default());
        assert_eq!(Timing::default().delay, Duration::from_secs(10));
        let set = Timing::parse("[phone]\ndelay = 0\ntimeout = 5\n").unwrap();
        assert_eq!(set.delay, Duration::ZERO);
        assert_eq!(set.timeout, Duration::from_secs(5));
        assert!(Timing::parse("[phone]\ntimeout = 0\n").is_err());
        assert!(Timing::parse("[phone]\ndelay = \"soon\"\n").is_err());
        assert!(Timing::parse("[phone]\nsoon = 1\n").is_err());
        // The old names are refused, which leaves the defaults in place for reads
        assert!(Timing::parse("[phone]\nafter = 10\n").is_err());
        assert!(Timing::parse("[phone]\ndelay = 86400\ntimeout = 86400\n").is_ok());
        assert!(Timing::parse("[phone]\ndelay = 9223372036854775807\n").is_err());
        assert!(Timing::parse("[phone]\ntimeout = 86401\n").is_err());
    }
}
