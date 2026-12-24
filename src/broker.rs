//! Decides who may open a secret, holds the approval windows, and writes the audit log.

mod audit;
mod caller;
mod client;
#[cfg(feature = "host")]
mod phone;
#[cfg(feature = "host")]
mod plugins;
#[cfg(feature = "host")]
mod server;
#[cfg(feature = "host")]
mod sign;
#[cfg(feature = "host")]
pub(crate) mod ssh;
pub(crate) mod sshkey;
#[cfg(feature = "host")]
pub(crate) mod tailnet;
#[cfg(feature = "host")]
mod tokens;
#[cfg(feature = "host")]
mod windows;

pub(crate) use audit::append_audit;
pub(crate) use caller::own_ancestry;
#[cfg(feature = "host")]
pub(crate) use client::plugin_approve;
pub(crate) use client::{export, fields, grant, list, plugin_run_remote, request, request_token};
#[cfg(feature = "host")]
pub(crate) use client::{phone_open, phone_test};
#[cfg(feature = "host")]
pub(crate) use phone::{ENROLL_SECS, PhoneWrap, SUBJECT as PHONE_SUBJECT, Timing};
#[cfg(feature = "host")]
pub(crate) use server::serve;

#[cfg(feature = "host")]
use crate::crypto::StoreKey;
#[cfg(feature = "host")]
use crate::project::{self, Grant, MAX_GRANT_SECS};
#[cfg(feature = "host")]
use crate::store::{self, Secret, Store};
#[cfg(feature = "host")]
use anyhow::{Result, bail};
#[cfg(feature = "host")]
use audit::{Entry, append_audit_to};
#[cfg(feature = "host")]
use phone::PhoneState;
use serde::{Deserialize, Serialize};
#[cfg(feature = "host")]
use std::collections::HashMap;
#[cfg(feature = "host")]
use tokens::{TokenGrant, Tokens, new_token, token_value};
#[cfg(feature = "host")]
use windows::{SshWindow, SshWindowKey, Window, WindowKey};

/// The store key leaves memory after this long with no traffic
#[cfg(feature = "host")]
const KEY_TTL_SECS: u64 = 300;

/// Where a request came from, which names its agent and scopes its plugin windows
#[cfg(feature = "host")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// This Mac's socket, where every caller shares one window scope
    Local,
    /// Another machine through `tailscale serve`, named by whois
    Tailnet,
}

/// How a tailnet caller is named when `tailscale whois` fails, followed by its address
#[cfg(feature = "host")]
const UNNAMED: &str = "an unknown tailnet host";

/// What every connection thread shares. The token map is reachable without the broker's lock
#[cfg(feature = "host")]
struct Shared {
    broker: std::sync::Mutex<Broker>,
    tokens: Tokens,
    phones: PhoneState,
    store: Store,
}

/// Local time for the broker log, which launchd writes without one
#[cfg(feature = "host")]
fn clock() -> String {
    let t = libc::time_t::try_from(store::now()).unwrap_or_default();
    // SAFETY: tm holds plain integers and a nullable pointer, so all zero is a valid value
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: localtime_r reads t and writes only the tm it is given
    unsafe { libc::localtime_r(&raw const t, &raw mut tm) };
    format!(
        "{}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Op {
    #[default]
    Get,
    List,
    /// The labels of one entry's fields, named by `name`, and none of their values
    Fields,
    /// Approve a set of secrets once and hand back a token that opens only those
    Grant,
    /// Approve one plugin action, named by `name` and `action`
    Plugin,
    /// A step of approving from a phone, named by `action`: enrolling one, or its answer to a prompt
    Phone,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Request {
    #[serde(default)]
    pub name: String,
    pub agent: String,
    #[serde(default)]
    pub op: Op,
    /// Presented on a read to skip the prompt, and minted by a Grant
    #[serde(default)]
    pub token: String,
    /// Seconds a minted token stays valid
    #[serde(default)]
    pub ttl: u64,
    /// Names or namespaces a Grant covers. A job rarely wants exactly one namespace
    #[serde(default)]
    pub names: Vec<String>,
    /// The tool a Plugin op runs, such as `search` under plugin `mail`
    #[serde(default)]
    pub action: String,
    /// Bound parameters for a Plugin op the broker runs itself
    #[serde(default)]
    pub params: Vec<(String, String)>,
    /// When set, the broker runs the Plugin tool and returns its output, for a remote client
    #[serde(default)]
    pub run: bool,
    /// Set on a Get of an SSH key, which is released only encrypted with it
    #[serde(default)]
    pub passphrase: String,
    /// One field of the value, cut out here so the rest of the entry never leaves the broker
    #[serde(default)]
    pub field: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Response {
    pub ok: bool,
    pub value: Option<String>,
    pub error: Option<String>,
    /// The field the value was cut to, absent from a broker that cuts none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Whether a whole value is a note, which has no fields, absent from a broker older than it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob: Option<bool>,
}

/// A value, and the field it was cut to. Only the code that cuts sets the field, and the reply
/// carries it, so the client never trusts a mark the cut did not earn
#[cfg(feature = "host")]
struct Answer {
    value: String,
    field: Option<String>,
    blob: Option<bool>,
}

#[cfg(feature = "host")]
impl Answer {
    fn whole(value: String) -> Self {
        Answer {
            value,
            field: None,
            blob: None,
        }
    }

    /// A whole secret, which says whether it is a note
    fn entry(value: String, secret: &Secret) -> Self {
        Answer {
            value,
            field: None,
            blob: Some(secret.blob),
        }
    }

    fn cut(value: String, field: &str) -> Self {
        Answer {
            value,
            field: Some(field.to_string()),
            blob: None,
        }
    }
}

#[cfg(feature = "host")]
struct Broker {
    store: Store,
    // Boxed, so dropping it frees a block the wiping allocator clears, where `take` would leave a copy
    key: Option<Box<StoreKey>>,
    tokens: Tokens,
    /// The request an enrolled phone can see, shared so the phone reaches it past this lock
    phones: PhoneState,
    /// Who the request being handled answers to, set for as long as it holds this lock
    asker: Option<caller::Asker>,
    key_at: u64,
    grants: Vec<Grant>,
    // In memory only, like tokens, so a restart ends every window
    windows: HashMap<WindowKey, Window>,
    /// The `[plugins.windows]` hash this run verified, set by an approval or a checked record
    approved: Option<String>,
    // In memory only, so a restart ends every signing window too
    ssh_windows: HashMap<SshWindowKey, SshWindow>,
    /// The `[ssh.windows]` hash this run verified, as `approved` is for plugins
    ssh_approved: Option<String>,
}

#[cfg(feature = "host")]
impl Broker {
    fn new(store: Store, tokens: Tokens, phones: PhoneState) -> Self {
        Broker {
            store,
            key: None,
            key_at: 0,
            tokens,
            phones,
            asker: None,
            grants: Vec::new(),
            windows: HashMap::new(),
            approved: None,
            ssh_windows: HashMap::new(),
            ssh_approved: None,
        }
    }

    /// A cached key past its life is the same as no key
    fn cached_key(&mut self) -> Option<&StoreKey> {
        // A rekey replaces the store key under a running broker, and the old one opens nothing
        let replaced = self
            .key
            .as_deref()
            .is_some_and(|key| self.store.recipient().is_ok_and(|to| to != key.to_public()));
        if replaced || store::now().saturating_sub(self.key_at) >= KEY_TTL_SECS {
            self.key = None;
        }
        self.key.as_deref()
    }

    /// The Touch ID prompt is the approval, so a prompt and an unlock are the same act
    fn prompt(&mut self, agent: &str, secret: &str) -> Result<()> {
        self.ask(&format!("release the password for {secret} to {agent}"))
    }

    // A prompt that was not approved is recorded too, so the log shows what was asked for and not
    // given. It has no key, so it is written to the public half like a token read
    fn refused(
        &self,
        agent: &str,
        secrets: &[&str],
        error: anyhow::Error,
        caller: &str,
    ) -> anyhow::Error {
        // The helper's own message, so a secret name in some outer context cannot change the label
        let decision = if error.root_cause().to_string().starts_with("denied") {
            "denied"
        } else {
            "prompt failed"
        };
        for secret in secrets {
            let _ = self.audit_by(agent, secret, decision, caller, "");
        }
        error
    }

    // Touch ID, or the enrolled phone once Touch ID has gone unanswered, whichever answers first
    fn ask(&mut self, reason: &str) -> Result<()> {
        let (key, phone) = phone::unlock(&self.store, &self.phones, reason, self.asker.as_ref())?;
        if let Some(node) = phone {
            self.approved_on_phone(&key, &node, reason)?;
        }
        self.grants = project::load(&self.store, &key);
        self.key = Some(Box::new(key));
        self.key_at = store::now();
        Ok(())
    }

    fn granted(&self, secret: &str, cwd: Option<&std::path::Path>) -> bool {
        let Some(manifest) = cwd.and_then(project::find) else {
            return false;
        };
        let now = store::now();
        self.grants.iter().any(|g| g.covers(&manifest, secret, now))
    }

    /// One prompt covers the whole manifest, which is the point of declaring it up front
    fn grant_manifest(
        &mut self,
        request: &Request,
        cwd: Option<&std::path::Path>,
        caller: &str,
    ) -> Result<bool> {
        let Some(manifest) = cwd.and_then(project::find) else {
            return Ok(false);
        };
        if !manifest.secrets.iter().any(|s| s == &request.name) {
            return Ok(false);
        }

        let declared: Vec<&str> = manifest.secrets.iter().map(String::as_str).collect();
        self.ask(&format!(
            "give {} access to {} secrets declared by {} for {} minutes",
            request.agent,
            manifest.secrets.len(),
            manifest.dir.display(),
            manifest.window_secs / 60
        ))
        .map_err(|e| self.refused(&request.agent, &declared, e, caller))?;

        self.grants.push(Grant {
            dir: manifest.dir.to_string_lossy().to_string(),
            hash: manifest.hash,
            secrets: manifest.secrets,
            until: store::now() + manifest.window_secs,
        });
        project::save(&self.store, &self.grants)?;
        Ok(true)
    }

    fn handle(
        &mut self,
        request: &Request,
        caller: &str,
        cwd: Option<&std::path::Path>,
        origin: Origin,
    ) -> Result<Answer> {
        let value = match request.op {
            Op::Get => return self.handle_get(request, caller, cwd),
            Op::List => self.handle_list(request, caller),
            Op::Fields => self.handle_fields(request, caller),
            Op::Grant => self.handle_grant(request, caller),
            Op::Plugin => {
                // A tailnet caller is the host whois named, every caller on this Mac is one scope
                let scope = match origin {
                    Origin::Local => "local",
                    Origin::Tailnet => caller,
                };
                self.handle_plugin(request, caller, scope)
            }
            // Answered in `reply`, since a phone must get through while a prompt holds this lock
            Op::Phone => bail!("a phone step does not take the broker's lock"),
        };
        value.map(Answer::whole)
    }

    /// Names are inside the ciphertext, so listing needs the key and therefore a prompt.
    /// It gets its own window: riding a `get` approval would turn one secret into all of them.
    fn handle_list(&mut self, request: &Request, caller: &str) -> Result<String> {
        self.ask(&format!("list your secret names for {}", request.agent))
            .map_err(|e| self.refused(&request.agent, &["<list>"], e, caller))?;
        let key = self.key.clone().expect("just unlocked");
        self.audit(&key, &request.agent, "<list>", "approved", caller)?;
        let names = self.store.names(&key)?;
        // A key synced from another Mac is offered once something here has opened the store
        if let Err(e) = ssh::rebuild(&self.store, &key) {
            eprintln!("{} could not refresh the SSH keys: {e:#}", clock());
        }
        Ok(names.join("\n"))
    }

    /// For a picker that copies one field at a time, so a value never reaches the picker
    fn handle_fields(&mut self, request: &Request, caller: &str) -> Result<String> {
        self.ask(&format!(
            "list the fields of {} for {}",
            request.name, request.agent
        ))
        .map_err(|e| self.refused(&request.agent, &[&request.name], e, caller))?;
        let key = self.key.clone().expect("just unlocked");
        let Some((_, secret)) = self.store.find(&request.name, &key)? else {
            self.audit(&key, &request.agent, &request.name, "unknown", caller)?;
            bail!("no secret named {}", request.name);
        };
        let names = secret.field_names();
        let decision = if names.is_ok() {
            "fields listed"
        } else {
            "withheld"
        };
        self.audit(&key, &request.agent, &request.name, decision, caller)?;
        Ok(names?.join("\n"))
    }

    /* One approval covers a name or a whole namespace, and yields a token that opens exactly
    those. Asking for twenty secrets one at a time is twenty prompts to do one thing. */
    fn handle_grant(&mut self, request: &Request, caller: &str) -> Result<String> {
        let asked = if request.ttl == 0 { 300 } else { request.ttl };
        let ttl = asked.min(MAX_GRANT_SECS);
        if ttl < asked {
            eprintln!("capped {asked}s at {MAX_GRANT_SECS}s");
        }

        // A key still warm from an earlier read refuses a namespace without spending a prompt
        if let Some(key) = self.cached_key().cloned() {
            store::reject_namespaces(&request.names, &self.store.names(&key)?)?;
        }

        let reason = format!(
            "grant {} to {} for {ttl}s",
            request.names.join(", "),
            request.agent
        );
        let asked_for: Vec<&str> = request.names.iter().map(String::as_str).collect();
        self.ask(&reason)
            .map_err(|e| self.refused(&request.agent, &asked_for, e, caller))?;
        let key = self.key.clone().expect("just unlocked");

        let all = self.store.names(&key)?;
        store::reject_namespaces(&request.names, &all)?;
        let mut wanted = request.names.clone();
        wanted.sort();
        wanted.dedup();

        let mut values = HashMap::new();
        let mut stamps = HashMap::new();
        let mut notes = std::collections::HashSet::new();
        for name in &wanted {
            let Some((id, secret)) = self.store.find(name, &key)? else {
                continue;
            };
            if sshkey::holds_key(&secret.value) {
                bail!(
                    "{name} is an SSH key, which only the SSH agent signs with, so no token holds it"
                );
            }

            stamps.insert(name.clone(), (id.clone(), self.store.stamp(&id)?));
            values.insert(name.clone(), secret.value.clone());
            if secret.blob {
                notes.insert(name.clone());
            }
        }
        if values.is_empty() {
            bail!("{} matched no secrets", request.names.join(", "));
        }

        let token = new_token();
        let grant = store::new_id();
        let granted: Vec<String> = values.keys().cloned().collect();
        self.tokens.lock().expect("tokens").insert(
            token.clone(),
            TokenGrant {
                values,
                notes,
                stamps,
                expires: store::now() + ttl,
                grant: grant.clone(),
            },
        );
        for name in &granted {
            let to = key.to_public();
            append_audit_to(
                &self.store,
                &to,
                &Entry {
                    agent: &request.agent,
                    secret: name,
                    decision: "granted",
                    caller,
                    grant: &grant,
                    ..Entry::default()
                },
            )?;
        }
        Ok(format!("{token}\n{}", granted.join("\n")))
    }

    fn value_for_token(&self, token: &str, name: &str) -> Option<(Secret, String)> {
        token_value(&self.tokens, &self.store, token, name)
    }

    fn handle_get(
        &mut self,
        request: &Request,
        caller: &str,
        cwd: Option<&std::path::Path>,
    ) -> Result<Answer> {
        // The export encrypts the whole key, so a field of it is not a thing it can hand out
        if !request.field.is_empty() && !request.passphrase.is_empty() {
            bail!("an export takes the whole key, not one field of it");
        }

        // A token is the narrowest thing that can answer, so it is tried first
        if !request.token.is_empty()
            && let Some((secret, grant)) = self.value_for_token(&request.token, &request.name)
        {
            let answer = sshkey::release(&request.name, &secret.value, "").and_then(|value| {
                match request.field.as_str() {
                    "" => Ok(Answer::entry(value, &secret)),
                    want => secret.field(want).map(|field| Answer::cut(field, want)),
                }
            });
            let to = self.store.recipient()?;
            append_audit_to(
                &self.store,
                &to,
                &Entry {
                    agent: &request.agent,
                    secret: &request.name,
                    decision: if answer.is_ok() {
                        "by token"
                    } else {
                        "withheld"
                    },
                    caller,
                    grant: &grant,
                    ..Entry::default()
                },
            )?;
            return answer;
        }

        // A read prompts every time. The only way past the prompt is a token or, for the
        // caller's own directory, a project manifest that already covers this secret
        let covered = (self.cached_key().is_some() && self.granted(&request.name, cwd))
            || (self.cached_key().is_none() && self.grant_manifest(request, cwd, caller)?);
        let outcome = if covered {
            "project grant"
        } else {
            self.prompt(&request.agent, &request.name)
                .map_err(|e| self.refused(&request.agent, &[&request.name], e, caller))?;
            "released"
        };

        let key = self.key.clone().expect("just unlocked");
        let Some((_, secret)) = self.store.find(&request.name, &key)? else {
            self.audit(&key, &request.agent, &request.name, "unknown", caller)?;
            bail!("no secret named {}", request.name);
        };
        let value = match sshkey::release(&request.name, &secret.value, &request.passphrase) {
            Ok(value) => value,
            Err(e) => {
                self.audit(&key, &request.agent, &request.name, "withheld", caller)?;
                return Err(e);
            }
        };
        let answer = match request.field.as_str() {
            "" => Answer::entry(value, &secret),
            want => match secret.field(want) {
                Ok(field) => Answer::cut(field, want),
                Err(e) => {
                    self.audit(&key, &request.agent, &request.name, "withheld", caller)?;
                    return Err(e);
                }
            },
        };
        let outcome = if request.passphrase.is_empty() {
            outcome
        } else {
            "exported"
        };
        self.audit(&key, &request.agent, &request.name, outcome, caller)?;
        Ok(answer)
    }
}

/* The port the broker answers on over the tailnet. Fixed rather than configurable: a client
would have to guess it, and a second knob is a second thing to get wrong. A client needs it
too, so it is not gated behind the host feature. */
pub(crate) const TAILNET_PORT: u16 = 8787;

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;

    #[test]
    fn a_grant_is_capped_at_a_day() {
        let asked: u64 = 7 * 86_400;
        assert_eq!(asked.min(MAX_GRANT_SECS), MAX_GRANT_SECS);
        assert_eq!(600u64.min(MAX_GRANT_SECS), 600);
    }
}
