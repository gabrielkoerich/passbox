# passbox

[![CI](https://github.com/gabrielkoerich/passbox/actions/workflows/ci.yml/badge.svg)](https://github.com/gabrielkoerich/passbox/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/gabrielkoerich/passbox)](https://github.com/gabrielkoerich/passbox/releases/latest) [![Homebrew](https://img.shields.io/badge/homebrew-gabrielkoerich%2Ftap-orange)](https://github.com/gabrielkoerich/homebrew-tap) [![crates.io](https://img.shields.io/crates/v/passbox)](https://crates.io/crates/passbox) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A password store for machines that run agents. An agent asks for a secret, macOS raises a Touch ID prompt naming the agent and the secret, and the value goes into one child process rather than into the agent.

<p align="center">
  <img src="docs/prompt.png" alt="Touch ID prompt naming the secret and the agent" width="340">
</p>

Secrets are ordinary [age](https://age-encryption.org) files. The broker decides who may open them. See [docs/content/design.md](docs/content/design.md) for why it is built this way and what it costs.

It runs without an Apple Developer Program membership.

> This is a new way to store passwords: a fingerprint releases one or more secrets into one process. It is young and may have bugs. Keep another copy of anything you cannot lose.

## Install

```bash
brew install gabrielkoerich/tap/passbox
passbox init
```

Recent Homebrew asks you to trust a third party tap before it will build from one. If the install stops and says so, run `brew trust --formula gabrielkoerich/tap/passbox` and try again.

The formula downloads a prebuilt binary and compiles nothing, so you do not need Rust.

Or build it from [crates.io](https://crates.io/crates/passbox), which needs Rust and the Command Line Tools for `swiftc`. You do not need a full Xcode.

```bash
cargo install passbox
```

On the Mac, passbox needs Touch ID and macOS 13 or later. The Homebrew formula is for Apple silicon only, and the menu-bar app needs macOS 14.

`init` binds the store to this Mac's Secure Enclave and asks for nothing else. There is no passphrase, so there is no file anyone can carry off and grind at.

The cost: the store opens on this Mac only. Lose the Mac and the secrets are gone. Sync adds a way back, and it is off until you turn it on.

### On Linux

Take the binary from a [release](https://github.com/gabrielkoerich/passbox/releases):

```bash
curl -sSfL -o passbox.tar.gz \
  https://github.com/gabrielkoerich/passbox/releases/latest/download/passbox-x86_64-unknown-linux-musl.tar.gz
tar -xzf passbox.tar.gz && sudo install passbox /usr/local/bin/
```

Or build it with `cargo install passbox --no-default-features`.

The release binary is statically linked against musl, so it runs on any distribution regardless of its glibc. Both are the client build: no Secure Enclave, no broker and no `sync`. On its own it opens a store with a passphrase. To have a Mac approve each read with its fingerprint instead, see [Another machine](README.md#another-machine).

## Use

```bash
printf 'ghp_xxx' | passbox add github/token
passbox ls
passbox get github/token      # its field names, every value hidden
passbox get github/token --reveal   # prints it, for a terminal
passbox copy github/token     # to the clipboard, cleared after 20 seconds
```

`get` writes the secret to stdout, so it refuses when stdout is not a terminal, where the value would land in a pipe, a file or an agent's context. No flag overrides that. For the clipboard use `copy`, which marks the entry so clipboard managers skip it and clears it after 20 seconds, or after `--clear N` seconds up to 60. For a command use `exec`.

`add` refuses a name that already exists. To change a value, use `passbox add NAME --replace`, which keeps a blob a blob, or `passbox rm` it and add it again. The old value stays in its versions, so `passbox restore` brings it back. `passbox rm home/portal licenses/alfred wallets/torn` unlocks once. A namespace such as `wallets/` is refused, so the prompt never covers a secret it did not name.

### Alfred

The [Alfred workflow](integrations/alfred) copies a secret through `passbox copy`. Type `pbx`, press `⏎` and touch the sensor. Alfred reopens with your names: pick one, then press `⌘⏎` to copy the password or `⏎` to list its fields and copy one. It needs the Powerpack.

```bash
curl -fsSLO https://github.com/gabrielkoerich/passbox/releases/latest/download/passbox.alfredworkflow
open passbox.alfredworkflow
```

On Alfred 6, the [Alfred 6 workflow](integrations/alfred6) does the same in a window that stays open through the Touch ID prompt, so Alfred does not close and reopen. It replaces the workflow above when you import it:

```bash
curl -fsSLO https://github.com/gabrielkoerich/passbox/releases/latest/download/passbox-alfred6.alfredworkflow
open passbox-alfred6.alfredworkflow
```

### Mac app

The [menu-bar app](app) opens a search panel on `⌘⇧Space`. `⏎` copies the password and `⌘⏎` the username, through `passbox copy`. It lists the names once and keeps them in memory, so later searches need no fingerprint. It needs macOS 14 and builds with the Command Line Tools alone:

```bash
app/build.sh dev ~/Applications/passbox.app
open ~/Applications/passbox.app
```

### SSH keys

The broker is also an SSH agent. Add a key as a secret, point `SSH_AUTH_SOCK` at the broker, and every signature asks for your fingerprint. The private key never leaves the broker.

```bash
passbox add ssh/github < ~/.ssh/id_ed25519
export SSH_AUTH_SOCK=~/.passbox/ssh-agent.sock   # in ~/.zshrc
ssh-add -L                                        # lists it, no prompt
```

The agent signs with Ed25519 and ECDSA (P-256, P-384, P-521) keys. An RSA key is stored and protected like any other, but the agent does not sign with it. A key with a passphrase asks for it once at `add` and is stored decrypted, as 1Password does, because the store encrypts it and every signature prompts. Delete the file once the key is in the store. A key only signs: `get`, `copy`, `exec`, a grant token and a plugin all refuse it. `passbox get --encrypt ssh/github > id_ed25519` asks for a new passphrase and prints the key encrypted with it, for one Touch ID prompt. The prompt says what is signed, where to and with which key, such as "sign an SSH login as git to github.com with SSH key you@mac for ssh". A key synced from another Mac is offered once `passbox ls` has run on this one. Git commit signing with `gpg.format ssh` goes through the same agent, and its prompt names the repository and the programs that asked, such as "sign a git signature for git commit in "~/Projects/passbox" on "main" with SSH key you@mac for git (ssh-keygen < git < zsh)". A signature carries only a hash of the commit, so the prompt cannot show the message. The agent needs the broker running, which the [LaunchAgent](#on-the-mac) keeps up.

### Signing windows

A job that connects to the same hosts every half hour cannot answer a prompt while you are away from the Mac. `~/.passbox/config.toml` can list hosts that a key may sign logins to for a while:

```toml
[ssh.windows]
"legion" = "12h"
"m1" = "12h"
"vpsbr" = "4h"
```

The first login to a listed host prompts, such as "sign an SSH login as gb to legion with SSH key you@mac for ssh (ssh < zsh), and its logins to legion for 12h without asking". Later logins with that key to that host skip the prompt until the window ends, also while the screen is locked, and each is audited as `by window`. A host not listed prompts every time.

- A host is named as `~/.ssh/known_hosts` lists it, or by its host key fingerprint, such as `"SHA256:..."`, which is the only way to name a host whose known_hosts entry is hashed. `*`, `a,b` and any other pattern are refused.
- The window is bound to the host key, not the name. ssh 8.9 and later proves the host key to the agent (`session-bind@openssh.com`), and a login signs that session. Another server that claims the name gets a prompt of its own. A host with only an RSA host key, a forwarded agent, and commit signing with `gpg.format ssh` always prompt.
- A window is capped at 24 hours, lives in the broker's memory and ends on a restart. It holds the private key, so a key removed from the store keeps signing for that host until its window ends.
- Every program on the Mac shares one window, as with [plugin windows](#approval-windows). The audit log shows which program signed.
- An edit to the section takes effect after one prompt that lists it, such as `allow SSH windows legion 12h, m1 12h for ssh, then ...`. Approving it ends the windows opened under the old section.

Git signs each commit with the same key, and a signature names no host, so `[ssh.signing]` opens a window for a signature namespace instead:

```toml
[ssh.signing]
git = "8h"
```

The first git signature prompts, such as "allow SSH windows git signatures 8h for git, then sign a git signature for git commit in "~/Projects/passbox" on "main" with SSH key you@mac for git (ssh-keygen < git < zsh), and its git signatures for 8h without asking". Later git signatures with that key skip the prompt until the window ends. A login, or a signature in any other namespace, still prompts.

- Only `ssh-keygen` on this Mac gets the window, the program git signs with, and only on a connection with no session bind. A forwarded agent reaches the broker through the ssh client, which binds since OpenSSH 8.9, or through a relay such as OrbStack's or Docker Desktop's, and neither is `ssh-keygen`, so a server or container you forward the agent to never signs under it.
- Any program on this Mac can sign a commit as you while the window is open, since nothing that asks can prove which repository it is in. Every signature is audited with its repository, branch, git subcommand and the programs that asked.
- The section shares the approval prompt and the 24 hour cap with `[ssh.windows]`.

### Coming from pass

```bash
passbox import pass                        # everything
passbox import pass acme                   # one namespace
passbox import pass acme/token             # one entry
passbox import pass acme --prefix old --dry-run
```

passbox decrypts each entry through GPG and re-encrypts it to the store key. It keeps the whole body, so the `key: value` lines many pass entries carry under the password survive. It refuses entries already in the store, and it changes or removes nothing in `pass`. `--prefix` puts every name under one namespace, and `--dry-run` lists what each entry would become and writes nothing.

### Coming from 1Password

```bash
passbox import 1password --dry-run          # what each item becomes, no values
passbox import 1password                    # every vault
passbox import 1password Work --prefix 1p   # one vault
```

It reads through the `op` CLI, so sign in with `op signin` first and passbox never sees the 1Password account password. Each item becomes `<vault>/<title>`, lowercased with spaces and punctuation made `-`, and `--prefix` puts every name under one namespace. Values go from `op` to the store inside the passbox process and are never printed or written to a file. One approval covers the whole import.

| 1Password | passbox |
|---|---|
| Login, password, and any item with a concealed field | the password on the first line, the username, URLs and other fields as `key: value` lines, a value of more than one line as a `key: |` block, then the notes. A password with more than one line makes the item a blob |
| Secure note | its text, as a blob. A note with fields, such as several passwords, is kept as a login is |
| Document | its text as a blob, or skipped when it is binary |
| SSH key | the OpenSSH key as a blob, of every type. The agent offers Ed25519 and ECDSA keys, and the report names any other, such as RSA |
| One-time password | the `otpauth://` seed as a field, passbox does not make codes from it |
| A field with more than one line | after the notes, as its name and then its text, where `get --field` cannot read it |

A name already in the store is refused, as `add` refuses it, and listed at the end. Nothing is overwritten. Only an empty item or a binary document is skipped, since passbox holds text. The report lists every skip and every note, and the import changes nothing in 1Password.

### Giving a secret to an agent

The value goes into one child process and never into the agent.

```bash
passbox exec --env GITHUB_TOKEN=github/token -- gh api /user
passbox exec --stdin docker/token -- docker login -u me --password-stdin
```

Prefer `--stdin` where the tool accepts it. Any process running as you can read a child's environment with `ps eww`.

Set `PASSBOX_AGENT` to name the caller in the prompt. Without it, passbox reads the process chain and uses the first ancestor that is not a shell, such as `claude` or `codex`.

```bash
PASSBOX_AGENT=claude-code passbox exec --env GH_TOKEN=github/token -- gh pr list
```

The prompt then reads `passbox is trying to release the password for github/token to claude-code.` macOS writes the opening clause from the binary name, and passbox writes the rest.

### Through MCP

An agent asks through tools rather than a shell, and the tools cannot hand it a value at all.

```bash
claude mcp add passbox -- passbox mcp          # Claude Code
codex mcp add passbox -- passbox mcp           # Codex
```

Any client that speaks MCP over stdio works, and the command is always `passbox mcp`. For one configured by file:

```json
{
  "mcpServers": {
    "passbox": { "command": "passbox", "args": ["mcp"] }
  }
}
```

That file is `~/.claude.json` for Claude Code, `~/.codex/config.toml` for Codex in TOML form, and `~/.cursor/mcp.json` for Cursor. Check it took with `claude mcp list`.

The server has two tools of its own, and neither returns a secret. Each installed plugin adds its tools beside them. See [Plugins](README.md#plugins).

| Tool | Returns |
|---|---|
| `list_secrets` | names only |
| `run_with_secret` | the command's output, with the value scrubbed out of it |

There is no `get_secret`. A tool result lands in the model's context, where it is logged and sent onward, so the tools run the command for the agent. If the command prints the secret anyway, passbox replaces it in the output before returning.

The agent name in the prompt comes from the MCP handshake, so it is the client's own `clientInfo.name` rather than a guess up the process tree.

#### Grants and MCP

The MCP server is a client of the broker like anything else, so a token works the same way: `PASSBOX_TOKEN` in the server's environment covers the secrets it was granted, and those reads stop prompting.

The server inherits the environment of whatever launched it, which for an editor is the editor itself. So the token has to be in the MCP entry rather than your shell:

```json
{
  "mcpServers": {
    "passbox": {
      "command": "passbox",
      "args": ["mcp"],
      "env": { "PASSBOX_TOKEN": "..." }
    }
  }
}
```

The cost is a bearer token in a config file. It is worth it for an agent that reads the same few secrets all day and otherwise prompts on every call. For an agent that reads a secret now and then, take the prompt instead.

[`examples/mcp`](examples/mcp) speaks the protocol to `passbox mcp` from Python with no SDK, and holds a project `.mcp.json`. Models that need the whole MCP guide in one place can read [`llms.txt`](llms.txt).

A token changes only whether you are asked. It cannot widen what the tools refuse: `list_secrets` still returns names only, `run_with_secret` still runs the command, and there is still no `get_secret`.

Tokens live in the broker's memory, so restarting it revokes every one of them and the MCP server goes back to prompting. The MCP server itself needs no restart.

### Approving a project once

A project declares what it needs in `.passbox.toml`:

```toml
secrets = ["github/token", "npm/token"]
window_secs = 3600
```

The first time an agent working in that directory asks for one of them, passbox shows a single prompt covering the whole list, and does not ask again for the window. The default is an hour and the cap is twelve.

**The file is a request, not a grant.** An agent can write one itself, so nothing is approved until you put your finger on the sensor. The approval is bound to the file's SHA-256: add a secret to the list and the hash changes, so it asks again.

The project is the caller's working directory, read from the kernel rather than taken from the request, so a caller cannot point at a manifest somewhere else. Grants live in `grants-<host>.age`, encrypted, and never sync.

#### `.passbox.toml` and `.env.passbox` are different files

The names are similar and the jobs are different. A project can have both, and they work together.

| | `.passbox.toml` | `.env.passbox` |
|---|---|---|
| Answers | may this project ask for these | which variable gets which secret |
| Read by | the broker, when deciding | your program, at startup |
| Effect | one prompt covers the list, for a window | populates `process.env` or equivalent |
| Approval | yes, bound to the file's hash | none, it is a lookup table |
| Safe to commit | yes, it names secrets and grants nothing | yes, same |

The `.toml` changes how often you are asked. The `.env` says where a value lands once you have it. Neither holds a value, so you can commit both, and neither grants anything on its own.

If a project uses both, the `.toml` covers the same names the `.env` maps, so the one prompt covers the whole startup.

### Seeing what was released

```bash
passbox audit --tail 50
```

Every decision is logged, encrypted, one record per line, with the agent, the secret and the caller's process chain. A `granted`, `delegated` or `by token` record also carries `grant`, the id of the approval behind it, so every read through a token or its children traces back to one fingerprint. A plugin record that is `approved`, `by window` or `released` also carries `args`, the call's arguments as its prompt showed them, such as `query="invoice" mailbox="INBOX"`.

| Decision | Meaning |
|---|---|
| `released` | A prompt was approved and the value went out, to a caller or a plugin's stdin |
| `signed` | A prompt was approved and an SSH key in the store signed |
| `exported` | A prompt was approved and an SSH key went out encrypted with a new passphrase |
| `withheld` | A prompt was approved for an SSH key, and the key stayed in the store |
| `by token` | A grant token covered the read, no prompt |
| `granted` | A grant was approved for this name |
| `delegated` | A child token was minted from a live token, no prompt |
| `project grant` | A `.passbox.toml` grant covered the read |
| `approved` | A listing or a plugin run was approved |
| `by window` | A plugin call ran inside an approval window from `config.toml`, no prompt |
| `unknown` | The prompt was approved, and no secret or SSH key has that name |
| `denied` | The prompt was refused |
| `prompt failed` | No prompt could be shown, such as with the lid closed, or it did not complete |

## Plugins

A plugin adds gated reads of a local app, such as Mail or Things 3. Each read is a tool, so an agent runs it behind the same Touch ID prompt and audit log as a secret read. A plugin returns data and never acts for the caller: there is no tool that sends, adds, writes or pushes.

```bash
passbox plugin add mail                         # first-party, bundled in the binary
passbox plugin list                             # installed plugins and their tools
passbox plugin mail recent --count 5            # run a tool, approved and audited
passbox plugin remove mail
```

The same tools appear over MCP as `mail.recent`, `mail.search` and so on, so an agent calls them through the server. Every call prompts, unless a [window](#approval-windows) you set covers it. The broker approves and audits, and the caller runs the command, so the command keeps your GUI session. A value is passed as a whole argument to the command, never spliced into a script, so it cannot become code.

First-party plugins:

| Plugin | Needs | Tools |
|---|---|---|
| `mail` | Mail.app, nothing to install | `recent` in the Inbox, `search` in every mailbox |
| `calendar` | the `icalBuddy` CLI | `today`, `agenda` |
| `things3` | the `things` CLI | `inbox`, `today`, `search`, and for jobs that parse JSON `today_json`, `inbox_json`, `search_json`, `upcoming`, `logbook`, `completed`, plus `all` and `trash` |
| `imap` | `/usr/bin/python3` from the Command Line Tools, an account entry in the store | `recent`, `search`, `read`, `attachments` |

`mail` drives Mail through `osascript`, which ships with macOS. The first read raises the macOS automation prompt for Mail once.

`calendar` and `things3` shell out to a CLI, so each has to be installed:

```bash
brew install ical-buddy                          # calendar
brew install ossianhempel/tap/things3-cli        # things3
```

`calendar` uses icalBuddy rather than raw AppleScript, because AppleScript reports a recurring event's series start instead of the occurrence date.

A remote calendar call runs icalBuddy inside the broker, so the first one shows a one-time macOS prompt asking to allow passbox to access your calendars. Allow it, or the call returns "No calendars". The grant is tied to the binary's signature. The release binary is signed with a Developer ID, so macOS keeps the grant across upgrades, and asks once more on the first signed release. A source build is ad hoc signed and may ask again after every rebuild.

`imap` reads any IMAP server, such as Proton Mail through Bridge. It is one Python 3 script that uses only the standard library. Its account is one store entry, `mail/imap`. The broker writes it to the script's stdin, so the password is never a parameter, an argument, an environment variable or a file, and it never leaves the broker:

```bash
passbox add mail/imap --field host --field port --field user --field tls --field fingerprint
passbox plugin add imap
passbox plugin imap recent --count 5               # id | date | from | subject
passbox plugin imap search --query invoice
passbox plugin imap read --id 4021
passbox plugin imap attachments --id 4021 > attachments.json
```

The entry's first line is the password, then fields:

```text
bridge-password-here
host: 127.0.0.1
port: 1143
user: me@example.com
tls: starttls
fingerprint: 3a:1f:...:9c
```

`tls` is `starttls` or `ssl`. Left out, it is `ssl` on port 993 and `starttls` on any other port, and a missing port is 993 for `ssl` and 143 for `starttls`. passbox refuses plain IMAP and verifies certificates against the system roots. A server with a self-signed certificate, such as Bridge, is trusted through one pinned certificate instead: `fingerprint` is its SHA-256, compared before the password is sent, or `cafile` is the path to its exported PEM. Every tool takes an optional `--mailbox`, `INBOX` by default. `attachments` returns the message's attachments as one JSON array of `name`, `type`, `size` and `base64`, up to 10 MB a call, so nothing is written on the Mac and a remote caller gets the bytes itself. Past that limit an attachment is listed with `skipped` in place of `base64`. Each name keeps only its base name, so a caller that saves it under that name stays in its own directory.

For Proton Mail, install and sign in to [Proton Mail Bridge](https://proton.me/mail/bridge). Bridge shows the IMAP host, port, user and a Bridge password for the account, which is not your Proton password. Read the certificate fingerprint from Bridge itself:

```bash
openssl s_client -starttls imap -connect 127.0.0.1:1143 </dev/null 2>/dev/null \
  | openssl x509 -noout -fingerprint -sha256
```

Put those values in the `mail/imap` entry as above, the fingerprint as openssl prints it or as bare hex. The prompt for each run names `mail/imap`, and the audit log records it as `released`. Every run, from the CLI, MCP or a client on the tailnet, happens inside the broker on the Mac, and only the mail comes back. A headless store with `PASSBOX_PASSPHRASE` has no broker, so there the CLI runs it the same way. The broker runs only the copy bundled in the binary: if the installed `imap.py` or `plugin.toml` differs from it, the run is refused before the prompt until you run `passbox plugin update imap`.

There is no plugin for sending mail, adding a todo, git or gh. A job that sends mail uses its own client and gets the SMTP password from `passbox exec`, for example `passbox exec --env SMTP_PASSWORD=mail/smtp -- ./send-report`. An agent runs git and gh itself, so a plugin for them gated nothing. Gate git through the [SSH agent](#ssh-keys), which prompts for every signature, and give gh its token for one command with `passbox exec --env GH_TOKEN=github/token -- gh pr create`.

A tool whose command is missing is refused before it prompts, with the install line above.

Write your own plugin as a directory with a `plugin.toml`, then `passbox plugin add <dir>`. A tool declares its `params` and a `run` command where `{param}` is one whole argument. A plugin tool only reads: passbox gives data and never acts for the caller, so do not install a plugin whose tools send, add, write or push.

A tool can also declare `limits`, checked on every path before any prompt. A value that breaks one is refused with the parameter and the limit named, and an omitted optional is not checked.

```toml
[[tool]]
name = "read"
params = ["id", "mailbox?"]
limits = { id = { digits = true }, mailbox = { max_len = 100 } }
run = ["/usr/bin/python3", "-I", "-c", "imap.py", "read", "{id}", "{mailbox}"]
```

| Limit | Allows |
|---|---|
| `max = 50` | a whole number from 0 to 50 |
| `max_len = 200` | at most 200 characters |
| `digits = true` | digits only, such as a message id |
| `date = true` | a date such as `2026-01-31` |

The first-party tools cap `count` at 50, `query` at 200 characters, `mailbox` at 100, calendar `days` at 31 and Things 3 `limit` at 100, take an IMAP message id as digits only, and take `modified_after` as a date.

A first-party plugin can name one store secret with `stdin = "<secret name>"`. Such a plugin runs only inside the broker and only as its bundled copy. Each run prompts naming the secret, audits it as `released`, writes it to the tool's stdin and closes it, and returns the tool's output with the secret scrubbed out. A request that asks only for approval is refused, so the value never goes back to a caller. A plugin you write yourself cannot read a secret: one with `stdin` is refused. Run it under `passbox exec` instead.

Each plugin carries a `version`. `passbox plugin update <name|dir>` refreshes an installed plugin, and `plugin list` flags a first-party plugin whose bundled version differs from the installed copy, which is what happens after a `brew upgrade`.

### Approval windows

Every plugin call prompts. A job that reads Things 3 every few minutes would need a finger each time, so `~/.passbox/config.toml` can open a window for a named tool:

```toml
[plugins.windows]
"things3.logbook" = "24h"
"things3.upcoming" = "24h"
"imap.search" = "1h"
```

The prompt shows the call's arguments, such as `run plugin:imap.search query="invoice" mailbox="INBOX" for claude, releasing mail/imap`, and the window covers that exact call. After one approved call, later calls of that tool with the same arguments skip the prompt until the window ends, and each is audited as `by window`. A call with another query, mailbox or message id prompts, and approving it opens a window of its own. A window is a duration in `s`, `m` or `h`, capped at 24 hours like a grant.

The cost: a job that repeats one call, such as `things3.logbook` or `imap.recent --count 20`, prompts once per window, and a job whose query changes prompts on every call. An omitted optional and an empty one are the same call. The broker holds at most 256 windows per scope and drops the oldest first.

- A key names one plugin and one tool, in quotes. `things3`, `*` and `things3.*` are refused, and so is a plugin that is not installed or a tool it does not have.
- A window names one installed tool. You choose which tools get one, since every tool should only read.
- For a plugin without `stdin`, such as `mail` or `things3`, the broker approves and your local caller runs the command, so the binding holds only for callers that go through passbox. Any process of yours can run the app's own CLI without passbox. It is enforced where the broker runs the command: a plugin with `stdin` such as `imap`, and every call from a tailnet client.
- A window covers the caller that opened it. A tailnet client is named by `tailscale whois`, so one host's window does not cover another host. Every caller on the Mac is one scope, and it does not cover a tailnet client.
- The file is plain text that any process of yours can edit. The broker keeps the hash of the section you approved, and of each named tool's command. An edit takes effect only after one prompt that lists the new windows, such as `allow plugin windows things3.logbook 24h, imap.search 1h for claude, then run plugin:things3.logbook for claude`. Approving it ends the windows opened under the old section, and a refused prompt keeps the old section.
- Windows live in the broker's memory, so a restart ends them. The approved hash survives it.
- A plugin with `stdin`, such as `imap`, still runs inside the broker on every call in the window, from its checked bundled copy, and each call audits the secret as `released`. The window holds the secret in the broker's memory, as a token does, and the output never holds it.

A bad section is refused with the reason on the next plugin call, before any prompt. See [docs/content/design.md](docs/content/design.md#plugin-windows) for what a window costs.

## Backup and sync

git carries the encrypted secrets and nothing that opens them.

```bash
passbox git init
passbox git remote add origin git@github.com:you/passbox-store.git
```

After that every write commits on its own, the way `pass` does: `add`, `rm`, `restore`, `import` and `yubikey-add`. Once the repo has a remote, every write also pushes, so no change lives on this Mac alone. A failed push warns and the write still succeeds. Nothing happens until you run `git init`.

A second Mac clones instead of running `git init`, so both share one history: `git clone <remote> ~/.passbox`, then `passbox machine add`. `passbox git pull` fetches the other Mac's writes.

**A write also updates the copy.** Once `sync --enable` has chosen a directory, every write copies to it, because nobody remembers to run `sync`, and a secret that exists only on this Mac can be lost. A delete travels too, as a tombstone.

This applies only to a directory, where the copy takes a few milliseconds. An rclone remote is a slow round trip and stays on `passbox sync`. It is best effort: the value is already written and encrypted, so an unplugged USB stick warns rather than failing the command. `PASSBOX_NO_AUTOSYNC=1` turns it off for a script that writes in a loop.

Commit subjects name the operation and never the entry, because a subject naming a secret would undo the work of keeping names out of filenames.

**What history costs.** `passbox rm` writes a tombstone and prunes after 90 days, so a secret is gone. Git keeps it: the old `.age` blob stays in the history, still readable by the store key. `pass` makes the same trade, so make it knowingly.

Git and sync are not alternatives. With both set up a write does both, and they answer different questions: the repo is this machine's history, the copy is what survives the machine. The repo is never copied to the mirror, because a shared directory holding two machines' git internals would be a mess, and the remote is a mirror rather than a clone.

The Secure Enclave wraps are excluded, so the remote holds opaque age files that only this Mac can read. That protects you from deleting a secret by accident. It does not protect you from losing the Mac, because nothing in the backup can open it. For that, turn on sync.

### Sync

Sync is off, and nothing leaves the Mac until `passbox sync --enable` chooses a destination. After that a write copies to a directory destination, as above, and `passbox sync` pulls and pushes. There is no timer.

```bash
passbox sync --enable
passbox sync
```

`--enable` asks two questions.

The first is how a second machine gets in, a YubiKey or a passphrase. See [If you lose the Mac](#if-you-lose-the-mac).

The second is where the copy goes:

```
Where should the copy go?

  1) iCloud Drive, a folder on this Mac that Apple replicates
  2) A directory you name, such as a USB stick or Dropbox
  3) A git remote, which also gives you history
  4) An rclone remote, for S3, B2, Drive and the rest
```

The answer is written to `~/.passbox/config.toml`, so later runs of bare `passbox sync` go to the same place. Running `--enable` again shows the current destination and offers to change it. `PASSBOX_REMOTE` or `--remote` overrides one run without changing the file.

```toml
[sync]
engine = "icloud"        # icloud | directory | git | rclone
directory = ".passbox"   # icloud: one folder in iCloud Drive, .passbox when left out
# path = "/Volumes/usb/passbox"         directory: an absolute path
# remote = "git@github.com:you/s.git"   git, or "b2:passbox" for rclone
```

The same file holds the [plugin windows](#approval-windows) in `[plugins.windows]`, which `--enable` keeps when it rewrites `[sync]`. To move the copy, edit one line. The file stays on this Mac and is never synced, since a USB path on one Mac means nothing on another. The older one-line `~/.passbox/remote` is deprecated. It is still read when there is no config, with a warning, and stops being read in v3. `passbox sync --enable` moves it to the config, with the same destination.

**A destination that makes no sense is refused.** passbox checks the config on every read and stops with the reason, instead of copying somewhere new:

- the file is not valid TOML, names an unknown engine or key, or misses the key its engine needs;
- a value is empty, has a space at either end, or holds a control character such as a newline;
- the iCloud `directory` is not one folder name, or a `path` is not absolute;
- the folder does not exist. Only `--enable` creates it, so a path changed by accident or an unplugged USB stick never gets a fresh copy;
- the folder overlaps the store, or holds other files and no passbox copy.

A write that cannot reach its copy still succeeds and says why it was not copied.

| Answer | Goes to | Needs |
|---|---|---|
| iCloud Drive | `~/Library/Mobile Documents/com~apple~CloudDocs/.passbox`, hidden in Finder until `cmd-shift-.` | nothing |
| a directory | wherever you say | nothing |
| a git remote | `~/.passbox` made a repo, pushed on each sync | `git` |
| an rclone remote | any of rclone's backends | `rclone` |

iCloud Drive is an ordinary directory on macOS, so the default path is a directory to directory copy. It needs no account, no rclone and no network code.

The config names the kind with `engine`. A destination given with `--remote` or `PASSBOX_REMOTE` has no engine, so passbox tells it apart by shape. A remote starting `git@`, `ssh://` or `https://`, or ending `.git`, is git. One starting `/`, `~` or `.` is a directory. Anything else holding a colon goes to `rclone bisync`. The rest is a directory.

Git commits after the copy, which gives you history and an off-site remote.

On a second Mac, run `passbox sync` then `passbox machine add`, the same steps as recovering onto a replacement.

### If you lose the Mac

By default there is no way back. `init` binds the store to this Mac's Secure Enclave and writes no other wrap, so the key exists in one place and cannot leave it.

**Time Machine does not help.** It copies `wraps/se-<host>.json` faithfully, and the file is inert anywhere else. The private half never leaves the Enclave. Erasing the Mac destroys the Enclave keys, so a restore onto a wiped machine finds files it cannot open. Only a restore to the same Mac, not erased, still works.

To have a way back, turn on sync. It asks how the copy should be opened, writes that wrap, then asks where the copy goes.

```bash
passbox sync --enable
```

```
That copy needs a way in. Two choices:

  1) A YubiKey. Nothing in the copy can be attacked, and you keep the token.
  2) A passphrase. Works anywhere, and anyone holding the copy can grind it.
```

Choosing the token handles the rest: it offers to install `age-plugin-yubikey`, and asks before provisioning a slot, because that changes the hardware.

If you pick the passphrase, anyone holding the copy can attack that wrap offline at their own pace. passbox refuses a passphrase under 12 characters. Use five or six diceware words.

A wrap only helps where the copy reaches. A USB stick in the same bag as the Mac survives neither a fire nor a theft.

### A YubiKey instead of a passphrase

A passphrase wrap is the one file in a synced copy worth attacking. A YubiKey wrap has nothing to grind, because the private half stays in the token.

`passbox sync --enable` does the whole setup. One token is one way back, so add a second as a backup. A YubiKey cannot be copied, so the backup is a second token with its own identity, added to the same wrap. Plug it in and run:

```bash
passbox yubikey-add                    # the plugged token the store does not hold yet
passbox yubikey-add age1yubikey1...    # or name the recipient from --list
```

With no recipient, passbox lists every plugged token and drops the ones the store already holds. A token with no identity gets the same setup as `sync --enable`, but only when no plugged token has one, so unplug the old token first. If several new tokens are plugged in, it shows each serial and asks. It then offers to check the new token by opening the wrap with that token alone.

passbox uses the PIV applet. OpenPGP keys live in a separate applet on the same chip and are never touched. Before provisioning a slot it reads what PIV already holds and shows you, using `ykman` when it is installed.

### When the YubiKey will not cooperate

Five failures give an error that names neither the cause nor the fix. They are listed in the order you are likely to meet them.

**`Failed to authenticate with the PIN-protected management key`**

Firmware 5.7 sets the PIV management key algorithm to AES192, and `age-plugin-yubikey` supports TDES only. A factory reset does not help, because the reset sets AES192 too, so a brand new token arrives in this state.

```bash
ykman piv info | grep "Management key algorithm"   # AES192 means read on
ykman piv access change-management-key -a tdes \
  -n 010203040506070801020304050607080102030405060708
```

When `ykman` is installed, passbox checks this before it asks the plugin for anything, so it says which algorithm is set rather than failing inside the plugin.

**`Error while communicating with YubiKey: authentication error`, after the touch**

GPG's `scdaemon` opens the smart card exclusively and holds it. It lands between the plugin's key generation and its certificate write, and the write comes back as an authentication error. Anything that calls `pass` starts it again, including a scheduled job, so it can reappear mid-operation.

```bash
gpgconf --kill scdaemon
```

passbox offers to do this before generating. If something on a timer keeps restarting it, stop that first.

**The touch never registers**

On a 5C Nano the contact sits flush in the port and is hard to reach. The plugin waits, gets nothing, and reports it as an authentication error.

```bash
age-plugin-yubikey --generate --touch-policy never
```

For a Nano this is the right setting, since the form factor is made to stay in a port. The PIN still applies, so a stolen token is useless without it.

**A prompt appears and the PIN is refused**

If generation failed *after* the plugin's PIN-change step, your PIN is already the new one even though nothing was provisioned. Retrying with the old PIN burns attempts, and three wrong tries locks the applet. Check `ykman piv info` for `PIN tries remaining` before retrying, and reset rather than guess:

```bash
ykman piv reset       # needs no PIN, wipes the PIV applet only
```

A reset leaves your OpenPGP keys and their PIN untouched. Set TDES again afterwards.

**A half-provisioned slot**

A failed generation can leave a private key with no certificate. `ykman piv info` shows the slot; `ykman piv keys delete <slot>` clears it, or `ykman piv reset` clears everything.

### Recovering on a replacement Mac

```bash
brew install gabrielkoerich/tap/passbox
cp -R ~/Library/Mobile\ Documents/com~apple~CloudDocs/.passbox ~/.passbox
passbox machine add
```

`machine add` asks for a touch on the YubiKey, or for the recovery passphrase when there is no YubiKey wrap, then binds the new Mac's Enclave, so reads go back to asking for a fingerprint.

Rejected: backing up the Enclave key itself. It cannot be exported, which is the property that makes a stolen copy of the store useless.

### A post-quantum store key

A store key is X25519 unless you ask for the other kind, age's hybrid of ML-KEM-768 and X25519. A file under the hybrid key opens only if both are broken. It is opt-in, and a store of either kind keeps working.

```bash
passbox init --post-quantum    # a new store
passbox rekey                  # an existing store
```

#### Rekey a store, step by step

1. Stop using the store on every other machine. Any machine that opens it refuses it after the rekey, a client that opens a copy with the passphrase included. `rekey` refuses when it sees another Mac's Enclave wrap, and it cannot see a machine that has none.
2. Let no other passbox command sit waiting at a prompt.
3. Copy the store to a folder outside it and outside the sync folder, and check the copy opens. The rekey keeps the old store as well, and this copy does not depend on the rekey going right.

   ```bash
   rsync -a --exclude '*.sock' ~/.passbox/ ~/passbox-before-rekey/
   PASSBOX_DIR=~/passbox-before-rekey passbox ls
   ```

4. If sync is on, run `passbox sync` and check it reports no error, so the pull before the rekey brings in nothing unexpected.
5. If sync is on, have a recovery passphrase ready. A store that syncs with a YubiKey alone is asked for a new one, since its YubiKey wrap stops travelling.
6. If a YubiKey holds the store, check that `age-plugin-yubikey` is installed. The rekey wraps the new key to the same tokens, so none is added again.
7. Run `passbox rekey` and answer [what it asks](#what-it-asks).
8. Check the count it printed against `passbox ls`, and read a few secrets.
9. Run `passbox phone add` again if a phone was enrolled. Its wrap held the old key.
10. Expect one prompt each for a project, a plugin window and an SSH window you had approved. Those approvals were signed under the old key.
11. Keep `~/.passbox/classic/<time>/` and your own copy through a few days of normal use, then trash both. Each still opens with the old key.
12. Change the secrets that matter. A copy made before the rekey still opens with the old key, whether that is the sync folder's history, a git remote or a backup.
13. To use the store on another machine again, move that machine's `~/.passbox` away and set it up from the copy, as in [Recovering on a replacement Mac](#recovering-on-a-replacement-mac).

#### What it asks

1. `Go ahead? [y/N]`.
2. Your fingerprint, or the passphrase on a store with no Enclave wrap.
3. The recovery passphrase, when the store has one or needs one. An existing passphrase is checked against the old wrap before anything is written.
4. Whether the listed YubiKeys are all yours, when the list carries no seal.
5. Your fingerprint once more, to check that the new Enclave wrap opens.

The first four come before any file is written. The last comes after the new store is staged and before the live one is touched.

#### What it does

When sync copies to a directory, `rekey` first brings in what the copy holds, so a newer write there is not lost.

It then writes every secret, version, tombstone and audit line again under a new key, in `~/.passbox/rekey/`. Before it touches the live store it opens each new secret and version and compares it with the old one, opens the new passphrase and Enclave wraps, and checks that the live store did not change while it worked. A check that fails stops the rekey with nothing changed, and what it staged is removed. Then it swaps the two stores with renames, and the one it replaced goes to `~/.passbox/classic/<time>/`. Only one rekey runs on a store at a time.

It then prints how many secrets, versions and tombstones it carried, and the new public key. If sync copies to a directory, the copy is updated in the same run, and the Enclave and YubiKey wraps it held are removed from it.

#### If it is cut off

A rekey cut off before the swap has changed nothing, and running it again starts over. One cut off during the swap leaves the store between two keys, and every other command, `sync` and `init` included, refuses and names `passbox rekey`. Run it again and it finishes the swap.

A command that had unlocked before the rekey and writes after it, such as an `add --replace` left waiting for its value, refuses and asks to be run again.

If another machine still writes under the old key, `sync` leaves its files in the copy, says how many, and pulls none of them.

#### Reading the old store

The folder in `classic/` is a whole store. Point passbox at it to read from it:

```bash
PASSBOX_DIR=~/.passbox/classic/<time> passbox ls
```

It holds what the store held at the moment of the rekey, and nothing added since.

#### Where the wraps go

A P-256 key opens the Secure Enclave wrap and the YubiKey wrap. In a copy of a hybrid store they would be the weak way in, so both live in `~/.passbox/wraps-local/`, which never syncs. A copy opens with the recovery passphrase only, and so does a replacement Mac.

#### What it costs

- A secret file grows by about 1.4 KB and an audit line by about 2.8 KB. The store's public key goes from 62 characters to 1,959.
- A copy can be opened by grinding the passphrase, where a YubiKey wrap had nothing to grind.
- Reading a secret file by hand needs an `age` that knows the hybrid recipient. Version 1.3.2 opens one.

## Unattended

A daemon cannot answer a fingerprint prompt at 3am, so the goal is that it never has to read passbox at all after it starts.

### Inject at launch, and stop reading

Try this first. One approval, and the value lands in the process environment where every child inherits it:

```bash
passbox exec --env GITHUB_TOKEN=github/token -- ./your-daemon
```

Several `--env` and `--stdin` secrets share one approval: `exec` grants them together for 30 seconds and reads each through that token, and if the grant is refused it falls back to one prompt per secret.

Nothing shells out to passbox again for the life of that process, so it runs for weeks on one fingerprint and needs you only when you restart it. This works with no code change wherever a credential layer already prefers an environment variable over its providers.

Cost: the value sits in the environment for the process's lifetime, and anything running as you can read it with `ps eww`. Use `--stdin` where the child takes a secret that way.

### A grant, for what cannot be injected

Some secrets have no usable variable name, and some jobs pick what they read at runtime. For those, one approval mints a **token** that opens exactly the secrets it was granted, to whoever holds it, until it lapses:

```bash
export PASSBOX_TOKEN=$(passbox grant acme/signing-key acme/api-key --for 86400)
```

The token goes to stdout only and the covered names to stderr, so `$(...)` captures the token alone. It never goes to stderr, which lands in scrollback, CI logs and agent transcripts. Reads that present it are audited as `by token`.

**A namespace is refused.** `grant acme` would hand over everything under it to save one prompt, and it scopes on how the store happens to be laid out rather than on what the job reads: put everything at the root and a namespace rule protects nothing.

```bash
passbox grant acme
passbox: acme is a namespace holding 9 secrets, ask for the ones this needs:
  acme/api-key
  acme/signing-key
  ...
```

The refusal lists them, so you can copy the names from it. When the broker's key is still warm from a recent read, the refusal comes before any prompt. Otherwise it comes after one.

**24 hours is the ceiling** and it cannot be raised. A token that never lapses would work like a password. A job that must run unattended with no end date should use injection.

Restarting the broker revokes every outstanding token:

```bash
pkill -f "passbox broker"
```

### A supervisor that starts its own workers

A daemon that starts workers holds one parent token and gives each worker a child for that worker's names only. A child mints with no prompt when every name is in the parent and it ends no later than the parent. Without `--for` it ends when the parent does. One grant holds at most 64 live children. Anything wider prompts like any grant.

```bash
parent=$(passbox grant w1/key w2/key --for 86400)        # one fingerprint a day
child=$(printf '%s\n' "$parent" | passbox grant --token-stdin w1/key)
printf '%s\n' "$child" | docker run -i worker passbox exec --token-stdin --env KEY=w1/key -- ./work
```

`--token-stdin` reads the token from the first line of stdin, so it is never in an environment or a file, where `docker inspect` and `ps eww` would read it. `exec` leaves the rest of stdin to its child. Each mint is audited as `delegated`, with the parent's grant id.

Cost: a leaked child opens its worker's names until the parent lapses, and the supervisor's memory holds the parent, which opens every name.

### Mint once per process

A token caches on the client that minted it. A factory that builds a fresh client per call mints a fresh grant per call, and each one is a fingerprint. Memoise it. The symptom is repeated `granted` for one secret and one agent in `passbox audit`.

## Another machine

A Linux box with no Secure Enclave can read a secret held by a Mac. The fingerprint happens on the Mac; the client holds no store and no key, so a copy of it is worth nothing.

Verified from a Raspberry Pi on a LAN and a fly.io machine in another country, both over Tailscale.

### On the Mac

The broker has to be **already running, in your login session**. One started by an incoming connection cannot raise a Touch ID prompt: whoever calls `evaluatePolicy` has to be somewhere a sensor is reachable. A LaunchAgent is how you get that.

Start the Homebrew service as your user, not with sudo, since a sudo service has no login session. Then forward the tailnet port to the broker:

```bash
brew services start passbox
tailscale serve --bg --proxy-protocol 1 --tcp 8787 tcp://127.0.0.1:8787
```

The service is the one way to keep the broker running. Do not add a LaunchAgent of your own beside it: launchd keeps both alive, and the second to start takes the socket while the first keeps the tailnet port, so local commands and remote clients reach different brokers. A build from source has no service, and its broker starts on demand with the first command that needs it.

With only the Tailscale app and no `tailscale` command, run the same line as `/Applications/Tailscale.app/Contents/MacOS/Tailscale serve ...`. passbox prints it that way when it finds no `tailscale` on `PATH`.

### Why `serve` rather than binding the tailnet address

The broker binds `127.0.0.1:8787` and Tailscale forwards to it. Binding the 100.x address directly looks right and does not work: macOS runs Tailscale as a network extension, the socket accepts the connection, and the first read fails with `ENOTCONN`. Measured 2026-09-27, and reproduced with a plain Python server, so it is the platform rather than passbox.

Cost: loopback has none of the unix socket's `0600` protection, so any local user can reach that port. It is the only inbound path macOS delivers.

`--proxy-protocol 1` makes Tailscale open each connection with the node's tailnet address, since through `serve` the broker only ever sees `127.0.0.1`. The broker resolves that address with `tailscale whois`, so the prompt and the audit log name the host, as in `claude on server (someone@example.com, 100.64.0.7)`. The name comes from the control plane, not from the client. The broker refuses a connection without the header, because a client could otherwise send its own and claim any host. Set `PASSBOX_AGENT` on the client to name the job as well, such as an orch job id.

Cost: a local user who connects to the loopback port directly can write a header that names another tailnet host. It does not get past the prompt, but the prompt can then name the wrong host.

### On the client

```bash
curl -fsSL -o passbox.tar.gz \
  https://github.com/gabrielkoerich/passbox/releases/latest/download/passbox-x86_64-unknown-linux-musl.tar.gz
tar -xzf passbox.tar.gz && sudo install passbox /usr/local/bin/

echo "100.x.y.z" > ~/.passbox/host      # the Mac's tailnet address, or its MagicDNS name
passbox get github/token --reveal
```

The client appends port 8787 when the line has no port, and `host:port` names another. Use a name or an IPv4 address, since the colons of an IPv6 address read as a port. The release binary is x86_64. On ARM, such as a Raspberry Pi, build it with `cargo install passbox --no-default-features`.

`PASSBOX_HOST` does the same for one run. A configured host wins over anything on the client's own disk, so a machine with no store still asks the Mac rather than falling back to a passphrase it does not have.

`grant` and `exec` go to the Mac too. `passbox exec --env A=x/a --env B=x/b -- cmd` raises one prompt on the Mac for both, and `passbox grant` on the client mints a token there and prints it here.

### In a container

[`examples/linux-client`](examples/linux-client) has a Dockerfile with Tailscale and the client, and a fly.io deployment that was used to verify this.

```bash
fly launch --no-deploy --name passbox-poc
fly secrets set TS_AUTHKEY=tskey-auth-... PASSBOX_HOST=100.x.y.z
fly deploy --ha=false
fly ssh console --pty -C "passbox get github/token --reveal"
```

Give the container a real tun device. `tailscaled --tun=userspace-networking` reaches the tailnet only through a SOCKS proxy, so an ordinary `connect()` to a 100.x address times out with no hint why. The entrypoint uses `/dev/net/tun` when the platform provides one.

### An iPhone as a second approver

Not ready to rely on: the Mac side below is built and tested, and the iPhone app in [`ios/`](ios) installs from TestFlight but has not yet paired with a Mac. It has no notifications, so it sees a request only while it is open.

```bash
passbox phone add     # shows a code, the phone dials in with it, a fingerprint here confirms if the key matches
passbox phone ls
passbox phone rm      # the phone can then open nothing
```

On a Mac whose user is not an admin, run `passbox phone add` while elevated: since Tailscale 1.106.3 its CLI runs only for the `admin` group, and enrolling reads the phone's name through it. After that the phone works from a standard account.

Once a phone is enrolled, a Touch ID prompt that goes unanswered for 10 seconds is also shown on the phone, and whichever answers first decides. With the lid closed the phone is asked at once. Face ID opens the store key inside the phone's own Secure Enclave, so a sensor still stands behind every release. The phone reaches the broker over the tailnet, set up as above, and the audit log says which approvals came from it.

```toml
# ~/.passbox/config.toml
[phone]
delay = 10     # seconds Touch ID goes unanswered before the phone is asked too
timeout = 60   # seconds the phone has when the Mac cannot prompt at all
```

The reasoning is in [docs/content/design.md](docs/content/design.md#a-phone-as-a-second-approver).

### What this does not give you

**The job is not identified.** The host comes from the control plane, but `PASSBOX_AGENT` is still whatever the caller claims.

**The Mac must be awake, unlocked, and its lid open.** Nothing can answer a prompt otherwise. A closed lid fails, and the error says so: Touch ID is unavailable, open the lid or use the recovery passphrase.

**Nobody is there at 3am.** A scheduled job wants injection or a grant, not a prompt. See [Unattended](README.md#unattended).

## Reference

### Undoing a change

Every write keeps the last 5 versions, and `rm` keeps the file too.

```bash
passbox restore github/token            # list versions
passbox restore github/token --index 0  # put the newest one back
```

### What is on disk

```text
~/.passbox/
  store/<random-id>.age     one self describing secret per file
  store/<random-id>.tomb    deletion marker
  store/.versions/<id>/     earlier versions, never synced
  wraps/recipient           the store public key, no secret in it
  wraps/recovery.age        the store key under your passphrase, once sync is on or when there is no Enclave
  wraps/yubikey.age         the store key under the YubiKeys, once one is added
  wraps/yubikey.recipients  the YubiKey recipients that wrap holds
  wraps/se-<host>.json      the store key under that Mac's Secure Enclave
  wraps/phone-<host>.json   the store key under an enrolled iPhone's Secure Enclave, never synced
  wraps-local/              the Enclave and YubiKey wraps of a post-quantum store, never synced
  classic/<time>/           the store a rekey replaced, never synced
  rekey/                    a rekey in progress, never synced
  audit-<host>.log          one encrypted record per line
  grants-<host>.age         project approvals, never synced
  config.toml               where sync copies to, the plugin and SSH windows and the phone delay, never synced
  windows-<host>.json       the hash of the approved plugin windows, never synced
  windows-ssh-<host>.json   the hash of the approved SSH windows, never synced
  plugins/                  installed plugins, never synced
  ssh-keys.pub              the public halves the SSH agent lists, never synced
  broker.sock               the approval socket, never synced
  ssh-agent.sock            the SSH agent socket, never synced
  host                      on a client, the Mac to ask, never synced
```

The filename is a random id. Names live inside the ciphertext, so nothing on disk says what a secret is called. What still leaks: how many secrets exist, their sizes, and their modification times.

### Environment

| Variable | Effect |
|---|---|
| `PASSBOX_DIR` | Where the store lives, default `~/.passbox` |
| `PASSBOX_REMOTE` | Overrides the destination for one run, ahead of the one `sync --enable` recorded |
| `PASSBOX_AGENT` | Name shown in the prompt beside the secret |
| `PASSBOX_HOST` | The Mac to ask, for one run, ahead of `~/.passbox/host` |
| `PASSBOX_NO_AUTOSYNC` | Set to stop a write copying to the configured directory |
| `PASSBOX_PASSPHRASE` | Supplies the passphrase for CI and headless use, and turns off the Enclave path |
| `PASSBOX_TOKEN` | A grant token, used for reads it covers |
| `PASSBOX_NO_ENCLAVE` | Refuses any Secure Enclave operation. The tests and CI set it, so a bug fails them instead of asking for a fingerprint |

passbox moves `PASSBOX_TOKEN` and `PASSBOX_PASSPHRASE` out of its environment when it starts and overwrites their bytes, so `ps eww` cannot read them and nothing it runs inherits them: not the `exec` child, a plugin, an MCP command, git or the broker. A secret injected under one of those names with `--env` still reaches the child.

### Building

```bash
cargo test --features mock-enclave                  # everything, the broker through a fake enclave
cargo test secure_enclave_round_trip -- --ignored   # the real Enclave, needs a finger
```

`mock-enclave` swaps the Secure Enclave helper for a fake that prompts nobody and logs each prompt a person would have seen, so the tests can count them. It is for tests only: a release build with it does not compile, and a build with it aborts outside a cargo target directory. A plain `cargo test` skips the tests that need it.

`build.rs` compiles the Swift helper with `swiftc` from the Command Line Tools.

### Fields in one entry

An entry can hold more than a password. The first line is the secret, later `key: value` lines are fields, which is the layout `pass` uses and `import pass` keeps. A field whose value spans lines is a YAML block, as gopass writes it: `key: |`, then each line indented by two spaces.

```
hunter2
username: gb
license key: |
  line one
  line two
```

```bash
passbox get db/prod                   # the field names, every value hidden
passbox get db/prod --reveal          # the whole thing
passbox get db/prod --reveal --field username  # just that one
passbox get db/prod --format json     # the fields as JSON, each value null unless --reveal
passbox copy db/prod                  # the password alone, to the clipboard
passbox copy db/prod --field username # that one, to the clipboard
passbox fields db/prod                # the field names, such as password, username, url, and none for a note
```

At a terminal, `passbox add db/prod --field username --field url` asks for the password hidden and twice, as usual, then asks for each field by name. `-m` then reads more fields and notes one per line until an empty line. Field values and notes show as you type. Without either, `add` asks for the password alone. Piped input is stored whole.

`get` hides every value unless `--reveal`, so its output is safe in a terminal's scrollback, on a shared screen, in a pipe or in front of an agent. `--reveal` prints the values only when stdout is a terminal. `--format json` and `--format yaml` give the same entry as data: its name, whether it is a note, each field with its value, and the free notes, every value `null` until revealed.

Reading one field hands a caller the password without the note beside it. The broker cuts the field out, so the rest of the entry never leaves it. A note is one text and has no fields, so `--field` on a note is refused and `copy` takes it whole. `copy` also takes whole a text of several lines with no field, such as a key that `import pass` brought in. `copy` on an entry with fields and no password is refused, so name the field.

### Whole text: certificates, JSON keys, recovery codes

A value that spans lines and is not `key: value` fields, such as a PEM, a service account JSON file or a list of recovery codes, goes in as a blob. A blob is never parsed, so a header like `Proc-Type: 4,ENCRYPTED` stays part of the text.

```bash
passbox add tls/key --blob                    # paste, then Ctrl-D
passbox add gcp/key --file service.json       # or read a file
passbox exec --env KEY=tls/key -- ./deploy    # the whole text in the variable
passbox exec --file GOOGLE_APPLICATION_CREDENTIALS=gcp/key -- ./job
```

`--file VAR=name` writes the value to a private temporary file, sets `VAR` to its path and removes the file when the child exits. Use it for tools that only take a path. The pasted text echoes at a terminal, and `--blob` and `--file` refuse `--field` and `-m`. Do not use `--field` on a blob, since it would still parse the text.

### Using it from a program

Launch the program under `passbox exec` and read the environment. It needs no library and no dependency:

```bash
passbox exec --env API_KEY=acme/api --env DB=acme/db -- ./deploy
```

One prompt covers every `--env`. The whole entry lands in the variable, so a program that wants a field splits the `key: value` lines itself. [`examples/rust`](examples/rust) runs itself this way.

There is no in-process read. `passbox get --reveal` refuses a pipe, and the `passbox` crate is the CLI alone since 2.0.0, so `cargo install passbox` is still how it installs outside Homebrew.

[`examples/`](examples) also holds [Python](examples/python) and [TypeScript](examples/typescript) clients, each with a runnable self-check. The same shape works in any language: shell out to `passbox exec` to hand a secret to a child process, and mint one grant per process rather than one per read.

For agents, see [AGENTS.md](AGENTS.md), and the [`SKILL.md`](SKILL.md) that teaches a coding agent to use passbox. Install the copy that matches your binary with `passbox skill install`, and run `passbox skill check` after an upgrade, since it exits 1 when the installed copy is older or differs.

## Comparisons

### pass

passbox was built next to [pass](https://www.passwordstore.org), and both can stay installed. The table shows where each one is the better tool.

| | `pass` | passbox |
|---|---|---|
| Private key at rest | a portable file under a passphrase, attackable offline | sealed to the Secure Enclave, inert on any other machine |
| Entry names | plaintext filenames, and in git commit subjects | inside the ciphertext |
| Authorisation | one GPG passphrase, then the agent caches it | every read prompts, and a grant scopes named secrets for a time |
| Who asked for it | unknowable | named in the prompt and in the audit log |
| Giving one to an agent | prints to stdout | injected into one child, and scrubbed from its output |
| Asking from an agent | a shell command it composes | MCP tools that cannot return a value |
| A job at 3am | the agent holds the passphrase | injected at launch, or a token scoped to named secrets |
| Another machine | copy the key there | it asks the Mac, and the fingerprint happens there |
| Maturity | a decade old, packaged everywhere | young, unreviewed |
| Platforms | anywhere GPG runs | macOS holds the store, Linux asks it |
| Ecosystem | browser, mobile, dmenu, otp, import | Python, Rust and TypeScript clients, and an MCP server |
| Losing the machine | keys are portable and backed up by design | the store is gone unless sync is on, then a passphrase or a YubiKey opens it |
| Reading the source | 721 lines of shell | about 5,800 lines of Rust and Swift, plus a daemon |

The first eight rows are why passbox exists. In the rest, `pass` is the better tool: it is older, it runs everywhere, and you can lose your only machine without losing your secrets.

## Security

### What has been checked

The parts that came from elsewhere carry other people's review. age and scrypt come from the `age` crate. The Secure Enclave, HKDF and AES-GCM come from CryptoKit. The hardware guarantee is Apple's.

What is ours is the composition, and these are the checks on it:

- A second implementation, Python's `cryptography`, opens what CryptoKit sealed. Two libraries agreeing is the evidence the construction is standard rather than something invented here. It also checks that a stranger's key, a flipped tag byte and a swapped ephemeral key are all refused, and that no ephemeral key repeats. Run it with `uv run --with cryptography tests/ecies.py <path-to-passbox-se>`.
- The reference `age` CLI opens the secret files, so the store is standard age and stays readable with off the shelf tools if passbox goes away. Version 1.3.2 opens a post-quantum store's files and its passphrase wrap.
- Tampered and truncated files are refused: secrets, the recovery wrap, audit records, and grants, which fail closed to no grants at all.
- The base64 the helper is fed matches the RFC 4648 vectors.

### Disclaimer

This is not proven and it is not fault proof.

It is young, and no independent security review has happened yet. Cross-implementation tests raise confidence, but they do not replace an audit.

Use it for the secrets your agents reach for. Keep another copy of anything you cannot afford to lose. Findings are welcome.

## Licence

MIT
