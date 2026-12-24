+++
title = "Design"
description = "Why passbox is built this way, and what each decision cost"
weight = 2
+++

Why passbox is built this way, and what each decision costs.

## The constraint that shaped it

It must build and run with no Apple Developer Program membership.

An earlier attempt at a Touch ID helper created a `kSecClassGenericPassword` item with biometric `SecAccessControl`. Unsigned it returned `-34018`. Ad-hoc signed with `keychain-access-groups` the process was SIGKILLed at launch. That entitlement needs a provisioning profile, which needs a paid identity.

A different API gets past this. CryptoKit's `SecureEnclave` returns the private key as a `dataRepresentation` blob that only that Secure Enclave can use. The blob is an ordinary file, so there is no keychain item and no entitlement. `age-plugin-se` is the proof: it is `adhoc, linker-signed`, carries no entitlements and no team identifier, and works from a Homebrew bottle.

Verified on this hardware: an ad-hoc signed binary created a biometry-gated Secure Enclave key and raised a Touch ID prompt.

## No index

Each secret is one file. The name and the policy live inside the encrypted payload, and the filename is a random 16 byte id.

Rejected: a single `index.age` mapping names to ids. It changes on every write, so two machines conflict on it constantly, and resolving that needs a git merge driver that decrypts both sides, unions by name and re-encrypts. With one file per secret there is no shared mutable file.

Rejected: hashing the name into the filename. Anyone holding the directory could hash a wordlist against it.

Cost: listing names decrypts every file. At a few hundred secrets that is milliseconds, and the broker reuses the key it already holds rather than prompting again.

## One store key, several wraps

One age key encrypts every secret, X25519 unless the owner asked for [the post-quantum hybrid](#a-post-quantum-store-key-is-opt-in). It is never written unwrapped. Three kinds of wrap open it: one Secure Enclave key per machine, a YubiKey, and a recovery passphrase. The last two exist only once sync is on. A fourth is optional and stays on the Mac that made it: the same key under an enrolled iPhone's Secure Enclave, see [A phone as a second approver](#a-phone-as-a-second-approver).

## Sync is off, and the passphrase comes with it

`init` writes only the Enclave wrap. A fresh store holds no file that an attacker could take away and grind at, because the only wrap is bound to one Secure Enclave.

`passbox sync --enable` creates the portable wrap, a YubiKey or a passphrase, and nothing creates it before then. The passphrase is the weakest link in the design, and only sync needs it: a second machine cannot open the copy any other way. So the passphrase does not exist until the user asks for sync and is told the cost.

Rejected: asking for a passphrase at `init`, which is what the first version did. It writes the one attackable file on day one, for a store that may never leave the Mac.

Cost: a default store has no way back. Lose the Mac and the secrets are gone, which `init` says in as many words.

git stays separate from this. It backs up the encrypted secrets and excludes the Enclave wraps, so a git remote holds nothing that can open anything. That covers deleting a secret by accident. By design, it does not cover losing the machine: sync covers that, at the cost of a passphrase.

Rejected: a Secure Enclave recipient per secret. It gives hardware enforcement on every read, prompts on every read, and turns key rotation into a rewrite of the whole store.

Rejected: the age plugin protocol. With wraps the Enclave key never appears as an age recipient, so there is no plugin at runtime and the prompt text stays ours.

Cost: one key opens everything, so the Touch ID prompt is the gate on a read, not the key. Cost: adding a Mac needs the YubiKey or the recovery passphrase once.

The public key sits in the clear at `wraps/recipient`. Writing a secret therefore needs no unlock and raises no prompt. Reading is what costs a prompt.

## A post-quantum store key is opt-in

`init --post-quantum` and `rekey` give a store age's hybrid key, ML-KEM-768 with X25519. A file under it opens only if both are broken.

Rejected: making it the default. The `age` release that carries it was two days old when this was written, and a hybrid secret file is about 1.4 KB larger.

Rejected: moving every store to it on upgrade. It changes how a copy is opened, and that is the owner's choice.

**Both kinds stay.** `StoreKey` holds either, and the key's own text says which. A classic store is still made, opened and written, and `crypto::key` is the one module that allows what `age` deprecates.

**A rekey stages, checks and swaps.** It writes the whole store under the new key in `rekey/`, opens every staged secret and version with the new key and compares it with the live one, checks each tombstone's seal, opens the new passphrase and Enclave wraps, then swaps by rename. The YubiKey wrap is not opened, since that needs a touch. The store it replaced goes to `classic/<time>/`. Rejected: writing in place, as the first seal does. A run cut off there leaves files under two keys and wraps for one. Cost: the store is on disk twice until the owner trashes `classic/`.

**A swap that was cut off is finished by running `rekey` again.** `rekey/ready` marks a staged store that passed its check. While it exists every other command refuses, `sync` and `init` included, since either would rebuild a folder the swap had moved away. Rejected: finishing it on the next unlock, which would move the store in the middle of a read.

**One rekey at a time.** `rekey` holds a lock on `rekey.lock` for its whole run. Rejected: no lock, since the message a refused command prints names `passbox rekey`, and a second one would run the swap or clear `rekey/` under the first.

**`ready` lists what the swap must find, and whether each folder replaces one.** Where a folder's swap stands is read from where the folder is: staged, live or kept. Rejected: a progress file written after each rename, which a crash between the rename and the write left one step behind, so the next run took a finished folder for a lost one. A listed folder that is in none of the places a swap leaves it means the staged store was damaged. With nothing moved the rekey is dropped. Otherwise it stops and names `classic/<time>/`, since swapping the rest in would leave secrets under one key and wraps for the other. Cost: that last state needs a person to move folders back.

**A key from before the rekey writes nothing.** `put` and `delete` compare the key they are given with the pin. Rejected: trusting the caller, which let a command that unlocked first and wrote later store a value only the old key opens.

**A hybrid store pulls no secret file under another key.** A directory sync reads the header of each incoming secret file and leaves a classic one in the copy, with a count. Rejected: pulling it and letting the read fail, which also replaced a readable value with an unreadable one. Cost: an rclone copy is not filtered.

**A write during a rekey stops it.** There is no store lock, so `begin_rekey` records a hash of every file under `store/`. `commit_rekey` puts `rekey/checking` down, which makes every other passbox refuse to write, compares the hashes again, and only then writes `ready`. Rejected: comparing without the marker, which leaves a gap for a delete to land in and be undone by the swap.

**The copy comes in before the rewrite.** A rekey gives every file a new modification time, and sync lets the newest win, so a directory copy is pulled first. Cost: an rclone or git copy is not, and the owner is told to sync.

**P-256 wraps leave the copy.** The Enclave wrap and the YubiKey wrap each sit beside the public key that opens them. In a copy of a hybrid store they would be the weak way in, so a hybrid store keeps them in `wraps-local/`, which never syncs, and a directory sync removes the ones a copy still holds. Rejected: syncing them as a classic store does, which leaves a copy no stronger than P-256. Cost: a copy opens with the passphrase only, and a passphrase can be ground.

**The old key's approvals go with it.** Project grants, plugin windows and SSH windows are signed under the store key, and the phone's wrap holds it. A rekey sets them aside and each is asked for again. Rejected: signing them again under the new key, which carries an approval across without asking.

**The broker drops a key the store no longer names.** It compares its cached key with the recipient before each use, so a rekey needs no restart.

Cost: on the Mac itself the store key still sits under a P-256 Enclave wrap. macOS 26 has ML-KEM keys in the Secure Enclave, and a wrap that uses one is not built.

Cost: only one machine may be using the store. Another one pins the old key and refuses the new one as a planted wrap, and it would keep writing files under the old key that the rekeyed Mac cannot open. `rekey` refuses when it finds another Mac's Enclave wrap, and it cannot find a machine that opens the copy with a passphrase or a YubiKey.

Cost: a copy made before the rekey opens with the old key for as long as it exists.

## The prompt

`age-plugin-se` passes an `LAContext` into the key operation but carries no reason string, so it shows the generic system prompt. passbox authenticates first, with `LAContext.evaluatePolicy` and its own `localizedReason`, then hands that authenticated context to the key operation. The user sees one prompt, with our wording.

macOS composes the dialog as `<binary> is trying to <reason>.`, so every reason is written as a verb phrase that finishes that sentence, and the helper is unpacked under the name `passbox` because the binary name is the title the reader sees. The result is `passbox is trying to release the password for github/token to claude-code.`

Both of those came from photographing a live prompt. Reading the code had given `passbox-se is trying to claude-code wants the password for github/token.`, which is broken English in the one place the design depends on being read.

The helper is Swift because CryptoKit's `SecureEnclave` is the only API that returns a usable key blob. It is compiled by `build.rs`, embedded in the binary, and unpacked to `~/Library/Caches/passbox` on first use, so `cargo install` and `brew install` stay one step.

Cost: a second language, and `swiftc` at build time.

## What the prompt can and cannot tell you

**The secret name in the prompt is trustworthy. The agent name is not.**

The caller sets the agent name with `PASSBOX_AGENT`. The broker cannot verify it, because the peer on the socket is always `passbox` itself and the real agent sits somewhere up the process tree behind a shell. The broker reads the peer pid from the kernel with `LOCAL_PEERPID`, walks the process ancestry, and records it in the audit log. When `PASSBOX_AGENT` is unset, the prompt name comes from that ancestry: the first process that is not passbox and not a shell. It is still a label, as unverified as the variable it replaces.

Two things hold: no agent gets a secret without a finger on the sensor, and the prompt names the secret that gets read.

For a request over the tailnet the host part is verified. The PROXY header gives the broker the node's address, `tailscale whois` names it from the control plane, and the prompt reads `<agent> on <host>`. The agent part is still what the client sent.

So passbox has no per-agent allowlists. They need verifiable identity, which means matching the ancestor's code signature.

## The broker

The broker is a single process serving a unix socket at 0600, with a thread per connection. A prompt holds the broker's lock, so only one dialog is ever on screen and the next request that needs one waits for it, as long as it takes, with no timeout and no retry. With a phone enrolled the dialog still never times out, and the phone is asked beside it once it has gone unanswered. Tokens sit behind a lock of their own, so a token read is answered while a prompt waits. There is no async runtime, because a biometric prompt blocks anyway. The first command to need it starts it, so a local read needs no install step. `brew services start passbox` keeps it running as a LaunchAgent, which the SSH agent and tailnet clients need. Rejected: a hand-written LaunchAgent as a second route. launchd keeps every job alive, so with both loaded two brokers run, and the second takes the socket while the first keeps the tailnet port.

It holds the store key for 300 seconds of inactivity and then drops it, and keeps running. Rejected: exiting to drop the key, which it did before the SSH agent. `SSH_AUTH_SOCK` must always reach a live socket, or every `ssh` and `git` call fails until something starts the broker again. Cost: the key is cleared in place, which relies on the wiping allocator below, where exiting handed the memory back to the kernel. It exits when the binary it was started as is replaced, as `brew upgrade` does, between requests, so launchd starts the new version. Rejected: a Homebrew `post_install` that restarts the LaunchAgent, which knows only that one install path. The cost is the same as any restart: live grants end.

Every read raises the prompt. A grant token is the only way to skip it: the broker holds the granted values in memory and releases them without asking again until the token lapses.

A grant that presents a live token mints a child with no prompt when every name is in the parent and it expires no later. It is answered under the token lock, like a token read, so it never waits behind a prompt. The child keeps the parent's grant id, and the audit records it on `granted`, `delegated` and `by token`, so every worker read traces back to the one fingerprint. Rejected: a `passbox agent` socket like ssh-agent, which is a second daemon doing the broker's job and a bearer credential to whoever reaches it. Rejected: binding a grant to the supervisor's process tree through `LOCAL_PEERPID`, which cannot see into containers on the tailnet. Rejected: short-lived or single-use children, since workers restart and re-read all day, so the narrowing is by name. Cost: a leaked child opens its names until the parent lapses.

`--token-stdin` on `grant` and `exec` reads the token from stdin a byte at a time, so it is in no process environment and `exec` leaves the rest of stdin to its child. Rejected: a buffered read, which would take input meant for the child.

Rejected: per-secret modes and a per-agent approval window. An earlier version let a secret be marked open, approved for a window after one prompt, or blocked with a never flag. One rule is simpler, and a never flag gave false assurance, because one key opens the whole store and any process running as the user reads around a software flag. Cost: a secret an agent reads often now needs a grant or injection at launch.

While the broker holds the key it is the boundary, so it is hardened to hold it. It refuses a same-user debugger with `PT_DENY_ATTACH`, takes no core dump, and runs under a global allocator that wipes every freed block, so a decrypted secret does not linger in freed memory. The binary and the Enclave helper are signed with the hardened runtime. The release binary carries a Developer ID signature, the helper and source builds are ad hoc.

Cost: the broker holds the key in memory while it runs, so a grant can release its secrets without asking again. The hardening stops a reader running as the same user. Root still reaches the key.

## A phone as a second approver

`passbox phone add` enrolls one iPhone. After that, a Touch ID prompt nobody has answered for 10 seconds is also shown on the phone, and whichever answers first decides. With the lid closed no prompt can be raised, so the phone is asked at once.

Status: the Mac side is built and tested against a phone written in the tests. The app is in `ios/`: its protocol and both boxes are tested against the same bytes the broker is, and it installs on a phone from TestFlight. It has paired with a Mac and approved from the phone. Notifications go through a push relay, described below, which is not yet deployed.

**The phone is one more Enclave wrap.** The store key is sealed to a P-256 key the phone makes in its own Secure Enclave, gated by Face ID, with the same ECIES the Mac's wrap uses. So the phone cannot say yes, it can only open the store key, and a finger or a face on a sensor is still the one thing that releases anything.

What is sealed to the phone is the store key masked, by exclusive or, with random bytes kept in the Mac's wrap file. The phone opens and returns the masked copy and the broker takes the mask off, so the phone never holds the store key itself. `passbox phone rm` deletes the file and the mask with it, so a copy the phone kept from any `pending` reply opens nothing afterwards.

Rejected: rotating the store key on removal. It re-encrypts every secret, and the old ciphertexts in git and in backups stay under the old key anyway.

Rejected: a wrap the broker opens when the phone sends a signed yes. The key would then sit behind software on the Mac, and the rule that nothing is read without a sensor would hold only as long as that software did.

**Enrollment** takes a code and a fingerprint. `phone add` opens a two minute window and prints six digits. The phone dials the broker over the tailnet with the code and its public key, and shows a pairing code: the first three bytes of the key's SHA-256, such as `EE 5C 83`. The Mac raises `passbox is trying to let <node> with key EE 5C 83 approve reads from now on`, with the node named by `tailscale whois`, and the owner touches the sensor only if the two codes match. The fingerprint opens the store key, the broker seals it to the phone's key and writes `wraps/phone-<mac>.json`. The phone gets back a random bearer, of which the file keeps only the hash. One approval on the phone that releases nothing then proves the pairing. The broker runs that round and removes a phone that fails it, and no prompt asks a phone before it has passed, so a `phone add` cut short leaves nothing that approves. A fingerprint given after the window has closed is refused.

The code is single use, and five wrong ones close the window. The pairing code is there because the node name is not proof: the tailnet port is on loopback, so any process on the Mac can connect, forge the PROXY header with the phone's address, and send its own key under the phone's name. It cannot make that key's code match the one on the phone. Rejected: trusting the name alone, which would let a process running as the owner turn one touch into the store key. Cost: the owner has to compare the codes, and a touch given without looking still enrolls whatever asked.

**A request** is the prompt's own sentence. When the delay passes, the broker puts the reason, a request id and a one-time X25519 public key where the phone can fetch them. That state has its own lock, because the prompt it belongs to is holding the broker's. The phone opens its wrap after Face ID and returns the store key in a box made for that request: X25519 with a key of its own, HKDF-SHA256 salted with both public keys and bound to the request id, then ChaCha20-Poly1305 with the id as associated data. The broker checks the key against `wraps/recipient` before anything is released, so a wrong answer leaves the request up for a right one. The tailnet already encrypts the hop; the box is there so the answer can later travel some other way.

**Every call from the phone is checked twice**: the node `tailscale whois` names must be the one that enrolled, and it must present the bearer. The first is what the control plane vouches for. The second is what a local user forging a PROXY header on loopback does not have. Neither gets past the store key check, which only the phone's Enclave can satisfy.

**When `whois` names no one**, a call from the address the phone enrolled with takes the name stored at enrollment. Since Tailscale 1.106.3 the CLI on macOS runs only for the `admin` group, so a broker under a standard user gets no name at all, and a daily account that is not an admin is what a hardening check asks for. The stored node label ends with the tailnet address and the PROXY header carries that address without the CLI. The bearer and the store key check are unchanged. The cost is that the name is no longer confirmed on each call: if the tailnet gave the phone's address to another node, the broker would still show the phone's name, and that node would still need the bearer. Rejected: refusing until `whois` works, which leaves the phone unusable for a standard user, and naming any address without `whois`, which would let an unnamed host through. Any other address stays unnamed and is refused. Enrolling still needs `whois`, so `passbox phone add` needs an admin session.

An open app holds one `pending` call open with `wait` and `seen`, the id it has on screen, and the broker answers it the moment the waiting request differs from that one: a new request appears, or the one on screen is answered or withdrawn. Rejected: asking every second or two, which is a `tailscale whois` and two log lines on the Mac each time, for as long as the app is on screen. The app keeps that call open through Face ID, drops the request on screen when it goes to the background, and asks again after an answer that failed, so it never offers one the Mac has dropped.

The first answer wins. A release on the phone kills the helper holding the Touch ID dialog, and a fingerprint on the Mac withdraws the request from the phone. A refusal on either ends both. A caller that hangs up, such as a command `timeout` killed, ends both too: the broker looks at its connection once a second while a prompt waits, and once before raising one that queued. The next prompt then waits a second, and the app keeps its buttons off for a second on a new request, so a touch meant for the one that vanished does not approve another. With a dialog on screen the request stays on the phone as long as the dialog stays up, since it is the same question. With no dialog, the phone has 60 seconds, because nothing on screen says a request is hanging. `[phone]` in `config.toml` sets both, as `delay` and `timeout` in seconds, at most a day each. A `[phone]` table the broker cannot read leaves the defaults in place for reads, so a typo does not stop Touch ID.

The helper exits with status 3 when it cannot show a prompt: the sensor is unreachable, or the system keeps dismissing the prompt, as when the lid closes on it. The broker asks the phone at once on that status, and also when the helper cannot start. Rejected: matching the helper's message, which a reworded sentence would break without a test noticing.

The audit log gets `approved on phone` with the prompt's sentence, ahead of the usual line for what was released, and `enrolled` and `removed` for the phone itself.

Wire format, one JSON line per connection to the tailnet port, replies as every other op: `{"op":"phone","agent":"","action":...}`.

| `action` | Sends | Gets |
|---|---|---|
| `enroll` | `params`: `code`, `public_key` as base64 X9.63 | JSON with `token`, the bearer, and `mac` and `phone`, the two names to show |
| `pending` | `token`, and optionally `params`: `wait` in seconds, at most 30, and `seen`, the id on screen | empty, or JSON with `id`, `reason`, `since`, `key`, and the wrap's `ephemeral` and `ciphertext` |
| `answer` | `token`, `name` as the id, `params`: `ephemeral` and `sealed` in base64, or `deny` | `ok` |

The app keeps the protocol and the boxes in a Swift package with no screen in it, which `swift test` runs on Linux with swift-crypto in place of CryptoKit. One sealed answer is pinned byte for byte in that package and in the broker's tests, and the bytes came from Python's `cryptography`. So the two sides are never tested against each other, each is tested against a third, and neither CI needs the other's toolchain.

The app has two tabs. Status is the name on black with one thing under it: a line saying the Mac is being watched, or the Mac's sentence word for word, so it can be compared with the dialog on the Mac, over a button that asks for Face ID. Settings states the pairing and sets nothing. It keeps one keychain item that does not leave the device: the bearer, the Mac's address and the Enclave's blob for the key.

Cost: the Mac must be awake and the broker running in the login session, as for any tailnet client. The phone approves for a Mac that is on but unattended. It does nothing for one that is asleep.

Cost: only prompts the broker raises reach the phone. `passbox audit` and the other commands that unlock on their own still want the Mac's sensor.

Cost: what the phone shows is what the Mac sent it. A process that already runs as the owner can word a prompt as it likes on the Mac today, and it can do the same to the phone.

Rejected: Handoff or Continuity, which have no API to raise a biometric prompt on another device. Rejected: a passkey on the phone, which wants a QR scan and Bluetooth range on every use. Rejected: Tailscale as the wake-up, because an iOS app cannot listen in the background, so the tailnet carries the answer and something else has to carry the knock.

**The knock is a push through a relay.** Only the app's owner can ask Apple to wake the app, so the APNs key sits in a small relay, in `relay/`, and never on a Mac. The phone registers its device token there and gets an id and a secret, and hands both to its Mac with `notify` once paired. When a request goes to the phone, the broker sends the relay those two on a thread of its own, and the phone shows "Your Mac is waiting for an approval". The secret's name and the agent stay on the Mac, and the phone shows the Mac's own sentence once opened. The relay keeps a hash of each secret, so its store alone cannot push.

Rejected: the APNs key on each Mac, which works only for the key's owner and cannot ship to anyone else. Rejected: binding the relay to one host. Its core takes a store and an HTTP/2 sender, with entry points for a Cloudflare Worker and for Bun on a server.

Cost: a request now leaves a trace outside the tailnet, the fact that this phone was asked at that time. The relay is one more service to run, and while it is down the phone learns of a request only when opened.

## The SSH agent

The broker serves the `ssh-agent` protocol on a second socket, `ssh-agent.sock`, next to its own. A secret is an SSH key when its value is an OpenSSH private key, so there is no naming rule and no change to the secret format. The agent signs with an unencrypted Ed25519 or ECDSA key. Rejected: RSA signing, which needs the `rsa` crate, whose RUSTSEC-2023-0071 timing leak has no fixed release, and ssh-key 0.6.7's own RSA signer rebuilds the key from one prime twice and always fails. Cost: an RSA key is imported and kept as safe as any other, but the agent does not offer it. A value with a key inside other text, such as a 1Password login with a key field, is withheld from every read until the key moves into a secret of its own. Rejected: keys only under `ssh/`, a rule to remember for no gain. A key with a passphrase is decrypted at `add` and stored without one, as 1Password does. The store already encrypts it to the Secure Enclave and every signature prompts. Rejected: keeping the passphrase and asking for it at each signature, a second prompt that guards nothing the first does not. A key never leaves bare, whatever its type, and one stored with its own passphrase does not leave at all until `add --replace` takes the passphrase once. The broker refuses it to every read, grant and plugin, and `get --encrypt` takes a new passphrase before it asks, so the broker encrypts the key and the export costs one prompt. Rejected: retrying a refused `get` with a passphrase, two prompts for one export. The check lives in `sshkey.rs`, which the client build compiles too, so a client opening its own store with the passphrase refuses a key the same way. Cost: a script that read a key with `exec` breaks. Anyone holding a synced copy and its recovery passphrase can still decrypt the key with `age`, which only a YubiKey wrap prevents.

Listing keys does not prompt, because ssh lists before every connection. The public halves sit in the clear in `ssh-keys.pub`, which `add` writes and every unlock that reads values rewrites, so a removed key drops out and a synced one appears. Each line carries the key's own comment, never the secret's name. Cost: the comment and public key of every SSH key are readable without a prompt, and a key synced from another Mac is offered only after something on this one opens the store, such as `passbox ls`.

Every signature prompts unless a [signing window](#signing-windows) covers it, naming what is signed, where to, the key by its comment, and the program that connected, or the one that ran ssh, such as git. What is signed comes from the shape of the data: an `SSHSIG` blob names its namespace, `git` for a commit, and a login names its user. Both strings come from the caller, so anything but short printable text shows as unrecognised. The prompt opens the store, the broker finds the private key whose public half matches, signs, and audits the secret name with the decision `signed`. The list decides only what is offered; the store decides what signs. Tokens and project manifests do not cover signatures.

Rejected: `ssh-agent-lib`, which needs an async runtime the broker does not have. The protocol is listing, signing and the `session-bind@openssh.com` extension, and everything else fails. Secure Enclave keys, which never leave the hardware but are P-256 only and do not sync, are a follow-up.

## Project manifests

A project lists the secrets it needs in `.passbox.toml`, and one prompt grants the whole list for that directory.

The file cannot be the authority. An agent working in the directory can write it, so a manifest that granted access would let any agent grant itself anything. It is a request: nothing is granted without a fingerprint, and the grant is bound to the SHA-256 of the file. Editing the manifest changes the hash and voids the grant, which is what stops an agent quietly adding a line and widening its own access.

The kernel supplies the directory, through the caller's pid and `lsof`. A caller that could name its own working directory could point at a manifest it had approved somewhere else.

Grants are written to `grants-<host>.age`, encrypted to the store key so a local process cannot forge one, and excluded from sync. A grant that travelled would let a machine you have never touched inherit an approval given here.

## Delivery

`passbox exec` injects into one child. The agent composes the command and never sees the value.

`--env` is what every tool supports. `--stdin` is safer, because any process running as you can read a child's environment with `ps eww`.

`exec` with two or more secrets asks once. It grants all the names for 30 seconds and reads each through that token, so a process start with fourteen secrets costs one fingerprint, and a refused grant falls back to one prompt per secret. Cost: the token stays valid for up to 30 seconds after the reads, and the `exec` process is the only caller that holds it.

Rejected: a batch read op in the broker. The grant already approves a list of names with one prompt and works from a client over the tailnet, so a second path would duplicate it.

`PASSBOX_TOKEN` and `PASSBOX_PASSPHRASE` leave the environment at startup. passbox copies them into memory it owns, overwrites the original bytes, because `ps eww` and `/proc/<pid>/environ` read the block exec wrote rather than the live table, and unsets them. A command passbox runs for someone else, an `exec` child, a plugin or an MCP command, also has both removed. Without this an agent could ask `run_with_secret` to print `$PASSBOX_TOKEN` and read the token, or the whole-store passphrase, in the tool result.

Rejected: removing them only from each child. It covers the commands an agent picks, and misses `ps eww` and every subprocess added later. Startup removal covers both, and the per-child removal stays as a second layer.

`passbox get` shows the field names and hides every value unless `--reveal`, because a terminal is not a safe place either: scrollback, tmux history, a shared screen and an agent that drives a terminal all read it. The names come from the same broker call `passbox fields` makes, so a hidden `get` releases no value, and its output may go anywhere. `--format json` and `--format yaml` give the entry as data, every value `null` until revealed, and the broker's reply says whether a whole value is a note so the data names it. Revealed text prints the value as stored, untouched, and only JSON and YAML parse it. A token lists the fields of what it opens with no prompt, as a token read does. With a broker older than the note flag, revealed JSON or YAML parses a note as fields. Rejected: masking only when the output is not a terminal, which an agent's pseudo-terminal passes. Cost: `get` without `--reveal` no longer prints a value, which breaks a habit and any script run at a terminal that relied on it. `passbox get --reveal` prints to stdout for interactive use. It refuses when stdout is not a terminal, because a pipe, a file or an agent's capture is where a printed secret leaks. The test is the terminal, not the caller, so it fails closed: the rule that refuses a known tool also refuses an unknown one.

Rejected: a blocklist of known agent names. It fails open, because any agent not on the list passes, and the list never catches up. The terminal test needs no list.

Rejected: enforcing the refusal in the broker. `get` and `exec` both send the same read, and the caller's terminal is a client-side fact the broker does not see. A client that lies about which one it is defeats a broker check too, so the guard belongs in the client where the terminal is known.

Rejected: an override flag, `--reveal` until 2.0.0. The refusal named it, so anything that hit the refusal, an agent included, learned the way past it in the same message, and the check stopped only the honest mistake. Removing it also removed the library's in-memory reads, which were built on it, so a program now runs under `exec` and reads its environment.

Cost: this is no boundary. `passbox exec --env V=name -- printenv V` still prints the value, because `exec` hands it to a child and the child can print it. passbox no longer offers a command that prints a secret into a pipe, and a caller who means to can still build one.

`passbox copy` puts the password on the clipboard, the first line of an entry, or a note whole. A text of several lines with no `key: value` line is whole too, since `import pass` and entries older than notes hold keys and recovery codes that way. The broker cuts the password out, as it does a field. Rejected: copying the whole entry as `get` prints it, since a paste goes into one password box and `pass -c` copies the first line too. Cost: the whole of an entry with fields reaches the clipboard only one field at a time, and a password with free text under it and no field is copied with that text. The value goes broker to the Swift helper to the pasteboard, never through stdout. The helper marks the entry with the `org.nspasteboard` concealed and transient types, which clipboard managers that honour the convention skip, so the secret never enters paste history. The helper stays alive to clear the clipboard after `--clear` seconds, 20 by default and at most 60, and clears only if the change count is untouched, so a value copied in the meantime is left alone. The cap keeps a secret from sitting on the clipboard for hours because of a typo.

## Plugin secrets

A plugin returns its data and never a secret. A first-party manifest can name one secret with `stdin = "<name>"`, which the `imap` plugin uses for its account: one entry, `mail/imap`, whose first line is the password and whose fields are host, port, user and TLS settings.

Such a plugin runs only inside the broker. The broker prompts naming the secret, audits it as `released`, writes the value to the child's stdin and closes it. It never puts the value in the child's env, argv, a file, a log or a reply. A request with `run` false, which asks only for approval, is refused before the prompt, so the CLI and MCP send a run request to the local broker the way a tailnet client does and print its output. With no broker, on the passphrase path, the CLI already holds the store key, so it feeds the child itself and prints the same scrubbed output.

The plugin files are writable by any process of the user, so an agent could edit `imap.py` to print the password encoded past the scrub, or edit `plugin.toml` to name another secret. Before the prompt, the broker reads every file of the first-party copy compiled into the binary and compares it byte for byte with the installed one. A difference, a missing file, or a plugin with `stdin` that is not first-party is refused with "reinstall it with `passbox plugin update <name>`". The race between that check and the run is closed by never reading the disk again: the manifest is parsed from the bundled bytes, and the script is passed from them as `/usr/bin/python3 -I -c <code>`, so a file swapped after the check never runs. The interpreter is an absolute path, so PATH cannot replace it, and `-I` keeps the plugin directory and user site packages off `sys.path`. The output is scrubbed of the value and its first line as a second guard.

Rejected: an `[env]` table mapping variables to secrets. Any process of the same user reads a child's env with `ps eww`, so an agent could poll and catch it, and on a local run the values went from the broker to the caller as JSON, over the socket to any local caller and over the tailnet to a remote one. Rejected: the password as a tool parameter, which is argv, readable by `ps`, and which the agent would have to hold. Rejected: reading the verified files from disk again at run time, which leaves a window between the check and the open. Rejected: plugin config for host and user, since one entry with fields is already how `--field` works and the whole account is one approval.

Cost: one secret per plugin, since stdin carries one value. A plugin you write yourself cannot read a secret, it has to run under `passbox exec`. The secret name is fixed in the bundled manifest, so a second account needs a new release. The script is in argv, which `ps` shows, but it is the public bundled code. Scrubbing covers the whole value and the password line, not every field, because a mail tool prints the user's own address.

## Plugins read, they never act

passbox gives what it was asked for, a secret or data, and never acts for the caller. Every first-party tool is a read. A tool that sends, adds, writes or pushes lets the caller act as the owner, and an approval or a window on it hands over that power for as long as it lasts. The `git` and `gh` plugins gated nothing, since an agent runs git and gh directly, so they were removed with `things3.add`, `mail.send` and `mail.attachments`, which wrote files. Gated git goes through the SSH agent, which prompts for every signature, and gh and a mail client get their credential for one command from `passbox exec`.

Rejected: keeping the acting tools behind a prompt on every call. A prompt then named the tool and not its arguments, so approving `mail.send` approved any recipient and any body, and a prompt that shows a cut body still cannot show all of it. Cost: 2.0.0 drops those tools, and a job that used them calls its own client under `passbox exec`.

## Calendar access

A remote plugin call runs inside the broker, a LaunchAgent, so EventKit checks Calendar access against passbox itself. A process with no `NSCalendarsFullAccessUsageDescription` is denied without a prompt, and icalBuddy then sees no calendars. The macOS host build embeds an Info.plist in the binary's `__TEXT,__info_plist` section at link time, with the identifier `com.gabrielkoerich.passbox` and the two calendar usage keys and nothing else, so the first remote calendar call raises the macOS prompt. The release job checks that the signed binary has the section bound. Rejected: an app bundle around the CLI, which Homebrew and `cargo install` do not install. Rejected: running icalBuddy on the caller's side, which a tailnet client cannot do.

The release binary is signed with a Developer ID and notarized, so TCC keeps the grant across upgrades. Its designated requirement is the identifier and team `ZEY9Z684DK`, which every release shares. Cost: the first signed release asks once more, since the grant made for the ad hoc binary does not match, and a source build is still ad hoc and may ask after every rebuild.

The Secure Enclave key does not depend on this signature. It is a CryptoKit `dataRepresentation` blob that only the Enclave can open, with no keychain item, access group or team prefix, and the embedded helper that opens it stays ad hoc. A store made by an ad hoc binary opens under the signed one. Rejected: a keychain item for the key, which would tie it to the team and need the `keychain-access-groups` entitlement.

## Plugin windows

A plugin call prompts by default. `[plugins.windows]` in `~/.passbox/config.toml` maps one exact `"<plugin>.<tool>"` to a duration, and after one approved call the broker skips the prompt for that tool from the same caller scope until the window ends. The policy belongs to the owner, who edits the file, and not to the caller, which only asks.

- A key is one plugin and one tool. A plugin name, `*` or `things3.*` is refused at load, as is a plugin that is not installed or a tool it lacks, so a window never covers a tool added later.
- Any installed tool can have a window. A `readonly` flag the plugin set itself was dropped: the plugin author wrote it, so it proved nothing, and the owner already decides by listing the tool.
- A window is capped at 24 hours, the grant ceiling, and lives in the broker's memory, so a restart ends it as it ends tokens.
- The scope is the caller identity the broker can check: the `tailscale whois` name for a tailnet request, and one local scope for everything on the Mac, since a local agent name is self declared.
- A fed plugin such as `imap` still runs from its checked bundled copy on every call. The window holds the secret in memory, as a token holds its values, and feeds it on stdin, so the key can lapse while the window runs. The call is audited `by window` and the secret `released`.

The tamper guard: the config is plain text that any process of the user can edit. The broker hashes the parsed section with each named tool's `run` and `stdin`, so an edit to the section or to a windowed tool's manifest changes the hash. A window applies only while the current hash is the approved one. A changed section makes the next plugin call prompt once with a reason listing the new windows, and approving it records the new hash in `windows-<host>.json` and ends the windows opened under the old one. A refused prompt leaves the old hash and its windows. The record is plain JSON with a MAC under the store key, so the broker can read it before a prompt to word that prompt, and a process that writes its own record cannot sign it, so a forged record opens nothing. Rejected: encrypting the record to the store recipient as project grants are, which needs the key to read it, so the broker could not word the prompt before it, and which proves nothing about who wrote it, since the recipient is public.

Rejected: grants naming plugin tools, as `passbox grant plugin:things3.logbook`. A grant is minted by the caller and travels as a bearer token, so whoever holds it sets the policy and anyone it leaks to inherits it. A window is set by the owner in a file on the Mac and covers one scope. Rejected: windows on secrets, which the broker section rejects as per-agent approval windows: a plugin window opens one read of an app, never a value. Rejected: refusing `config.toml` edits outright, which would leave no way to change a window without a new release.

A window is bound to the exact call. The prompt shows the bound arguments in call order, such as `run plugin:imap.search query="invoice" mailbox="INBOX" for claude`, and the window covers only that call, so a fingerprint allows only what its prompt showed. The window key is the scope, the tool and a SHA-256 of every declared parameter and its value, sorted by name, as JSON, with an omitted optional bound as empty, so an empty and an omitted value are one call and no value can move into its neighbour. A call with any other value prompts, and its approval opens its own window. The broker holds at most 256 windows per scope and drops the oldest first, and the idle sweep drops expired ones. The audit record of an `approved`, `by window` or `released` call carries `args`, the arguments as shown, encrypted with the rest of the record.

A shown value keeps printable ASCII: control characters are removed, other characters become `?`, a backslash and a quote are escaped. Each value is cut at 64 characters, as the SSH agent cuts the names in its purpose, and the argument list at 256, each cut marked `...`. The key is built from the raw values, so two values that look the same in the prompt are still two calls.

Binding is enforced only where the broker runs the command: a fed plugin such as `imap`, and every tailnet call. For a local plugin without `stdin`, the CLI and MCP send the params they built the command from and run it after approval, but any local process can run the underlying CLI, such as `things`, without passbox. There the approval is a prompt for the owner, not a boundary.

Rejected: a per-tool `window = false` flag for search, read and attachments. It forces a fingerprint per call on a job that repeats the same query, and a tool with no free argument can still be wide, such as `recent` with a large count. Arguments are also checked against `limits` in the manifest before any prompt, such as `count` at most 50 and an IMAP id as digits only, so a wide call cannot be asked for at all. The check is in `Tool::command`, which every path builds the command through.

Cost: a job whose arguments change prompts on every call. One approval opens that call for that scope for the whole window. On the Mac the scope is every local caller, so any process of the user can repeat a windowed call without a prompt until it ends, and only the audit log shows what ran during it. A windowed fed plugin keeps its secret in broker memory for the window, and a rotated password is not seen until the window ends. A windowed call still takes the broker lock, so it waits behind an open prompt.

## Signing windows

`[ssh.windows]` in `config.toml` maps a host name to a duration. After one approved login to that host, the broker signs later logins with the same key to the same host key without a prompt until the window ends. It is for scheduled jobs that connect while the owner is away, which a prompt on every signature stops.

- The destination is the host key, proved by the client. OpenSSH 8.9 sends `session-bind@openssh.com` on each agent connection: the host key, the session id, and the host's signature over it. The broker checks the signature, and a login signs that session id, so the signature is no use to another server. A window applies only when the connection has one bind, it is not forwarded, and the data is a login for the bound session. Commit signatures carry no host, so `[ssh.signing]` keys their window by the signature namespace instead, such as git, and only for a connection with no bind: ssh binds every connection it opens, a forwarded one too, so only a program on this Mac gets it. A bind that fails still counts, so a malformed one cannot pass as local. The peer must also be `ssh-keygen`, the program git signs with, since an ssh older than 8.9, OrbStack and Docker Desktop all relay a forwarded agent without a bind, each under a name of its own. Rejected: refusing the relays by name, a list that misses the next one. A host in `[ssh.windows]` cannot start with `sig:`, which names a signing window. The audit records the repository, branch and subcommand with every signature, under a window too. The caller's text keeps printable ASCII only, and `.git` and `HEAD` are read only as regular files of 4 KiB at most, so a link to a device or a pipe cannot stall the broker. The folder and branch come from the caller, so the prompt quotes them and cuts them at 80 characters, and a folder named like the rest of a prompt still reads as one name. The prompt shows what the broker can read for a signature: the git subcommand of the parent process, the repository and branch the signer runs in, read from `.git/HEAD` and never by running git, whose repository config can run code, and the chain of programs. Rejected: a window per repository, since the folder comes from the caller, who can enter any repository. Cost: while the window is open, any program on this Mac signs commits as the owner without a prompt, which the audit log records.
- The name only picks the length. It comes from `known_hosts` or is the host key's SHA256 fingerprint. The window is keyed by the signing key and the host key, so a server that claims the name in a known_hosts edit opens a window of its own, after a prompt.
- The window holds the private key in memory, as a token holds its values, so a signature under it needs no prompt and no store key. That is what makes it work with the screen locked.
- The section uses the same tamper guard as [plugin windows](#plugin-windows): a hash of the parsed section, approved in one prompt and recorded with a MAC under the store key in `windows-ssh-<host>.json`. The MAC has its own domain, so a plugin record cannot pass as an SSH one. A bad section opens no window and logs the reason, and the login still prompts. The prompt promises the window, so it lists the section again until the broker has checked the record's MAC, which needs the store key. Rejected: promising the window from the hash alone, which a record with a bad MAC matches, so the prompt promised a window that never opened.
- A pattern such as `*` is refused, for the reason a namespace grant is refused.

Rejected: a host name the client claims. Any caller can claim one, and ssh does not send it to the agent. Rejected: a bearer grant for signing, `passbox grant --ssh`, which whoever holds the token could use and leak. Rejected: matching hashed known_hosts names, which needs HMAC-SHA1 for a case the fingerprint already covers. Not built yet: a length offered in the prompt itself, which needs a dialog the Touch ID sheet cannot show.

Cost: Ed25519 and ECDSA host keys only, so a host with only an RSA host key always prompts. Every local program shares one window per key and host key, as plugin windows share one local scope, so only the audit log shows which one signed. A key removed from the store keeps signing for its windowed hosts until the window ends. A window takes the broker lock, so it waits behind an open prompt. The first windowed login after a restart lists the section again and records it anew, unless the store key is already unlocked.

## Sync

The store is opaque files with no shared mutable state, so sync is a union copy: every id on either side, newest modification time wins, and the loser goes into `.versions`.

What never syncs, one list in `src/store.rs` that the directory copy and rclone's `--exclude` rules both use: `broker.sock`, `ssh-agent.sock`, `ssh-keys.pub`, `host`, `config.toml`, the old `remote` and `names`, `plugins/`, `.git/`, `.gitignore`, `store/.versions/`, `*.partial`, `grants-<host>.age`, `windows-<host>.json` and `windows-ssh-<host>.json`, matched without regard to case as macOS and iCloud Drive name files. The copy also skips anything that is not a regular file or a directory, so a new socket cannot stop it. A failed copy does not stop the rest. The run ends with one warning naming the destination, the count and the first error, so a folder macOS refuses to write gives one line, not one per file.

Deletes travel as tombstones. A `rm` writes `<id>.tomb`, which copies like any other file and suppresses its id everywhere. The algorithm only ever copies files and writes markers, so it cannot delete a secret it misunderstood. Tombstones are pruned after 90 days.

`sync --enable` asks two questions: how a copy is opened, and where it goes. They were one question before, which meant a store that already had a passphrase wrap skipped straight past the destination and silently copied to iCloud. A wrap says nothing about where the copy belongs.

The destination goes in `~/.passbox/config.toml` rather than a shell profile, so a bare `passbox sync` cannot fall back to the iCloud default behind your back. An `engine` key names the kind. The file is excluded from the copy and from git, since each machine picks its own destination.

Rejected: the one-line `~/.passbox/remote` it replaces. It held a bare path, and the kind was guessed from its shape. An accidental YubiKey touch in an editor holding the file open typed a code and a newline into the path, and the next write created a folder with that name and synced there for a day, apart from every other Mac. TOML fails to parse on a stray line, and every value is checked on read. The old file is still read when there is no config.

Only `--enable` creates a destination. Every other sync refuses a folder that is missing, overlaps the store, or holds other files and no passbox copy. Cost: an unplugged USB stick turns each write's copy into a warning, and a new folder has to be chosen with `--enable` or made by hand.

Rejected: syncing the config itself. One edit would move every Mac, but a USB path on one Mac means nothing on another.

A destination given with `--remote` or `PASSBOX_REMOTE` names no engine, so passbox tells a directory, a git URL and an rclone remote apart by shape, and tests the git URL forms before the rclone colon so `git@host:repo` is not read as an rclone remote.

Rejected: rclone for the default path. It is an external binary in the read path of a password store, and the default remote is a local directory where a file copy does the whole job. `rclone bisync` needs a `--resync` baseline and a state database because it must tell a delete from a file it has not seen. Immutable ids plus tombstones remove that problem. rclone stays available for real cloud backends.

Rejected: rclone's `iclouddrive` backend. It is marked experimental, and it wants an Apple ID session with 2FA.

Rejected: putting the store inside iCloud Drive directly. A unix socket does not belong in a synced folder, and iCloud evicts file contents to save disk.

A backup is somewhere others can write, and sync takes the newer side, so the store does not trust what comes back. age lets anyone holding the public recipient, which every copy carries, write a file the store key opens, and a copy could also swap `wraps/recipient` or a wrap for one that opens to a key of its own. Two checks answer that. Each Mac pins the store's public key in `recipient.pin`, which never syncs. Once pinned, it is the recipient for every write and audit line, opening the store puts a swapped `wraps/recipient` back, and a wrap that opens to any other key is refused. Each secret file carries a seal inside its encryption, an HMAC over its id and its contents keyed from the store key, which only this store can make. A file without a valid seal is skipped with a warning, so one planted file can neither shadow a name nor hide the rest, and a sealed file copied to another id fails. Rejected: leaving age for symmetric encryption keyed from the store key, which would authenticate every file but lose recovery with the plain `age` tool, and age's passphrase mode, which runs scrypt on every read. The YubiKey list, `wraps/yubikey.recipients`, syncs, and adding a token wraps the store key to every line in it, so it carries a seal in `wraps/yubikey.seal`. A sync into a Mac with no store marks it as joining, so it adopts nothing unsealed either. A copy with no sealed file at all is a backup last written by 2.4.1 or older, or a stripped one, which only a person can tell apart, so `machine add` lists the names of every unsealed secret and asks before it adopts them, also when sealed ones sit beside them, as in a backup whose sync was cut off. A sync into an empty store marks the Mac as joining even when the copy fails partway. The first seal writes a `sealing` list of every file it will seal, by name and a hash of its bytes, before it starts. One cut off by a crash or a full disk resumes on the next unlock on exactly those files, so it neither refuses the ones it had not reached nor adopts one a sync brought in between. `yubikey-add` refuses a list whose seal fails and shows one with no seal yet for confirmation. A tombstone holds its time and a seal over its id, and only a sealed one prunes a secret's history, and never one beside a live file, since a name added back reuses its id, so a forged one can hide a secret until `restore` but never delete anything. A directory sync only pushes this Mac's own audit log, so a copy cannot rewrite its history. rclone's bisync has no one-way rule, so there it can. Cost: writing a secret needs the store key, so the first `add` to an empty store prompts once. The first upgrade of a store trusts and seals the files already there, so a file planted before it is sealed too. A Mac that finds a sealed file trusts none of the unsealed ones, since another Mac upgraded. A file that does not open is moved to `store/.quarantine`, which never syncs, so one broken file neither holds sealing back nor locks the store. Cost: a copy that broke every sealed file before a second Mac's first upgrade, and planted unsealed ones, gets them sealed there, since that Mac then sees no sealed file. A Mac joining with `machine add` shows the store's key to compare with a Mac already using it, or with the key `init` printed, since a copy can carry a wrap anyone could make, and adopts nothing unsealed. The client build adopts nothing either, it reads what a Mac sealed. A copy can still put back an older sealed version of a file under its own id, and every machine that writes must run a version that seals.

git ignores the same list, plus the Enclave wraps, which sync carries since each names its Mac. The lines go in `.git/info/exclude`, which no pull changes, since a pulled `.gitignore` can unignore anything. A pull checks out whatever a commit tracks, so every command in a git store first checks each tracked path against the machine local list, not git's ignore rules. One that matches moves into `.git/passbox/from-git/`, where no checkout writes, a plugin by its whole folder, and only then leaves the index. A tracked path that is not ASCII is set aside too, since every path passbox writes is ASCII and macOS folds case and accents in ways a text match misses. One that cannot move stops every command until it is out of git, and a git that will not run only warns, since it cannot have pulled anything since it last ran. Cost: a pull by a git that works while passbox's own git fails leaves a pulled grant, phone wrap or pin in place until passbox's git works again. Rejected: stopping every command, which locks the owner out whenever git breaks. This Mac's Enclave wrap only leaves the index and stays, since a planted one opens nothing, and a plugin or `host` file git tracks, or a `plugins` folder that is a link, is also refused where it is used. Cost: a broker already running reads what a plain `git pull` brings until the next command sets it aside. A commit unstages a machine local path a pulled `.gitignore` let `add -A` stage, and leaves the file where it is. Rejected: git's own ignore rules for the check, which the pulled `.gitignore` controls.

Cost: the winner is chosen by file modification time, so a tool that rewrites mtimes can pick the wrong one. The loser is still in `.versions`. Cost: a delete racing an edit can resurrect a secret.

## Listing costs a prompt

`ls` and the MCP `list_secrets` go through the broker like a read: approved with Touch ID and recorded in the audit log.

Rejected: a plaintext list at `~/.passbox/names`, shipped until 0.13.42. It let `ls` answer with no key, but any process running as the user could read every name with no prompt and no audit entry, which undid [No index](#no-index). Version 0.13.43 deletes the file on its first run.

Rejected: an encrypted list. Reading it needs the store key, which is the same cost as decrypting the secrets.

Listing decrypts each file to read its name, but parses only the name, so the value is never built into a string. The decrypted bytes wipe themselves when dropped.

Cost: listing takes a fingerprint, the same as a read. A grant is the only way to skip the prompt.

## Fields are a read-time parse

An entry holds a first line and then `key: value` lines, which is what `pass` uses and what `import pass` preserves. `--field` parses that on read.

A value of more than one line is a YAML block, `key: |` and then its lines indented by two spaces, the form gopass writes. The parse reads only that form. A block takes every indented or blank line after it, so the 1Password import starts the notes on a line of their own that is not indented. Rejected: a YAML parser, which the free notes after the fields would break, which reads `yes` and `0123` as other types, and whose Rust crates are unmaintained (`serde_yaml`) or carry a RustSec advisory (`serde_yml`). Cost: a note line `x: |` followed by indented lines reads as a field, and an entry written before this with a bare `x: |` line no longer reads `|` as its value.

Rejected: a structured payload with typed fields. It would change the file format, need a migration for every entry already imported, and buy nothing the convention does not already carry. The parse is about thirty lines and works on stores written before it existed.

## 1Password import goes through `op`

`import 1password` runs the user's signed-in `op` CLI and maps each item into the first-line and `key: value` layout above. A secure note, a document and an SSH key go in as blobs, so their text is never parsed as fields. The values stay in the passbox process, and the name check needs one unlock for the whole run.

Both imports are one `passbox import <pass|1password>` command over a `Source` trait, with `Pass` and `OnePassword` implementing it. A source lists its entries with the names they get and fetches one value at a time, and one loop does the duplicate check, the dry run, the writes and the report. Rejected: a command per manager, which repeated that loop and gave `pass` neither `--prefix` nor `--dry-run`. Cost: `import-pass` and `import-1password` are gone, so a script that calls them breaks.

Rejected: reading a 1Password export file (`.1pux`). It is an unencrypted archive of every secret, written to disk by the user, which is the file this import exists to avoid.

Cost: one `op item get` per item, so a large account takes a while. TOTP seeds and multi-line fields are not imported, and the report names each one.

## Testing the broker

Every read on an Enclave store needs a finger, so the broker path was untested end to end. The `mock-enclave` feature swaps the Swift helper for `src/bin/fake-enclave.rs`, which speaks the same commands over the same JSON, prompts nobody, and logs each prompt a person would have seen. The tests run a real broker against it and count the prompts. `PASSBOX_NO_ENCLAVE`, which the tests and CI always set, refuses the real helper, so no test can reach a developer's fingerprint.

The fake must never reach a user. `wrap` sends the plaintext store key to the helper, so a shipped override would hand the key to whatever the environment names. Each guard holds if the ones before it fail:

| Guard | What it stops |
|---|---|
| The feature is off by default | Every release, Homebrew and publish build, none of which enable it |
| `compile_error!` without `debug_assertions` | A release-profile build with the feature, the CI release, `brew install --HEAD` and `cargo install` |
| `abort` outside a cargo target directory, found by `CACHEDIR.TAG` | A mock build that ships anyway. `abort` and not `panic!`, since a panic on a broker thread ends only that thread |
| The fake refuses a store outside the temp directory | The fake opening `~/.passbox` |
| The release job greps each binary for `PASSBOX_SE_HELPER` and runs it outside `target` | Any mistake in how the release was configured |

Rejected: a Rust trait with the Swift helper and a fake behind it. It adds an abstraction with one real implementation to production code, and it skips the process boundary and the JSON, which the fake exercises.

Rejected: gating on `debug_assertions` alone. Every debug build would honour the override, including a `target/debug/passbox` someone uses for real.

CI runs clippy and the tests on Linux, where the host build compiles with an empty Enclave helper and the fake in its place. The caller lookup has a Linux version, `SO_PEERCRED` and `/proc/<pid>/cwd`, beside the macOS one. macOS runs only the release build, which also cross-checks the ECIES and signs, checks and notarizes the binary. The cost: the macOS caller lookup, `LOCAL_PEERPID` and `lsof`, is compiled by the release build but never tested, so a bug in which directory a project grant matches would ship.

Rejected: tests on a macOS runner. They cover the shipped caller lookup, but a macOS runner is slower to start and slower to run, and CI waited on it every push.

Cost: the fake's source ships in the crates.io package, since the binary target must exist to publish, and it builds only with the feature. A plain `cargo test` skips the broker tests, so the full run needs the flag.

## Releasing

The version is computed in its own job before anything is built, because the binaries have to be stamped with the version they ship as. An earlier layout built first and bumped after, so every release carried a binary reporting the previous number.

A failure after the tag is pushed takes the tag back with it. A tag with no release behind it is worse than no tag: `git describe` finds it, so every later run computes a version already taken and the release line stalls until someone cuts it away by hand.

## Known limits

- Lose the Mac and the recovery passphrase and the store is gone.
- The file count is not the secret count, because tombstones linger for 90 days.
- `PASSBOX_PASSPHRASE` turns off the Enclave path. It exists for CI and headless use, and it makes the passphrase the only gate.
- A token keeps its granted values in broker memory until it lapses, and whoever holds the token reads them without a prompt. That is the cost of running unattended, and why a grant names secrets rather than a namespace.
- Tokens live in the broker's memory only, so restarting it revokes every one of them.
- A phone sees a request only while its app is open. The push that would wake it is not built yet.
- Linux builds the client half only, behind the `host` cargo feature being off. It has no Enclave, no broker server and no `sync`, so it opens a local store with a passphrase, or asks the Mac named in `~/.passbox/host` or `PASSBOX_HOST` to approve the read over the tailnet.
