//! Who is asking: the process chain behind a request, and the agent name a prompt shows.

#[cfg(feature = "host")]
use std::os::unix::net::UnixStream;

#[cfg(feature = "host")]
const SHELLS: [&str; 6] = ["sh", "bash", "zsh", "fish", "dash", "ksh"];

// Programs that only run another one, so the prompt names whoever ran them, never `timeout`
#[cfg(feature = "host")]
const WRAPPERS: [&str; 15] = [
    "timeout",
    "gtimeout",
    "nohup",
    "env",
    "nice",
    "time",
    "caffeinate",
    "stdbuf",
    "xargs",
    "sudo",
    "flock",
    "script",
    "setsid",
    "taskpolicy",
    "arch",
];

/* The client names the agent and the control plane names the host, so a remote prompt shows both.
The client's part loses control characters and is capped, so it cannot start a new line or pass a
second host off as the real one, which always comes last */
#[cfg(feature = "host")]
pub(super) fn remote_agent(agent: &str, host: &str) -> String {
    let agent: String = agent.chars().filter(|c| !c.is_control()).take(64).collect();
    format!("{} on {host}", agent.trim())
}

/// The program names in a process chain, nearest first, without their paths or login dashes
#[cfg(feature = "host")]
fn programs(chain: &str) -> impl Iterator<Item = &str> {
    chain.split(" < ").map(|comm| {
        comm.trim()
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim_start_matches('-')
    })
}

#[cfg(feature = "host")]
/// The caller's process chain names the agent when none was given: the first ancestor that is
/// not passbox, a shell or a wrapper, such as claude or codex, or passbox when the chain has none
pub(super) fn prompt_agent(chain: &str) -> String {
    for name in programs(chain) {
        if name.is_empty()
            || name == "unknown"
            || name == "passbox"
            || SHELLS.contains(&name)
            || WRAPPERS.contains(&name)
        {
            continue;
        }
        return name.to_string();
    }
    "passbox".to_string()
}

/// The peer names the request, except that ssh, or the ssh-keygen git signs with, gives way to
/// the program that ran it, such as git
#[cfg(feature = "host")]
pub(super) fn ssh_requester(chain: &str) -> String {
    let mut names = programs(chain);
    match (names.next(), names.next()) {
        (Some("ssh" | "ssh-keygen"), Some(parent))
            if !parent.is_empty() && !SHELLS.contains(&parent) =>
        {
            parent.to_string()
        }
        (Some(peer), _) if !peer.is_empty() && peer != "unknown" => peer.to_string(),
        _ => "ssh".to_string(),
    }
}

/// The chain as a prompt shows it: program names only, never a path or an argument
#[cfg(feature = "host")]
pub(super) fn short_chain(chain: &str) -> String {
    let names: Vec<String> = programs(chain)
        .filter(|n| !n.is_empty() && *n != "unknown")
        .take(4)
        .map(|n| printable(&n.chars().take(32).collect::<String>()))
        .collect();
    names.join(" < ")
}

/* What a git signature is for, as far as the broker can tell: the git subcommand of the process
that ran the signer, the repository it runs in and its branch. The signed data is only a hash of
the commit, so the message is out of reach. The branch comes from reading HEAD, never from
running git, since a repository's own config can make git run its code */
#[cfg(feature = "host")]
pub(super) fn signature_context(pid: libc::pid_t) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    if let Some(sub) = git_subcommand(pid) {
        let _ = write!(out, " for git {sub}");
    }
    if let Some(dir) = caller_cwd(pid) {
        let (top, branch) = repository(&dir).unwrap_or((dir, None));
        let _ = write!(out, " in {}", quoted(&shown_dir(&top)));
        if let Some(branch) = branch {
            let _ = write!(out, " on {}", quoted(&branch));
        }
    }
    out
}

/// The first word after git's own options, such as commit or tag, never an argument that could carry a message
#[cfg(feature = "host")]
fn git_subcommand(pid: libc::pid_t) -> Option<String> {
    let ps = |field: &str, pid: libc::pid_t| {
        std::process::Command::new("ps")
            .args(["-o", field, "-p", &pid.to_string()])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let parent: libc::pid_t = ps("ppid=", pid)?.parse().ok()?;
    let args = ps("args=", parent)?;
    let mut words = args.split_whitespace();
    if words.next()?.rsplit('/').next() != Some("git") {
        return None;
    }
    while let Some(word) = words.next() {
        if matches!(
            word,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace"
        ) {
            words.next();
            continue;
        }
        if word.starts_with('-') {
            continue;
        }
        let plain = word.len() <= 32 && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        return plain.then(|| word.to_string());
    }
    None
}

/// The top of the repository a folder is in, and its branch when HEAD names one
#[cfg(feature = "host")]
fn repository(dir: &std::path::Path) -> Option<(std::path::PathBuf, Option<String>)> {
    for top in dir.ancestors() {
        let dot_git = top.join(".git");
        let git_dir = if dot_git.is_dir() {
            dot_git
        } else if let Some(text) = read_small(&dot_git) {
            top.join(text.trim().strip_prefix("gitdir:")?.trim())
        } else {
            continue;
        };
        let head = read_small(&git_dir.join("HEAD")).unwrap_or_default();
        let branch = head.trim().strip_prefix("ref: refs/heads/").map(printable);
        return Some((top.to_path_buf(), branch));
    }
    None
}

/// A folder as a prompt shows it, under `~` when it is in the home folder
#[cfg(feature = "host")]
fn shown_dir(dir: &std::path::Path) -> String {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let shown = match home.as_deref().and_then(|h| dir.strip_prefix(h).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Some(rest) => format!("~/{}", rest.display()),
        None => dir.display().to_string(),
    };
    printable(&shown)
}

/// Text the caller chose, quoted and cut short, so a folder named like the rest of a prompt still
/// reads as one name
#[cfg(feature = "host")]
fn quoted(text: &str) -> String {
    let clean: String = printable(text)
        .chars()
        .map(|c| if c == '"' { '?' } else { c })
        .collect();
    let cut: String = clean.chars().take(80).collect();
    let more = if cut.len() < clean.len() { "..." } else { "" };
    format!("\"{cut}{more}\"")
}

/* Whether the peer is ssh-keygen, the program git signs with. A forwarded agent comes through the
ssh client, or through a relay such as OrbStack's or Docker Desktop's under a name of its own, so
the signing window asks for this one name rather than refusing the relays it knows */
#[cfg(feature = "host")]
pub(super) fn local_signer(chain: &str) -> bool {
    programs(chain).next() == Some("ssh-keygen")
}

/// A name the caller chose keeps printable ASCII only, so no control, direction override or line
/// separator can move the rest of the prompt
#[cfg(feature = "host")]
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// A small regular file, so a `.git` that links to a device or a pipe cannot stall the broker
#[cfg(feature = "host")]
fn read_small(path: &std::path::Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    (meta.is_file() && meta.len() <= 4096)
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
}

/// The connection a prompt is answered to, kept beside it so a caller that gave up can be noticed
#[cfg(feature = "host")]
pub(super) struct Asker(std::os::fd::OwnedFd);

#[cfg(feature = "host")]
impl Asker {
    /// None when the descriptor cannot be copied, which only means nobody checks on the caller
    pub(super) fn of(stream: &impl std::os::fd::AsFd) -> Option<Self> {
        stream.as_fd().try_clone_to_owned().ok().map(Asker)
    }

    /// True once the caller closed its end. Every client holds its side open until the reply comes
    pub(super) fn gone(&self) -> bool {
        use std::os::fd::AsRawFd;
        let mut byte = 0u8;
        // SAFETY: the buffer is one byte long, and MSG_PEEK leaves anything waiting where it is
        let read = unsafe {
            libc::recv(
                self.0.as_raw_fd(),
                (&raw mut byte).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        read == 0
            || (read < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::ConnectionReset)
    }
}

/// The peer pid comes from the kernel, so the caller cannot fake its own path
#[cfg(all(feature = "host", target_os = "macos"))]
pub(super) fn peer_pid(stream: &UnixStream) -> Option<libc::pid_t> {
    use std::os::unix::io::AsRawFd;
    // SOL_LOCAL and LOCAL_PEERPID, which libc does not expose on every release
    const SOL_LOCAL: libc::c_int = 0;
    const LOCAL_PEERPID: libc::c_int = 0x002;

    let mut pid: libc::pid_t = 0;
    let mut len =
        libc::socklen_t::try_from(size_of::<libc::pid_t>()).expect("a pid fits a socklen_t");
    // SAFETY: pid and len are live locals, and len holds pid's size
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut len,
        )
    };
    (got == 0 && pid > 0).then_some(pid)
}

// Linux runs the host build only in CI, where the tests need a real caller pid
#[cfg(all(feature = "host", not(target_os = "macos")))]
pub(super) fn peer_pid(stream: &UnixStream) -> Option<libc::pid_t> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len =
        libc::socklen_t::try_from(size_of::<libc::ucred>()).expect("a ucred fits a socklen_t");
    // SAFETY: cred and len are live locals, and len holds cred's size
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &raw mut len,
        )
    };
    (got == 0 && cred.pid > 0).then_some(cred.pid)
}

/* The project a grant belongs to is the caller's working directory, read from the kernel rather
than taken from the request. A caller that could name its own directory could point at a manifest
it wrote and approved somewhere else. */
#[cfg(all(feature = "host", target_os = "macos"))]
pub(super) fn caller_cwd(pid: libc::pid_t) -> Option<std::path::PathBuf> {
    let out = std::process::Command::new("lsof")
        .args(["-a", "-d", "cwd", "-Fn", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix('n'))
        .map(std::path::PathBuf::from)
}

#[cfg(all(feature = "host", not(target_os = "macos")))]
pub(super) fn caller_cwd(pid: libc::pid_t) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
}

/// The chain for this process, for a read that opens the store here instead of in the broker
pub(crate) fn own_ancestry() -> String {
    libc::pid_t::try_from(std::process::id()).map_or_else(|_| "unknown".to_string(), ancestry)
}

/// Walk up the process tree, because the caller is `passbox` and the agent is somewhere above it
pub(crate) fn ancestry(pid: libc::pid_t) -> String {
    let mut chain = Vec::new();
    let mut current = pid;
    for _ in 0..6 {
        let out = std::process::Command::new("ps")
            .args(["-o", "ppid=,comm=", "-p", &current.to_string()])
            .output();
        let Ok(out) = out else { break };
        let text = String::from_utf8_lossy(&out.stdout);
        let Some((parent, comm)) = text.trim().split_once(char::is_whitespace) else {
            break;
        };
        chain.push(comm.trim().to_string());
        match parent.trim().parse::<libc::pid_t>() {
            Ok(next) if next > 1 => current = next,
            _ => break,
        }
    }
    if chain.is_empty() {
        return "unknown".to_string();
    }
    chain.join(" < ")
}

#[cfg(all(test, feature = "host"))]
mod tests {
    use super::*;

    #[test]
    fn a_remote_agent_cannot_forge_a_line_or_a_second_host() {
        let host = "server (someone@example.com, 100.64.0.7)";
        assert_eq!(remote_agent("timeout", host), format!("timeout on {host}"));
        let forged = remote_agent("job\nrelease all to\r\u{1b}[2K", host);
        assert!(!forged.chars().any(char::is_control), "{forged}");
        assert!(forged.ends_with(&format!(" on {host}")));
        let long = remote_agent(&"a".repeat(500), host);
        assert_eq!(long, format!("{} on {host}", "a".repeat(64)));
    }

    /// A git signature shows the programs that asked and the repository, and neither can forge a line
    #[test]
    fn a_signature_prompt_shows_the_chain_and_the_folder() {
        let chain = "/usr/bin/ssh-keygen < /opt/homebrew/bin/git < -zsh < tmux < login < launchd";
        assert_eq!(short_chain(chain), "ssh-keygen < git < zsh < tmux");
        assert_eq!(short_chain("ev\u{1b}il < git"), "ev?il < git");

        let home = std::path::PathBuf::from(std::env::var_os("HOME").unwrap());
        assert_eq!(
            shown_dir(&home.join("Projects/passbox")),
            "~/Projects/passbox"
        );
        assert_eq!(
            shown_dir(std::path::Path::new("/tmp/re\u{1b}[2Kpo")),
            "/tmp/re?[2Kpo"
        );
    }

    #[test]
    fn a_repository_is_found_from_a_subfolder_with_its_branch() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".git")).unwrap();
        std::fs::write(tmp.path().join(".git/HEAD"), "ref: refs/heads/fix/x\n").unwrap();
        std::fs::create_dir_all(tmp.path().join("src/a")).unwrap();
        let (top, branch) = repository(&tmp.path().join("src/a")).unwrap();
        assert_eq!(top, tmp.path());
        assert_eq!(branch.as_deref(), Some("fix/x"));

        // A detached HEAD names no branch
        std::fs::write(tmp.path().join(".git/HEAD"), "0123abcd\n").unwrap();
        assert_eq!(repository(tmp.path()).unwrap().1, None);
    }

    /// A HEAD that is not a small regular file is skipped, so a pipe or a device cannot stall the broker
    #[test]
    fn a_head_that_is_not_a_small_file_is_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join(".git")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", tmp.path().join(".git/HEAD")).unwrap();
        assert_eq!(repository(tmp.path()).unwrap().1, None);
    }

    /// A folder named like the rest of a prompt still reads as one quoted name
    #[test]
    fn caller_text_is_quoted_and_cut_short() {
        assert_eq!(quoted("main"), "\"main\"");
        assert_eq!(
            quoted("x\" with SSH key other for git"),
            "\"x? with SSH key other for git\""
        );
        assert_eq!(
            quoted(&"a".repeat(100)),
            format!("\"{}...\"", "a".repeat(80))
        );
        assert!(local_signer("/usr/bin/ssh-keygen < git < zsh"));
        assert!(!local_signer("/usr/bin/ssh < zsh"));
        assert!(!local_signer("OrbStack Helper < launchd"));
        assert_eq!(short_chain("a\u{202e}b < git"), "a?b < git");
        assert_eq!(quoted("~/x\u{2028}y"), "\"~/x?y\"");
    }

    #[test]
    fn the_prompt_name_comes_from_the_first_real_ancestor() {
        assert_eq!(prompt_agent("passbox < zsh < claude < login"), "claude");
        assert_eq!(prompt_agent("passbox < -zsh < codex"), "codex");
        assert_eq!(prompt_agent("passbox < /bin/bash < node"), "node");
        // Only passbox and a shell means there is no better name than passbox
        assert_eq!(prompt_agent("passbox < zsh"), "passbox");
        assert_eq!(prompt_agent("unknown"), "passbox");
        // A wrapper only ran the command, so the name goes to whoever ran the wrapper
        assert_eq!(prompt_agent("passbox < timeout < zsh < claude"), "claude");
        assert_eq!(
            prompt_agent("passbox < /usr/bin/timeout < nohup < env < codex"),
            "codex"
        );
        assert_eq!(prompt_agent("passbox < timeout < zsh"), "passbox");
    }

    #[test]
    fn an_ssh_request_is_named_by_the_program_that_ran_ssh() {
        assert_eq!(ssh_requester("ssh < git < zsh < login"), "git");
        assert_eq!(ssh_requester("/usr/bin/ssh < -zsh < login"), "ssh");
        assert_eq!(ssh_requester("ssh"), "ssh");
        assert_eq!(ssh_requester("ssh-keygen < git < zsh"), "git");
        assert_eq!(ssh_requester("unknown"), "ssh");
        // A peer that speaks the protocol itself is named, never hidden behind its parent
        assert_eq!(ssh_requester("evil < node < zsh"), "evil");
    }
}
