//! `enishi trust`: show and approve trust changes (design D20).

use std::{io::IsTerminal, process::ExitCode, time::Duration};

use anyhow::Result;
use enishi_core::{ipc, paths::Paths};
use enishi_proto::{
    exit,
    ipc::{IpcRequest, IpcResponse},
};

use crate::code;

/// Ask a yes/no question on the terminal. `None`: no interactive terminal.
pub fn ask_yes(question: &str) -> Option<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return None;
    }
    eprint!("{question} [y/N] ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).ok()?;
    Some(matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

/// Whether this platform confirms on the CLI's terminal (unix) or with a dialog shown by
/// the daemon (Windows).
pub const DIALOG: bool = cfg!(windows);

/// `enishi trust`: list pending changes.
pub async fn status(paths: &Paths) -> Result<ExitCode> {
    match crate::ask(paths, &IpcRequest::TrustStatus, ipc::CLIENT_TIMEOUT).await? {
        Ok(IpcResponse::Trust(r)) if r.pending.is_empty() => {
            println!("no pending trust changes");
            Ok(ExitCode::SUCCESS)
        }
        Ok(IpcResponse::Trust(r)) => {
            println!("pending trust changes (inactive until `enishi trust approve`):");
            for p in &r.pending {
                println!("  {p}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Ok(other) => anyhow::bail!("unexpected reply {other:?}"),
        Err(c) => Ok(c),
    }
}

/// `enishi trust approve`: show the pending changes, confirm once, activate them.
pub async fn approve(paths: &Paths) -> Result<ExitCode> {
    let report = match crate::ask(paths, &IpcRequest::TrustStatus, ipc::CLIENT_TIMEOUT).await? {
        Ok(IpcResponse::Trust(r)) => r,
        Ok(other) => anyhow::bail!("unexpected reply {other:?}"),
        Err(c) => return Ok(c),
    };
    if report.pending.is_empty() {
        println!("no pending trust changes");
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!(
        "These trust changes in {} are not active:",
        paths.config_file.display()
    );
    for p in &report.pending {
        eprintln!("  {p}");
    }
    let confirmed = if ipc::inside_remote_session(paths).await {
        // The daemon refuses consent from here (D20) whatever this process claims; say so
        // instead of pointing at a dialog or prompt that will never appear.
        eprintln!(
            "This runs inside a remote peer's session (exec/service of this device's daemon): \
             trust changes need a person at this device — run `enishi trust approve` in a \
             local terminal there."
        );
        false
    } else if DIALOG {
        eprintln!("Confirm in the enishi dialog on this desktop…");
        false
    } else {
        match ask_yes("Activate them?") {
            Some(true) => true,
            Some(false) => {
                eprintln!("nothing activated");
                return Ok(code(1));
            }
            None => {
                eprintln!(
                    "enishi: approving trust changes needs an interactive terminal; \
                     nothing activated"
                );
                return Ok(code(exit::NOT_ALLOWED));
            }
        }
    };
    let req = IpcRequest::TrustApprove {
        digest: report.digest,
    };
    match ipc::request_confirmed(paths, &req, Duration::from_secs(130), confirmed).await {
        Ok(IpcResponse::Trust(r)) => {
            println!("activated {} trust change(s)", r.pending.len());
            Ok(ExitCode::SUCCESS)
        }
        Ok(IpcResponse::Error { code: c, message }) => {
            eprintln!("enishi: {message}");
            Ok(code(c))
        }
        Ok(other) => anyhow::bail!("unexpected reply {other:?}"),
        Err(e) => {
            eprintln!("enishi: {e}");
            Ok(code(exit::DAEMON_DOWN))
        }
    }
}

/// After an edit + reload that left trust pending: approve interactively when possible,
/// else explain how.
pub async fn after_reload(paths: &Paths, pending: &[String]) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let interactive = DIALOG || (std::io::stdin().is_terminal() && std::io::stderr().is_terminal());
    if interactive {
        let _ = approve(paths).await?;
    } else {
        eprintln!("pending (inactive until `enishi trust approve` in a terminal):");
        for p in pending {
            eprintln!("  {p}");
        }
    }
    Ok(())
}
