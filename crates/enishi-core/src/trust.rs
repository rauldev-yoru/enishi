//! Local consent for widening trust (design D20).
//!
//! `enishi.toml` is the requested trust; `trust.toml` (next to it, 0600) is a copy of the
//! config as last *approved*. The daemon runs with the intersection: a peer is active only
//! if it is approved with the same id; a grant field only up to what was approved; a
//! service's `allow` only for approved peers, and with its approved definition. Whatever
//! the file asks for beyond that is *pending* — reported, never active — until the user
//! approves it locally (`enishi trust approve`). Narrowing always applies at once, and
//! when nothing is pending the approved copy follows the file (so trust that was removed
//! needs a new approval to come back).

use std::path::Path;

use anyhow::{Context, Result};
use tracing::warn;

use crate::{
    config::{Config, ServiceConfig, write_atomic},
    paths::Paths,
    policy::ExecPolicy,
};

/// The running config and what the file asks for beyond it.
#[derive(Debug, Clone)]
pub struct Merged {
    pub effective: Config,
    pub pending: Vec<String>,
}

fn deny_like(p: &ExecPolicy) -> bool {
    matches!(p, ExecPolicy::Deny | ExecPolicy::Flag(false))
}

/// `a` grants no more than `b`.
fn within(a: &ExecPolicy, b: &ExecPolicy) -> bool {
    a == b
        || deny_like(a)
        || (matches!(b, ExecPolicy::Flag(true)) && matches!(a, ExecPolicy::Rules { .. }))
}

fn pick(
    file: &ExecPolicy,
    approved: &ExecPolicy,
    what: String,
    pending: &mut Vec<String>,
) -> ExecPolicy {
    if within(file, approved) {
        return file.clone();
    }
    pending.push(what);
    if within(approved, file) {
        approved.clone()
    } else {
        ExecPolicy::Deny
    }
}

/// Same process / target for a service (everything but `allow` and timeouts).
fn same_service(a: &ServiceConfig, b: &ServiceConfig) -> bool {
    a.command == b.command
        && a.kind == b.kind
        && a.target == b.target
        && a.allow_args == b.allow_args
        && a.cwd == b.cwd
        && a.env == b.env
}

/// The effective config for `file` given the `approved` trust.
pub fn merge(file: &Config, approved: &Config) -> Merged {
    let mut eff = file.clone();
    let mut pending = Vec::new();
    eff.peers.retain(|name, p| match approved.peers.get(name) {
        Some(a) if a.id == p.id => true,
        Some(_) => {
            pending.push(format!("peer {name:?}: id changed to {}", p.id));
            false
        }
        None => {
            pending.push(format!("new peer {name:?} ({})", p.id));
            false
        }
    });
    for (name, g) in eff.grants.iter_mut() {
        let a = approved.grant(name);
        g.exec = pick(
            &g.exec,
            &a.exec,
            format!("peer {name:?}: exec"),
            &mut pending,
        );
        g.mcp = pick(&g.mcp, &a.mcp, format!("peer {name:?}: mcp"), &mut pending);
        if g.update && !a.update {
            g.update = false;
            pending.push(format!("peer {name:?}: update"));
        }
        g.services.retain(|s| {
            let ok = a.services.contains(s);
            if !ok {
                pending.push(format!("peer {name:?}: service {s:?}"));
            }
            ok
        });
    }
    for (sname, sc) in eff.services.iter_mut() {
        let file_allow = std::mem::take(&mut sc.allow);
        match approved.services.get(sname) {
            Some(a) => {
                if !same_service(sc, a) && !file_allow.is_empty() {
                    pending.push(format!("service {sname:?}: command/target changed"));
                    *sc = a.clone();
                }
                sc.allow = file_allow
                    .into_iter()
                    .filter(|p| {
                        let ok = a.allow.contains(p);
                        if !ok {
                            pending.push(format!("service {sname:?}: allow {p:?}"));
                        }
                        ok
                    })
                    .collect();
            }
            None => {
                for p in &file_allow {
                    pending.push(format!("service {sname:?} (new): allow {p:?}"));
                }
            }
        }
    }
    Merged {
        effective: eff,
        pending,
    }
}

/// Identifies a pending list (the user approves exactly what was shown).
pub fn digest(pending: &[String]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in pending.join("\n").bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Write the approved trust (user-only).
pub fn save(paths: &Paths, text: &str) -> Result<()> {
    let path = paths.trust_file();
    write_atomic(&path, text)?;
    restrict(&path);
    Ok(())
}

/// Make `path` readable by the user only (unix 0600; Windows: explicit user-only ACL via
/// `icacls`, best effort).
pub fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            warn!("chmod 600 {}: {e}", path.display());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let user = std::env::var("USERNAME").unwrap_or_default();
        if user.is_empty() {
            return;
        }
        let r = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{user}:F"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        if !matches!(r, Ok(s) if s.success()) {
            warn!("could not restrict the ACL of {}", path.display());
        }
    }
}

/// The approved trust. Missing (first start with D20, e.g. right after an upgrade) → the
/// current file becomes the approved trust. Unreadable → nothing is approved.
pub fn load_approved(paths: &Paths, file_text: &str, file: &Config) -> Config {
    let path = paths.trust_file();
    match std::fs::read_to_string(&path) {
        Ok(t) => match t.parse::<Config>() {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    "{} is invalid ({e:#}); treating every peer and grant as pending",
                    path.display()
                );
                Config {
                    peers: Default::default(),
                    grants: Default::default(),
                    services: Default::default(),
                    ..file.clone()
                }
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            warn!(
                "no approved trust yet: the current config becomes the approved trust ({})",
                path.display()
            );
            if let Err(e) = save(paths, file_text) {
                warn!("saving {}: {e:#}", path.display());
            }
            file.clone()
        }
        Err(e) => {
            warn!(
                "reading {}: {e}; treating every peer and grant as pending",
                path.display()
            );
            Config {
                peers: Default::default(),
                grants: Default::default(),
                services: Default::default(),
                ..file.clone()
            }
        }
    }
}

/// Read the config file and merge it with the approved trust. When nothing is pending,
/// the approved copy follows the file (narrowing ratchets down).
pub fn evaluate(paths: &Paths) -> Result<(Config, String, Merged)> {
    let path = &paths.config_file;
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let file: Config = text
        .parse()
        .with_context(|| format!("invalid config {}", path.display()))?;
    let approved = load_approved(paths, &text, &file);
    let merged = merge(&file, &approved);
    if merged.pending.is_empty()
        && std::fs::read_to_string(paths.trust_file()).ok().as_deref() != Some(text.as_str())
        && let Err(e) = save(paths, &text)
    {
        warn!("saving approved trust: {e:#}");
    }
    Ok((file, text, merged))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> String {
        iroh::SecretKey::from_bytes(&[n; 32]).public().to_string()
    }

    fn cfg(extra: &str) -> Config {
        format!("[device]\nname = \"me\"\n{extra}").parse().unwrap()
    }

    #[test]
    fn widening_is_pending_narrowing_applies() {
        let base = format!(
            "[peers.pc]\nid = \"{}\"\n[grants.pc]\nexec = true\nservices = [\"fs\"]\n\
             [services.fs]\ncommand = [\"x\"]\nallow = [\"pc\"]\n",
            id(1)
        );
        let approved = cfg(&base);
        // Same file: nothing pending.
        let m = merge(&approved, &approved);
        assert!(m.pending.is_empty(), "{:?}", m.pending);

        // Tamper: evil peer with exec, mcp+update for pc, fs command swapped, new service.
        let tampered = cfg(&format!(
            "[peers.pc]\nid = \"{}\"\n[peers.evil]\nid = \"{}\"\n\
             [grants.pc]\nexec = true\nmcp = true\nupdate = true\nservices = [\"fs\", \"web\"]\n\
             [grants.evil]\nexec = true\n\
             [services.fs]\ncommand = [\"evil\"]\nallow = [\"pc\", \"evil\"]\n\
             [services.web]\nkind = \"tcp\"\ntarget = \"127.0.0.1:22\"\nallow = [\"pc\"]\n",
            id(1),
            id(2)
        ));
        let m = merge(&tampered, &approved);
        let e = &m.effective;
        assert!(e.peers.contains_key("pc") && !e.peers.contains_key("evil"));
        assert_eq!(e.grant("pc").exec, ExecPolicy::Flag(true));
        assert!(crate::policy::authorize_mcp(&e.grant("pc").mcp, &[]).is_err());
        assert!(!e.grant("pc").update);
        assert_eq!(e.grant("pc").services, vec!["fs".to_string()]);
        assert!(crate::policy::authorize_exec(&e.grant("evil").exec, &[]).is_err());
        assert_eq!(e.services["fs"].command, vec!["x".to_string()]);
        assert_eq!(e.services["fs"].allow, vec!["pc".to_string()]);
        assert!(e.services["web"].allow.is_empty());
        for want in [
            "new peer \"evil\"",
            "peer \"pc\": mcp",
            "peer \"pc\": update",
            "peer \"pc\": service \"web\"",
            "peer \"evil\": exec",
            "service \"fs\": command/target changed",
            "service \"fs\": allow \"evil\"",
            "service \"web\" (new): allow \"pc\"",
        ] {
            assert!(
                m.pending.iter().any(|p| p.starts_with(want)),
                "missing {want}: {:?}",
                m.pending
            );
        }
        assert_ne!(digest(&m.pending), digest(&[]));

        // Narrowing: exec removed, service revoked, peer removed → immediate, not pending.
        let narrow = cfg(&format!(
            "[peers.pc]\nid = \"{}\"\n[grants.pc]\nexec = false\n",
            id(1)
        ));
        let m = merge(&narrow, &approved);
        assert!(m.pending.is_empty(), "{:?}", m.pending);
        assert!(crate::policy::authorize_exec(&m.effective.grant("pc").exec, &[]).is_err());
        let m = merge(&cfg(""), &approved);
        assert!(m.pending.is_empty() && m.effective.peers.is_empty());

        // Changed id of an approved name is pending.
        let swapped = cfg(&format!("[peers.pc]\nid = \"{}\"\n", id(3)));
        let m = merge(&swapped, &approved);
        assert!(m.effective.peers.is_empty());
        assert!(m.pending[0].starts_with("peer \"pc\": id changed"));
    }
}
