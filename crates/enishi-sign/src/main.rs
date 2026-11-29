//! `enishi-sign` — the release-signing tool (design D24, §6.5). Not shipped to users.
//!
//! Produces standard minisign files (prehashed Ed25519; `minisign -V -P <key>` verifies
//! them) with the trusted comment enishi binds to: `timestamp:<unix> file:<asset name>
//! version:<x.y.z>`. CI runs it with the secret key from `ENISHI_MINISIGN_SECRET_KEY`.
//!
//! ```text
//! enishi-sign keygen <dir> [--unencrypted]      # password from ENISHI_MINISIGN_PASSWORD
//! enishi-sign sign --version <x.y.z> <file>...  # key: ENISHI_MINISIGN_SECRET_KEY (text)
//!                                               #   or ENISHI_MINISIGN_SECRET_KEY_FILE
//! enishi-sign pubkey                            # print the public key of that secret key
//! ```

use std::{
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use minisign::{KeyPair, PublicKey, SecretKey, SecretKeyBox};

const KEY_ENV: &str = "ENISHI_MINISIGN_SECRET_KEY";
const KEY_FILE_ENV: &str = "ENISHI_MINISIGN_SECRET_KEY_FILE";
const PASSWORD_ENV: &str = "ENISHI_MINISIGN_PASSWORD";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => keygen(&args[1..]),
        Some("sign") => sign(&args[1..]),
        Some("pubkey") => {
            let sk = secret_key()?;
            println!("{}", PublicKey::from_secret_key(&sk)?.to_base64());
            Ok(())
        }
        _ => bail!(
            "usage: enishi-sign keygen <dir> [--unencrypted] | sign --version <x.y.z> <file>... | pubkey"
        ),
    }
}

fn password() -> Option<String> {
    std::env::var(PASSWORD_ENV).ok().filter(|p| !p.is_empty())
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .with_context(|| format!("creating {} (refusing to overwrite)", path.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

fn keygen(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(args.first().context("keygen needs a directory")?);
    let unencrypted = args.iter().any(|a| a == "--unencrypted");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let kp = if unencrypted {
        KeyPair::generate_unencrypted_keypair()?
    } else {
        let pw =
            password().with_context(|| format!("set {PASSWORD_ENV} (or pass --unencrypted)"))?;
        KeyPair::generate_encrypted_keypair(Some(pw))?
    };
    let sk_box = kp.sk.to_box(Some("enishi release signing key"))?;
    write_private(&dir.join("enishi-release.key"), &sk_box.to_string())?;
    let pk_box = kp.pk.to_box()?;
    write_private(&dir.join("enishi-release.pub"), &pk_box.to_string())?;
    println!("{}", kp.pk.to_base64());
    Ok(())
}

fn secret_key() -> Result<SecretKey> {
    let text = match std::env::var(KEY_ENV).ok().filter(|v| !v.trim().is_empty()) {
        Some(t) => t,
        None => {
            let f = std::env::var(KEY_FILE_ENV)
                .with_context(|| format!("set {KEY_ENV} (key text) or {KEY_FILE_ENV}"))?;
            std::fs::read_to_string(&f).with_context(|| format!("reading {f}"))?
        }
    };
    let sk_box = SecretKeyBox::from_string(text.trim())?;
    let sk = match password() {
        Some(pw) => sk_box.into_secret_key(Some(pw))?,
        None => sk_box
            .into_unencrypted_secret_key()
            .with_context(|| format!("the key is encrypted: set {PASSWORD_ENV}"))?,
    };
    Ok(sk)
}

fn sign(args: &[String]) -> Result<()> {
    let mut version = None;
    let mut files = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--version" => version = it.next().cloned(),
            f => files.push(PathBuf::from(f)),
        }
    }
    let version = version.context("sign needs --version <x.y.z>")?;
    let version = version.trim_start_matches('v');
    if files.is_empty() {
        bail!("sign needs at least one file");
    }
    let sk = secret_key()?;
    let pk = PublicKey::from_secret_key(&sk)?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for f in files {
        let name = f
            .file_name()
            .and_then(|n| n.to_str())
            .context("file name is not UTF-8")?;
        if name.contains(char::is_whitespace) {
            bail!("{name}: file names with spaces cannot be bound in the trusted comment");
        }
        let trusted = format!("timestamp:{ts} file:{name} version:{version}");
        let data = std::fs::File::open(&f).with_context(|| format!("opening {}", f.display()))?;
        let sig = minisign::sign(
            Some(&pk),
            &sk,
            data,
            Some(&trusted),
            Some("enishi release signature (minisign)"),
        )?;
        let out = PathBuf::from(format!("{}.minisig", f.display()));
        std::fs::write(&out, sig.to_string())?;
        println!("{} ({trusted})", out.display());
    }
    Ok(())
}
