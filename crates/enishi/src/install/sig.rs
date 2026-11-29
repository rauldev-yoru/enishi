//! Release signature checks (design D24, §6.5): every binary `install`/`update` stages
//! must carry a minisign signature (`<file>.minisig`) by the release key compiled into
//! this binary (`release_key.rs`). The *trusted* comment (covered by the signature) binds
//! the asset name and the version — `timestamp:<t> file:<asset> version:<x.y.z>` — so an
//! older release, or another platform's asset, cannot be swapped in under a valid
//! signature. `SHA256SUMS` stays as transport integrity only.

use anyhow::{Context, Result, anyhow, bail};
use minisign_verify::{Error, PublicKey, Signature};

use super::release_key;

/// What a valid signature vouches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub file: String,
    pub version: String,
}

/// `file:` and `version:` of a trusted comment.
pub fn binding(trusted_comment: &str) -> Option<Signed> {
    let mut file = None;
    let mut version = None;
    for tok in trusted_comment.split_whitespace() {
        if let Some(v) = tok.strip_prefix("file:") {
            file = Some(v.to_string());
        } else if let Some(v) = tok.strip_prefix("version:") {
            version = Some(v.trim_start_matches('v').to_string());
        }
    }
    Some(Signed {
        file: file.filter(|f| !f.is_empty())?,
        version: version.filter(|v| !v.is_empty())?,
    })
}

/// Verify `bytes` against `sig_text` with `public_key`; the signed file name must be one
/// of `files` and, when given, the signed version must equal `version` (`v` ignored).
pub fn verify_with(
    public_key: &str,
    bytes: &[u8],
    sig_text: &str,
    files: &[&str],
    version: Option<&str>,
) -> Result<Signed> {
    let pk = PublicKey::from_base64(public_key)
        .map_err(|e| anyhow!("invalid built-in release key: {e}"))?;
    let sig = Signature::decode(sig_text).map_err(|e| anyhow!("malformed signature: {e}"))?;
    pk.verify(bytes, &sig, false).map_err(|e| match e {
        Error::UnexpectedKeyId => {
            anyhow!("signed by a different key, not the enishi release key")
        }
        Error::UnexpectedAlgorithm => anyhow!("legacy (non-prehashed) signatures are refused"),
        _ => anyhow!(
            "signature does not match the file (tampered, or the signature of another file)"
        ),
    })?;
    let signed = binding(sig.trusted_comment()).with_context(|| {
        format!(
            "the signature does not bind a file and version (trusted comment {:?})",
            sig.trusted_comment()
        )
    })?;
    if !files.contains(&signed.file.as_str()) {
        bail!(
            "the signature is for {}, not {}",
            signed.file,
            files.join(" / ")
        );
    }
    if let Some(v) = version
        && v.trim_start_matches('v') != signed.version
    {
        bail!(
            "the signature is for version {}, not {} (downgrade / mix-and-match refused)",
            signed.version,
            v.trim_start_matches('v')
        );
    }
    Ok(signed)
}

/// [`verify_with`] the trusted release key.
pub fn verify(
    bytes: &[u8],
    sig_text: &str,
    files: &[&str],
    version: Option<&str>,
) -> Result<Signed> {
    verify_with(release_key::trusted(), bytes, sig_text, files, version)
}

/// `<path>.minisig`.
pub fn sig_path(p: &std::path::Path) -> std::path::PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".minisig");
    s.into()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use minisign::{PublicKey as Pk, SecretKeyBox};

    const TEST_SK: &str = include_str!("../../testdata/TEST-ONLY-minisign.key");

    pub fn sign(bytes: &[u8], trusted: &str) -> String {
        let sk = SecretKeyBox::from_string(TEST_SK)
            .unwrap()
            .into_unencrypted_secret_key()
            .unwrap();
        let pk = Pk::from_secret_key(&sk).unwrap();
        minisign::sign(Some(&pk), &sk, bytes, Some(trusted), None)
            .unwrap()
            .to_string()
    }

    const A: &str = "enishi-x86_64-unknown-linux-gnu";
    const TK: &str = release_key::TEST_PUBLIC_KEY;

    #[test]
    fn valid_signature_ok() {
        let bin = b"enishi 0.1.3 binary";
        let s = sign(bin, &format!("timestamp:1 file:{A} version:0.1.3"));
        let got = verify_with(TK, bin, &s, &[A], Some("v0.1.3")).unwrap();
        assert_eq!(got.version, "0.1.3");
        assert_eq!(got.file, A);
        assert!(verify_with(TK, bin, &s, &[A], None).is_ok());
    }

    #[test]
    fn tampered_asset_refused() {
        let bin = b"enishi 0.1.3 binary".to_vec();
        let s = sign(&bin, &format!("timestamp:1 file:{A} version:0.1.3"));
        let mut evil = bin.clone();
        evil[0] ^= 1;
        let e = verify_with(TK, &evil, &s, &[A], Some("0.1.3")).unwrap_err();
        assert!(e.to_string().contains("does not match"), "{e}");
    }

    #[test]
    fn wrong_key_refused() {
        let bin = b"x";
        let s = sign(bin, &format!("timestamp:1 file:{A} version:0.1.3"));
        // The real release key did not make this signature.
        let e = verify_with(release_key::RELEASE_PUBLIC_KEY, bin, &s, &[A], None).unwrap_err();
        assert!(e.to_string().contains("different key"), "{e}");
    }

    #[test]
    fn other_asset_or_version_refused() {
        let bin = b"same bytes";
        let win = sign(
            bin,
            "timestamp:1 file:enishi-x86_64-pc-windows-msvc.exe version:0.1.3",
        );
        let e = verify_with(TK, bin, &win, &[A], Some("0.1.3")).unwrap_err();
        assert!(
            e.to_string()
                .contains("is for enishi-x86_64-pc-windows-msvc.exe"),
            "{e}"
        );
        let old = sign(bin, &format!("timestamp:1 file:{A} version:0.1.1"));
        let e = verify_with(TK, bin, &old, &[A], Some("v0.1.3")).unwrap_err();
        assert!(e.to_string().contains("downgrade"), "{e}");
        let unbound = sign(bin, "timestamp:1");
        assert!(verify_with(TK, bin, &unbound, &[A], None).is_err());
        assert!(verify_with(TK, bin, "garbage", &[A], None).is_err());
    }

    #[test]
    fn binding_parse_and_sig_path() {
        let b = binding("timestamp:9 file:x version:v1.2.3").unwrap();
        assert_eq!((b.file.as_str(), b.version.as_str()), ("x", "1.2.3"));
        assert!(binding("file:x").is_none());
        assert_eq!(
            sig_path(std::path::Path::new("/a/b.exe")),
            std::path::PathBuf::from("/a/b.exe.minisig")
        );
    }
}
