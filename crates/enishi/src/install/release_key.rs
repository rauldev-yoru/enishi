//! The minisign public key enishi trusts for release binaries (design D24, §6.5).
//!
//! This is the **only** trusted key of a normal build. The matching secret key never
//! enters the repository: it lives offline (`~/.config/enishi-release/`, encrypted) and in
//! the CI secret `ENISHI_MINISIGN_SECRET_KEY` (+ `ENISHI_MINISIGN_PASSWORD`) used by
//! `.github/workflows/release.yml`. Rotating it means a release signed by the old key that
//! ships the new constant — devices on older versions keep trusting only the old key.

/// minisign public key (key id `AB46BE459E94242E`), also in README.md.
#[cfg_attr(feature = "test-release-key", allow(dead_code))]
pub const RELEASE_PUBLIC_KEY: &str = "RWQuJJSeRb5Gq8KjiXLc45qe1mo2fGgjTDJNcZj0yHBBZ0EdmvvG/tcH";

/// TEST-ONLY key (`crates/enishi/testdata/TEST-ONLY-minisign.key` is committed): trusted
/// only by unit tests and by debug builds with the `test-release-key` feature (mock
/// releases), never by a release build.
#[cfg(any(test, feature = "test-release-key"))]
pub const TEST_PUBLIC_KEY: &str = "RWR0nSMtfN8Dfn9jpKmk1KFEgtnIRuUmKSmPt0z5KlxpgCHsIwuMH/sL";

#[cfg(all(feature = "test-release-key", not(debug_assertions)))]
compile_error!("the `test-release-key` feature is for debug test builds only");

/// The key `install`/`update` verify against: [`RELEASE_PUBLIC_KEY`] in every normal
/// build; the test key only in unit tests and `test-release-key` debug builds.
pub fn trusted() -> &'static str {
    #[cfg(any(test, feature = "test-release-key"))]
    {
        TEST_PUBLIC_KEY
    }
    #[cfg(not(any(test, feature = "test-release-key")))]
    {
        RELEASE_PUBLIC_KEY
    }
}
