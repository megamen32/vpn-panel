//! Opt-in verification of one macOS Go DNS release candidate. This is not an
//! installer or a launcher. The existing v1 updater cannot consume v2 even
//! after this verifier succeeds, and there is no default or file-supplied key.

use super::{
    bounded, file_hash, hash_bytes, is_hash, is_reparse_point, regular, Artifact, Manifest,
    MANIFEST, MAX_FILE_BYTES, REQUIRED_FILES,
};
#[cfg(all(test, unix))]
use super::{host_platform, verify_bundle};
use ring::signature::{UnparsedPublicKey, ED25519};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const SCHEMA: &str = "bez.runtime.v2";
pub const GO_DNS_ASSET: &str = "bez-smart-dns-go";
/// Ed25519 signs this fixed context followed by the exact canonical manifest.
pub const SIGNATURE_DOMAIN: &[u8] = b"BezVPN/macOS/runtime-manifest/v2\0";
const MAX_MANIFEST_BYTES: u64 = 16 * 1024;
const MAX_GO_BYTES: u64 = 16 * 1024 * 1024;

// Set only after a separately reviewed release signer is provisioned. Neither
// runtime configuration, environment variables, nor payloads can select a key.
const APPROVED_MACOS_GO_DNS_KEY: Option<[u8; 32]> = None;

pub struct PinnedReleaseKey([u8; 32]);

pub fn pinned_release_key() -> Option<PinnedReleaseKey> {
    APPROVED_MACOS_GO_DNS_KEY.map(PinnedReleaseKey)
}

#[derive(Clone, Copy)]
pub struct ExpectedRelease<'a> {
    pub source_commit: &'a str,
    pub version: &'a str,
    pub platform: &'a str,
}

/// Identity/digest measurement only. Does not expose a path, executable
/// handle, process authority, or permission to admit a copied installation.
pub struct VerifiedCandidate {
    manifest: Manifest,
    manifest_sha256: String,
}

impl VerifiedCandidate {
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    pub fn executable(&self) -> &Artifact {
        &self.manifest.artifacts[GO_DNS_ASSET]
    }
}

fn mac_cpu(platform: &str) -> Option<u32> {
    match platform {
        "macos-x64" => Some(0x01000007),
        "macos-arm64" => Some(0x0100000c),
        _ => None,
    }
}

fn valid_version(version: &str) -> bool {
    version.split('.').count() == 3
        && version.split('.').all(|field| {
            (1..=10).contains(&field.len()) && field.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn signature_message(manifest: &[u8]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, manifest].concat()
}

fn validate_manifest(
    bytes: &[u8],
    expected: ExpectedRelease<'_>,
    public_key: &[u8],
    signature: &[u8],
) -> Result<Manifest, String> {
    if public_key.len() != 32 || signature.len() != 64 {
        return Err("macOS Go DNS candidate needs an externally trusted key and signature".into());
    }
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(&signature_message(bytes), signature)
        .map_err(|_| "macOS Go DNS manifest signature is invalid".to_owned())?;
    let manifest: Manifest =
        serde_json::from_slice(bytes).map_err(|_| "invalid macOS Go DNS manifest".to_owned())?;
    if serde_json::to_vec(&manifest).map_err(|e| e.to_string())? != bytes {
        return Err("non-canonical macOS Go DNS manifest".into());
    }
    if manifest.schema != SCHEMA
        || mac_cpu(&manifest.platform).is_none()
        || manifest.platform != expected.platform
        || manifest.version != expected.version
        || !valid_version(&manifest.version)
        || manifest.source_commit != expected.source_commit
        || !is_hash(&manifest.source_commit, 40)
    {
        return Err("macOS Go DNS manifest release identity mismatch".into());
    }
    if manifest.artifacts.len() != REQUIRED_FILES.len() + 1
        || REQUIRED_FILES
            .into_iter()
            .chain(std::iter::once(GO_DNS_ASSET))
            .any(|name| !manifest.artifacts.contains_key(name))
    {
        return Err("macOS Go DNS manifest must contain exactly the fixed v2 assets".into());
    }
    for (name, entry) in &manifest.artifacts {
        let limit = if name == GO_DNS_ASSET {
            MAX_GO_BYTES
        } else {
            MAX_FILE_BYTES
        };
        if !is_hash(&entry.sha256, 64) || entry.bytes == 0 || entry.bytes > limit {
            return Err("macOS Go DNS manifest has an invalid artifact digest or size".into());
        }
    }
    Ok(manifest)
}

fn valid_macho(bytes: &[u8], cpu: u32) -> bool {
    if bytes.len() < 40 {
        return false;
    }
    let field = |offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
    field(0) == 0xfeedfacf
        && field(4) == cpu
        && field(12) == 2 // MH_EXECUTE, not a Mach-O library
        && field(16) > 0
        && (8..=bytes.len() - 32).contains(&(field(20) as usize))
}

/// Verify an explicit v2 candidate. The selected release identity and public
/// verification key must be pinned in reviewed application code, never from
/// the candidate directory, detached signature, or an activation request.
/// A future authorized installer must re-verify the frozen installed bytes
/// before use; this function never changes the v1 active/runtime pointer.
pub fn verify_macos_go_dns_candidate(
    directory: &Path,
    expected: ExpectedRelease<'_>,
    pinned_key: &PinnedReleaseKey,
    signature: &[u8],
) -> Result<VerifiedCandidate, String> {
    let dir = fs::symlink_metadata(directory).map_err(|e| e.to_string())?;
    if !dir.is_dir() || is_reparse_point(&dir) {
        return Err("macOS Go DNS candidate directory must not be a symlink".into());
    }
    #[cfg(unix)]
    if dir.mode() & 0o022 != 0 {
        return Err("macOS Go DNS candidate directory is writable by other users".into());
    }
    let bytes = bounded(&directory.join(MANIFEST), MAX_MANIFEST_BYTES)?;
    let manifest = validate_manifest(&bytes, expected, &pinned_key.0, signature)?;
    let cpu = mac_cpu(&manifest.platform).ok_or("unsupported macOS target")?;
    for (name, entry) in &manifest.artifacts {
        // This is a fixed macOS payload, even when verified on another OS.
        let path = directory.join(name);
        let metadata = regular(&path)?;
        #[cfg(unix)]
        if metadata.mode() & 0o111 == 0 {
            return Err(format!(
                "macOS Go DNS runtime asset is not executable: {name}"
            ));
        }
        #[cfg(not(unix))]
        let _ = metadata;
        let (size, digest) = if name == GO_DNS_ASSET {
            let bytes = bounded(&path, MAX_GO_BYTES)?;
            if !valid_macho(&bytes, cpu) {
                return Err(
                    "macOS Go DNS runtime candidate has the wrong Mach-O target or type".into(),
                );
            }
            (bytes.len() as u64, hash_bytes(&bytes))
        } else {
            file_hash(&path)?
        };
        if size != entry.bytes || digest != entry.sha256 {
            return Err(format!(
                "macOS Go DNS runtime asset digest mismatch: {name}"
            ));
        }
    }
    Ok(VerifiedCandidate {
        manifest,
        manifest_sha256: hash_bytes(&bytes),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const VERSION: &str = "1.4.3";
    const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PLATFORM: &str = "macos-arm64";
    const GO: &str = "bez-smart-dns-go";
    const DOMAIN: &[u8] = b"BezVPN/macOS/runtime-manifest/v2\0";

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "bez-signed-go-candidate-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }
        fn manifest(&self, v2: bool) -> Manifest {
            let platform = if v2 {
                PLATFORM
            } else {
                host_platform().unwrap()
            };
            let mut manifest = Manifest {
                schema: if v2 {
                    "bez.runtime.v2"
                } else {
                    "bez.runtime.v1"
                }
                .to_owned(),
                version: VERSION.to_owned(),
                source_commit: COMMIT.to_owned(),
                platform: platform.to_owned(),
                artifacts: Default::default(),
            };
            for name in REQUIRED_FILES.into_iter().chain(v2.then_some(GO)) {
                let bytes = if name == GO {
                    // A fixture header, never started; use real Mach-O shape/architecture.
                    let mut mach = vec![0; 40];
                    mach[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
                    mach[4..8].copy_from_slice(&0x0100000cu32.to_le_bytes());
                    mach[12..16].copy_from_slice(&2u32.to_le_bytes());
                    mach[16..20].copy_from_slice(&1u32.to_le_bytes());
                    mach[20..24].copy_from_slice(&8u32.to_le_bytes());
                    mach
                } else {
                    format!("fixture-{name}").into_bytes()
                };
                let file = self.0.join(name);
                fs::write(&file, &bytes).unwrap();
                fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
                manifest.artifacts.insert(
                    name.to_owned(),
                    Artifact {
                        sha256: hash_bytes(&bytes),
                        bytes: bytes.len() as u64,
                    },
                );
            }
            manifest
        }
        fn write(&self, manifest: &Manifest, key: &Ed25519KeyPair, domain: &[u8]) -> Vec<u8> {
            let bytes = serde_json::to_vec(manifest).unwrap();
            fs::write(self.0.join(MANIFEST), &bytes).unwrap();
            fs::set_permissions(self.0.join(MANIFEST), fs::Permissions::from_mode(0o600)).unwrap();
            key.sign(&[domain, &bytes].concat()).as_ref().to_vec()
        }
        fn check(&self, key: &Ed25519KeyPair, sig: &[u8]) -> Result<VerifiedCandidate, String> {
            verify_macos_go_dns_candidate(
                &self.0,
                ExpectedRelease {
                    source_commit: COMMIT,
                    version: VERSION,
                    platform: PLATFORM,
                },
                &PinnedReleaseKey(key.public_key().as_ref().try_into().unwrap()),
                sig,
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_key() -> Ed25519KeyPair {
        // Public test fixture; no production signing material or signing path.
        Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap()
    }

    #[test]
    fn production_trust_has_no_fallback_to_fixture_or_payload_keys() {
        assert!(pinned_release_key().is_none());
    }

    #[test]
    fn v1_remains_four_files_and_is_not_gated_into_the_v2_candidate_verifier() {
        let f = Fixture::new();
        let key = test_key();
        let mut v1 = f.manifest(false);
        let sig = f.write(&v1, &key, DOMAIN);
        assert_eq!(verify_bundle(&f.0).unwrap(), v1);
        assert!(f.check(&key, &sig).is_err());
        v1.artifacts.insert(
            GO.to_owned(),
            Artifact {
                bytes: 42,
                sha256: "b".repeat(64),
            },
        );
        f.write(&v1, &key, DOMAIN);
        assert!(verify_bundle(&f.0).is_err());
    }

    #[test]
    fn opt_in_v2_candidate_binds_exact_mac_release_and_artifact_set() {
        let f = Fixture::new();
        let key = test_key();
        let v2 = f.manifest(true);
        let sig = f.write(&v2, &key, DOMAIN);
        let verified = f.check(&key, &sig).unwrap();
        assert_eq!(verified.executable(), &v2.artifacts[GO]);
        assert!(
            verify_bundle(&f.0).is_err(),
            "legacy runtime may not consume v2"
        );
        for bad in [
            Manifest {
                platform: "windows-arm64".into(),
                ..v2.clone()
            },
            Manifest {
                platform: "macos-x64".into(),
                ..v2.clone()
            },
            Manifest {
                version: "1.4.2".into(),
                ..v2.clone()
            },
            Manifest {
                source_commit: "b".repeat(40),
                ..v2.clone()
            },
        ] {
            assert!(f.check(&key, &f.write(&bad, &key, DOMAIN)).is_err());
        }
        let mut missing = v2.clone();
        missing.artifacts.remove(GO);
        assert!(f.check(&key, &f.write(&missing, &key, DOMAIN)).is_err());
        let mut extra = v2.clone();
        extra
            .artifacts
            .insert("caller-choice".into(), v2.artifacts[GO].clone());
        assert!(f.check(&key, &f.write(&extra, &key, DOMAIN)).is_err());
    }

    #[test]
    fn no_signature_substitution_or_modified_executable_can_produce_a_candidate() {
        let f = Fixture::new();
        let key = test_key();
        let v2 = f.manifest(true);
        assert!(f.check(&key, &[]).is_err());
        assert!(f.check(&key, &f.write(&v2, &key, b"wrong-domain")).is_err());
        let sig = f.write(&v2, &key, DOMAIN);
        let wrong_key = Ed25519KeyPair::from_seed_unchecked(&[43; 32]).unwrap();
        assert!(f.check(&wrong_key, &sig).is_err());
        let mut bytes = fs::read(f.0.join(MANIFEST)).unwrap();
        bytes.push(b' ');
        fs::write(f.0.join(MANIFEST), &bytes).unwrap();
        assert!(f.check(&key, &sig).is_err());
        let signed_noncanonical = key.sign(&[DOMAIN, &bytes].concat());
        assert!(f.check(&key, signed_noncanonical.as_ref()).is_err());
        f.write(&v2, &key, DOMAIN);
        let mut candidate = fs::read(f.0.join(GO)).unwrap();
        candidate[39] ^= 0x7f;
        fs::write(f.0.join(GO), candidate).unwrap();
        assert!(f.check(&key, &sig).is_err());
        fs::remove_file(f.0.join(GO)).unwrap();
        assert!(f.check(&key, &sig).is_err());
    }
}
