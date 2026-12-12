//! Wallet files: a signing key encrypted with a password.
//!
//! The key is encrypted with AES-256-GCM under a key derived from the
//! password. These are symmetric constructions with 256-bit strength, which
//! a quantum computer does not break (Grover's algorithm leaves about 128
//! bits). The practical weak point of any password-encrypted file is the
//! password itself: use a long one.
//!
//! The password is stretched twice and the results hashed together: by
//! Argon2id, which needs a large block of memory for every guess and so
//! takes away most of what graphics cards and purpose-built chips gain, and
//! by PBKDF2-HMAC-SHA512 from the audited cryptography library. The Argon2
//! code has had less review, so it is only ever added: if it were flawed,
//! guessing a password would still cost what PBKDF2 alone makes it cost.
//! Files written before this used PBKDF2 alone and still open.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2;
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::sig::{Address, PublicKey, Scheme, SecretKey};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::num::NonZeroU32;
use std::path::Path;
use zeroize::Zeroizing;

pub const KEYSTORE_VERSION: u32 = 1;
/// Default PBKDF2 work factor. Higher is slower to unlock and slower to brute-force.
pub const DEFAULT_KDF_ITERATIONS: u32 = 1_000_000;
/// Files claiming fewer iterations than this are refused: they may have been
/// tampered with to make the password cheap to guess.
pub const MIN_KDF_ITERATIONS: u32 = 100_000;
/// Files claiming more than this are refused too: opening one would hang for hours.
pub const MAX_KDF_ITERATIONS: u32 = 100_000_000;
/// What files written before Argon2id was added say. They still open.
pub(crate) const KDF_PBKDF2: &str = "pbkdf2-hmac-sha512";
/// Argon2id and PBKDF2 both, hashed together.
pub(crate) const KDF_NAME: &str = "argon2id+pbkdf2-hmac-sha512";
/// Memory each guess at the password needs, in KiB: 64 MiB, the second
/// recommendation of RFC 9106, with its three passes.
pub const DEFAULT_KDF_MEMORY_KIB: u32 = 64 * 1024;
pub const DEFAULT_KDF_PASSES: u32 = 3;
/// A file claiming less memory than this is refused, like one claiming too
/// few iterations: 19 MiB is the least OWASP recommends for Argon2id.
pub const MIN_KDF_MEMORY_KIB: u32 = 19 * 1024;
/// And one claiming more than a gigabyte, which a phone could not open.
pub const MAX_KDF_MEMORY_KIB: u32 = 1024 * 1024;
pub const MAX_KDF_PASSES: u32 = 16;
pub(crate) const CIPHER_NAME: &str = "aes-256-gcm";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct KdfParams {
    pub(crate) name: String,
    /// PBKDF2 iterations.
    pub(crate) iterations: u32,
    /// Argon2id memory in KiB and passes over it. Absent from a file that used PBKDF2 alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) memory_kib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) passes: Option<u32>,
    pub(crate) salt: String,
}

impl KdfParams {
    /// What a new file is written with.
    pub(crate) fn new(iterations: u32, salt: &[u8]) -> KdfParams {
        KdfParams {
            name: KDF_NAME.into(),
            iterations,
            memory_kib: Some(DEFAULT_KDF_MEMORY_KIB),
            passes: Some(DEFAULT_KDF_PASSES),
            salt: to_hex(salt),
        }
    }

    /// Refuses a file whose stated work is too little, which would make the
    /// password cheap to guess, or so much that opening it would hang.
    pub(crate) fn check(&self) -> Result<(), String> {
        if self.iterations > MAX_KDF_ITERATIONS {
            return Err(format!("the file claims {} key-derivation iterations, which is implausibly many; refusing to open", self.iterations));
        }
        if self.iterations < MIN_KDF_ITERATIONS {
            return Err(format!("the file claims only {} key-derivation iterations (minimum {MIN_KDF_ITERATIONS}); refusing to open", self.iterations));
        }
        match (self.name.as_str(), self.memory_kib, self.passes) {
            (KDF_PBKDF2, None, None) => Ok(()),
            (KDF_NAME, Some(memory), Some(passes)) => {
                if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&memory) || !(1..=MAX_KDF_PASSES).contains(&passes) {
                    return Err(format!("the file claims {memory} KiB and {passes} passes of key derivation, outside what is accepted; refusing to open"));
                }
                Ok(())
            }
            _ => Err("unsupported key derivation".into()),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct CipherParams {
    pub(crate) name: String,
    pub(crate) nonce: String,
    pub(crate) ciphertext: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Keystore {
    version: u32,
    /// The account this key controls. After a key rotation this is no longer
    /// the hash of `public_key`, which is why it is stored explicitly.
    address: String,
    scheme: String,
    public_key: String,
    kdf: KdfParams,
    cipher: CipherParams,
}

pub struct Wallet {
    pub address: Address,
    pub key: SecretKey,
}

/// What can be read from a wallet file without the password.
pub struct WalletInfo {
    /// The address the file claims. This field is only authenticated when the
    /// wallet is opened with its password.
    pub address: Address,
    pub scheme: Scheme,
    pub public_key: PublicKey,
    /// True if `address` is the hash of `public_key`, which anyone can check
    /// without the password. False after a key rotation, or if the file was edited.
    pub address_matches_key: bool,
}

/// Bytes from the system's random number generator.
pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    aws_lc_rs::rand::fill(&mut out).map_err(|_| "system random number generator failed".to_string())?;
    Ok(out)
}

/// Argon2id over the password, as RFC 9106 defines it, on one lane.
pub(crate) fn argon2id(password: &[u8], salt: &[u8], memory_kib: u32, passes: u32) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = argon2::Params::new(memory_kib, passes, 1, Some(32)).map_err(|e| format!("key derivation: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password, salt, &mut out[..])
        .map_err(|e| format!("key derivation: {e}"))?;
    Ok(out)
}

/// The cipher key for a file, from the password and what the file says of its key derivation.
pub(crate) fn derive(password: &str, kdf: &KdfParams) -> Result<LessSafeKey, String> {
    kdf.check()?;
    let salt = from_hex(&kdf.salt).map_err(|e| e.to_string())?;
    let iterations = NonZeroU32::new(kdf.iterations).ok_or("kdf iterations must be positive")?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA512, iterations, &salt, password.as_bytes(), &mut key[..]);
    if let (Some(memory), Some(passes)) = (kdf.memory_kib, kdf.passes) {
        // Both results go into the key, so it is as hard to find as the harder of the two.
        let hard = argon2id(password.as_bytes(), &salt, memory, passes)?;
        let mut both = eonproof_core::hash::tagged("eonproof/wallet-key", &[&key[..], &hard[..]]);
        key.copy_from_slice(&both.0);
        zeroize::Zeroize::zeroize(&mut both.0);
    }
    let unbound = UnboundKey::new(&AES_256_GCM, &key[..]).map_err(|_| "cipher key rejected".to_string())?;
    Ok(LessSafeKey::new(unbound))
}

/// Metadata bound into the encryption, so editing the file's address or
/// scheme makes decryption fail instead of silently pointing the key elsewhere.
fn associated_data(address: &Address, scheme: Scheme) -> Vec<u8> {
    let mut aad = b"eonproof-keystore-v1".to_vec();
    aad.push(scheme.id());
    aad.extend_from_slice(&address.0);
    aad
}

impl Wallet {
    pub fn generate(scheme: Scheme) -> Result<Wallet, String> {
        let key = SecretKey::generate(scheme).map_err(|e| e.to_string())?;
        let address = key.public_key().map_err(|e| e.to_string())?.address();
        Ok(Wallet { address, key })
    }

    /// Encrypts the wallet to a new file. Refuses to overwrite: an existing
    /// file may hold the only copy of a key.
    pub fn save_new(&self, path: &Path, password: &str, iterations: u32) -> Result<(), String> {
        if password.is_empty() {
            return Err("password must not be empty".into());
        }
        let salt: [u8; 32] = random()?;
        self.save_with(path, password, KdfParams::new(iterations, &salt))
    }

    fn save_with(&self, path: &Path, password: &str, kdf: KdfParams) -> Result<(), String> {
        let scheme = self.key.scheme();
        let nonce: [u8; 12] = random()?;
        let cipher = derive(password, &kdf)?;
        let mut data = self.key.expose_bytes().to_vec();
        cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data(&self.address, scheme)),
                &mut data,
            )
            .map_err(|_| "encryption failed".to_string())?;
        let keystore = Keystore {
            version: KEYSTORE_VERSION,
            address: self.address.stored(),
            scheme: scheme.name().to_string(),
            public_key: to_hex(self.key.public_key().map_err(|e| e.to_string())?.as_bytes()),
            kdf,
            cipher: CipherParams { name: CIPHER_NAME.into(), nonce: to_hex(&nonce), ciphertext: to_hex(&data) },
        };
        let json = serde_json::to_string_pretty(&keystore).map_err(|e| e.to_string())? + "\n";

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600); // readable by the owner only
        }
        let mut file = options.open(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => format!("{} already exists; refusing to overwrite a wallet", path.display()),
            _ => format!("cannot create {}: {e}", path.display()),
        })?;
        file.write_all(json.as_bytes()).and_then(|_| file.sync_all()).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    fn read(path: &Path) -> Result<(Keystore, WalletInfo), String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let ks: Keystore = serde_json::from_str(&text).map_err(|e| format!("{} is not a wallet file: {e}", path.display()))?;
        if ks.version != KEYSTORE_VERSION {
            return Err(format!("unsupported wallet version {}", ks.version));
        }
        if ks.cipher.name != CIPHER_NAME {
            return Err("unsupported wallet encryption".into());
        }
        let scheme = Scheme::from_name(&ks.scheme).ok_or_else(|| format!("unknown signature scheme {}", ks.scheme))?;
        let address = Address::parse_stored(&ks.address).map_err(|e| format!("wallet address: {e}"))?;
        let public_key = PublicKey::new(scheme, from_hex(&ks.public_key).map_err(|e| e.to_string())?)
            .map_err(|e| format!("wallet public key: {e}"))?;
        let address_matches_key = public_key.address() == address;
        Ok((ks, WalletInfo { address, scheme, public_key, address_matches_key }))
    }

    /// Reads the public parts of a wallet file. No password needed.
    pub fn info(path: &Path) -> Result<WalletInfo, String> {
        Ok(Self::read(path)?.1)
    }

    pub fn load(path: &Path, password: &str) -> Result<Wallet, String> {
        let (ks, info) = Self::read(path)?;
        Self::decrypt(&ks, &info, password)
    }

    fn decrypt(ks: &Keystore, info: &WalletInfo, password: &str) -> Result<Wallet, String> {
        let nonce: [u8; 12] =
            from_hex(&ks.cipher.nonce).map_err(|e| e.to_string())?.try_into().map_err(|_| "bad nonce length".to_string())?;
        let mut data = Zeroizing::new(from_hex(&ks.cipher.ciphertext).map_err(|e| e.to_string())?);
        let cipher = derive(password, &ks.kdf)?;
        let plain = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data(&info.address, info.scheme)),
                &mut data[..],
            )
            .map_err(|_| "wrong password, or the wallet file has been altered".to_string())?;
        let key = SecretKey::from_bytes(info.scheme, plain).map_err(|e| e.to_string())?;
        if key.public_key().map_err(|e| e.to_string())? != info.public_key {
            return Err("wallet file is inconsistent: public key does not match the secret key".into());
        }
        Ok(Wallet { address: info.address, key })
    }
}

/// Reads a password from `EONPROOF_PASSWORD` if set, otherwise prompts on the
/// terminal with echo turned off.
pub fn read_password(prompt: &str) -> Result<Zeroizing<String>, String> {
    if let Ok(p) = std::env::var("EONPROOF_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let echo_off = std::process::Command::new("stty").arg("-echo").status().is_ok_and(|s| s.success());
    if !echo_off {
        eprint!("(warning: could not hide typing; the password will be visible) ");
        let _ = std::io::stderr().flush();
    }
    let mut line = Zeroizing::new(String::new());
    let result = std::io::stdin().read_line(&mut line);
    if echo_off {
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }
    result.map_err(|e| format!("cannot read password: {e}"))?;
    let trimmed = line.trim_end_matches(['\n', '\r']).to_string();
    Ok(Zeroizing::new(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("eonproof-wallet-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("w.json")
    }

    #[test]
    fn roundtrip_for_every_scheme() {
        for scheme in Scheme::ALL {
            let path = temp(scheme.name());
            let w = Wallet::generate(scheme).unwrap();
            w.save_new(&path, "correct horse", MIN_KDF_ITERATIONS).unwrap();
            let loaded = Wallet::load(&path, "correct horse").unwrap();
            assert_eq!(loaded.address, w.address);
            assert_eq!(loaded.key.expose_bytes(), w.key.expose_bytes());
            let info = Wallet::info(&path).unwrap();
            assert_eq!(info.address, w.address);
            assert_eq!(info.scheme, scheme);

            // The secret never appears in the file.
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(!text.contains(&to_hex(w.key.expose_bytes())));
            assert!(!text.contains(&to_hex(&w.key.expose_bytes()[..16])));
        }
    }

    #[test]
    fn wrong_password_tampering_and_overwrite_are_refused() {
        let path = temp("tamper");
        let w = Wallet::generate(Scheme::MlDsa65).unwrap();
        w.save_new(&path, "pw", MIN_KDF_ITERATIONS).unwrap();
        assert!(Wallet::load(&path, "pW").is_err());
        assert!(Wallet::load(&path, "").is_err());
        assert!(w.save_new(&path, "pw", MIN_KDF_ITERATIONS).is_err(), "must not overwrite");
        assert!(Wallet::generate(Scheme::MlDsa65).unwrap().save_new(&temp("empty"), "", MIN_KDF_ITERATIONS).is_err());

        let original = std::fs::read_to_string(&path).unwrap();
        let edit = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v: serde_json::Value = serde_json::from_str(&original).unwrap();
            f(&mut v);
            std::fs::write(&path, serde_json::to_string(&v).unwrap()).unwrap();
            Wallet::load(&path, "pw").map(|_| ())
        };
        // Redirecting the wallet to another address is caught.
        let other = Wallet::generate(Scheme::MlDsa65).unwrap();
        assert!(edit(&|v| v["address"] = other.address.to_string().into()).is_err());
        // So is flipping a ciphertext bit.
        assert!(edit(&|v| {
            let mut c = v["cipher"]["ciphertext"].as_str().unwrap().to_string();
            let flipped = if c.ends_with('0') { '1' } else { '0' };
            c.pop();
            c.push(flipped);
            v["cipher"]["ciphertext"] = c.into();
        })
        .is_err());
        // And weakening the work factor, in either half of it.
        assert!(edit(&|v| v["kdf"]["iterations"] = 1.into()).is_err());
        assert!(edit(&|v| v["kdf"]["memory_kib"] = 8.into()).unwrap_err().contains("outside what is accepted"));
        assert!(edit(&|v| v["kdf"]["passes"] = 0.into()).is_err());
        assert!(edit(&|v| v["kdf"]["memory_kib"] = (MAX_KDF_MEMORY_KIB + 1).into()).is_err());
        // Claiming the file used PBKDF2 alone does not open it: the key is not the same.
        assert!(edit(&|v| {
            let kdf = v["kdf"].as_object_mut().unwrap();
            kdf.remove("memory_kib");
            kdf.remove("passes");
            kdf.insert("name".into(), KDF_PBKDF2.into());
        })
        .unwrap_err()
        .contains("wrong password"));
        assert!(edit(&|v| v["kdf"]["name"] = KDF_PBKDF2.into()).unwrap_err().contains("unsupported"));
        // Unedited, it still opens.
        assert!(edit(&|_| {}).is_ok());
    }

    /// The Argon2 code is not from the audited library, so its output is
    /// checked against another implementation's: these are what OpenSSL 4.1
    /// gives (`openssl kdf ... ARGON2ID`) for the same inputs, at the
    /// settings a new file uses and at the least a file may claim.
    #[test]
    fn argon2id_agrees_with_openssl() {
        let salt: Vec<u8> = (0u8..32).collect();
        let out = argon2id(b"correct horse", &salt, DEFAULT_KDF_MEMORY_KIB, DEFAULT_KDF_PASSES).unwrap();
        assert_eq!(to_hex(&out[..]), "5ae5814e91d65faf404b210f2e803dfb6dc636ba6bd666d9d2012acee1bc54b9");
        let salt: Vec<u8> = (0xa1u8..=0xb0).collect();
        let out = argon2id(b"p", &salt, MIN_KDF_MEMORY_KIB, 1).unwrap();
        assert_eq!(to_hex(&out[..]), "c553353a97be09dccfbbcd014c79bfc0be9a73d9bacb62e10acfe6ef0ecd6ec9");
    }

    #[test]
    fn a_new_file_uses_both_derivations_and_an_old_one_still_opens() {
        let w = Wallet::generate(Scheme::MlDsa65).unwrap();
        let new = temp("kdf-new");
        w.save_new(&new, "pw", MIN_KDF_ITERATIONS).unwrap();
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&new).unwrap()).unwrap();
        assert_eq!(v["kdf"]["name"], KDF_NAME);
        assert_eq!((v["kdf"]["memory_kib"].as_u64(), v["kdf"]["passes"].as_u64()), (Some(65536), Some(3)));
        assert_eq!(Wallet::load(&new, "pw").unwrap().address, w.address);

        // As files were written before: PBKDF2 alone, and no word of Argon2.
        let old = temp("kdf-old");
        let salt: [u8; 32] = random().unwrap();
        let kdf = KdfParams { name: KDF_PBKDF2.into(), iterations: MIN_KDF_ITERATIONS, memory_kib: None, passes: None, salt: to_hex(&salt) };
        w.save_with(&old, "pw", kdf).unwrap();
        let text = std::fs::read_to_string(&old).unwrap();
        assert!(!text.contains("memory_kib") && text.contains("\"pbkdf2-hmac-sha512\""));
        assert_eq!(Wallet::load(&old, "pw").unwrap().address, w.address);
        assert!(Wallet::load(&old, "pW").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_is_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp("perm");
        Wallet::generate(Scheme::MlDsa65).unwrap().save_new(&path, "pw", MIN_KDF_ITERATIONS).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
