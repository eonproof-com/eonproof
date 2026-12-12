//! Recovery phrases: one secret from which a wallet's keys are derived.
//!
//! A phrase is 24 words from the standard BIP-39 English list, encoding 256
//! random bits plus an 8-bit checksum, exactly as BIP-39 specifies. The 256
//! bits are the wallet's master secret.
//!
//! What follows is this chain's own scheme, not BIP-32: BIP-32 derives
//! elliptic-curve keys, and the keys here are not elliptic-curve keys. Key
//! number `index` of signature scheme `scheme` is generated, by that scheme's
//! standard key generation, from seed bytes
//!
//! ```text
//! block(i) = SHA3-256-tagged("eonproof/wallet-seed-v1", master | scheme id | index (u32 BE) | i (u8))
//! seed     = block(0) | block(1) | ...          truncated to the scheme's seed length
//! ```
//!
//! Index 0 is the key the address is made from. Each change of signing key
//! takes the next index, so the phrase alone is enough to rebuild every key an
//! account has ever had. Quantum computers do not threaten this construction:
//! it rests only on a 256-bit hash.
//!
//! One phrase stands behind any number of accounts. Account 0 uses the
//! master secret itself in the formula above. Account `n` (from 1) uses in
//! its place
//!
//! ```text
//! secret(n) = SHA3-256-tagged("eonproof/wallet-account-v1", master | n (u32 BE))
//! ```
//!
//! so each account has its own address and its own series of keys. The
//! secret of an account from 1 on reveals neither the master secret nor any
//! other account. Account 0 is the exception: its secret is the master
//! secret, as it was before a phrase could hold more than one account, so
//! it must be guarded as the phrase is. A wallet restored from the phrase finds its accounts by asking
//! the chain, in order, which of them have been used.

use crate::wallet::{
    CIPHER_NAME, CipherParams, KDF_NAME, KdfParams, MAX_KDF_ITERATIONS, MIN_KDF_ITERATIONS, derive, random,
};
use aws_lc_rs::aead::{Aad, Nonce};
use aws_lc_rs::digest;
use eonproof_core::codec::{from_hex, to_hex};
use eonproof_core::hash::tagged;
use eonproof_core::sig::{Address, Scheme, SecretKey};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;
use zeroize::Zeroizing;

pub const ENTROPY_LEN: usize = 32;
pub const PHRASE_WORDS: usize = 24;
pub const SEED_FILE_VERSION: u32 = 1;

/// The master secret behind a recovery phrase.
pub type Entropy = Zeroizing<[u8; ENTROPY_LEN]>;

fn words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| include_str!("bip39_english.txt").lines().collect())
}

/// A fresh master secret from the system's random number generator.
pub fn new_entropy() -> Result<Entropy, String> {
    Ok(Zeroizing::new(random::<ENTROPY_LEN>()?))
}

fn checksum(entropy: &[u8; ENTROPY_LEN]) -> u8 {
    digest::digest(&digest::SHA256, entropy).as_ref()[0]
}

/// The 24 words for a master secret, separated by single spaces.
pub fn to_phrase(entropy: &[u8; ENTROPY_LEN]) -> Zeroizing<String> {
    let mut bits = Zeroizing::new([0u8; ENTROPY_LEN + 1]);
    bits[..ENTROPY_LEN].copy_from_slice(entropy);
    bits[ENTROPY_LEN] = checksum(entropy);
    let mut phrase = Zeroizing::new(String::with_capacity(PHRASE_WORDS * 9));
    for word in 0..PHRASE_WORDS {
        let mut index = 0usize;
        for bit in word * 11..(word + 1) * 11 {
            index = (index << 1) | usize::from((bits[bit / 8] >> (7 - bit % 8)) & 1);
        }
        if word > 0 {
            phrase.push(' ');
        }
        phrase.push_str(words()[index]);
    }
    phrase
}

/// Reads a phrase back into its master secret. Case and spacing are
/// forgiven; a wrong word or a wrong order is not: the checksum catches
/// almost every mistake (255 in 256).
pub fn from_phrase(text: &str) -> Result<Entropy, String> {
    let lower = Zeroizing::new(text.to_lowercase());
    let given: Vec<&str> = lower.split_whitespace().collect();
    if given.len() != PHRASE_WORDS {
        return Err(format!("A recovery phrase has {PHRASE_WORDS} words; this has {}.", given.len()));
    }
    let mut bits = Zeroizing::new([0u8; ENTROPY_LEN + 1]);
    for (position, word) in given.iter().enumerate() {
        // The list is sorted, so a binary search finds the word.
        let index = words().binary_search(word).map_err(|_| format!("Word {} is not in the word list. Check its spelling.", position + 1))?;
        for bit in 0..11 {
            if (index >> (10 - bit)) & 1 == 1 {
                let at = position * 11 + bit;
                bits[at / 8] |= 1 << (7 - at % 8);
            }
        }
    }
    let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
    entropy.copy_from_slice(&bits[..ENTROPY_LEN]);
    if checksum(&entropy) != bits[ENTROPY_LEN] {
        return Err("These words do not form a valid recovery phrase. Check each word and their order.".into());
    }
    Ok(entropy)
}

/// Key number `index` of `scheme` for this master secret. See the module
/// documentation for the construction.
pub fn derive_key(entropy: &[u8; ENTROPY_LEN], scheme: Scheme, index: u32) -> Result<SecretKey, String> {
    let mut seed = Zeroizing::new(Vec::with_capacity(scheme.seed_len() + 32));
    let mut counter = 0u8;
    while seed.len() < scheme.seed_len() {
        let block = tagged("eonproof/wallet-seed-v1", &[entropy, &[scheme.id()], &index.to_be_bytes(), &[counter]]);
        seed.extend_from_slice(&block.0);
        counter += 1;
    }
    SecretKey::from_seed(scheme, &seed[..scheme.seed_len()]).map_err(|e| e.to_string())
}

/// The secret that account number `account` of a master secret derives its
/// keys from; pass it to [`derive_key`]. Account 0 is the master secret
/// itself, as it was before a phrase could hold more than one account.
pub fn account_secret(master: &[u8; ENTROPY_LEN], account: u32) -> Entropy {
    if account == 0 {
        return Zeroizing::new(*master);
    }
    Zeroizing::new(tagged("eonproof/wallet-account-v1", &[master, &account.to_be_bytes()]).0)
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedFile {
    version: u32,
    /// The account this phrase belongs to. Bound into the encryption.
    address: String,
    /// Which account of the phrase that is. Left out for account 0, so such
    /// a file is exactly what it was before; software from before accounts
    /// existed refuses a file that has the field rather than derive the
    /// wrong keys from it.
    #[serde(default, skip_serializing_if = "is_zero")]
    account: u32,
    kdf: KdfParams,
    cipher: CipherParams,
}

fn associated_data(address: &Address, account: u32) -> Vec<u8> {
    let mut aad = b"eonproof-seedfile-v1".to_vec();
    aad.extend_from_slice(&address.0);
    // The account number is bound in too, so it cannot be edited in the file.
    if account != 0 {
        aad.extend_from_slice(b"/account");
        aad.extend_from_slice(&account.to_be_bytes());
    }
    aad
}

/// Encrypts a master secret to a new file under `password`, the same way
/// wallet key files are encrypted. Refuses to overwrite.
pub fn save_new(path: &Path, password: &str, iterations: u32, entropy: &[u8; ENTROPY_LEN], address: &Address) -> Result<(), String> {
    save_account(path, password, iterations, entropy, address, 0)
}

/// The same for account number `account` of the phrase. What is stored is
/// always the master secret, so the phrase can be shown from any account.
pub fn save_account(path: &Path, password: &str, iterations: u32, entropy: &[u8; ENTROPY_LEN], address: &Address, account: u32) -> Result<(), String> {
    if password.is_empty() {
        return Err("password must not be empty".into());
    }
    let salt: [u8; 32] = random()?;
    let nonce: [u8; 12] = random()?;
    let cipher = derive(password, &salt, iterations)?;
    let mut data = Zeroizing::new(entropy.to_vec());
    cipher
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(associated_data(address, account)), &mut *data)
        .map_err(|_| "encryption failed".to_string())?;
    let file = SeedFile {
        version: SEED_FILE_VERSION,
        address: address.stored(),
        account,
        kdf: KdfParams { name: KDF_NAME.into(), iterations, salt: to_hex(&salt) },
        cipher: CipherParams { name: CIPHER_NAME.into(), nonce: to_hex(&nonce), ciphertext: to_hex(&data) },
    };
    let json = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())? + "\n";
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600); // readable by the owner only
    }
    let mut out = options.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!("{} already exists; refusing to overwrite it", path.display()),
        _ => format!("cannot create {}: {e}", path.display()),
    })?;
    out.write_all(json.as_bytes()).and_then(|_| out.sync_all()).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Decrypts a master secret. `address` must be the account the file was
/// saved for, so a seed file cannot be swapped under another wallet.
///
/// Only for account 0 of a phrase: a file for a later account is refused,
/// because its keys do not come from the master secret directly. Use
/// [`load_account`] to open either.
pub fn load(path: &Path, password: &str, address: &Address) -> Result<Entropy, String> {
    match load_account(path, password, address)? {
        (master, 0) => Ok(master),
        (_, account) => Err(format!("{} belongs to account {account} of its recovery phrase, which this cannot open", path.display())),
    }
}

/// Which account of its phrase a seed file says it is for, without the
/// password. Not yet verified: [`load_account`] checks it.
pub fn account_of(path: &Path) -> Result<u32, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let file: SeedFile = serde_json::from_str(&text).map_err(|e| format!("{} is not a seed file: {e}", path.display()))?;
    Ok(file.account)
}

/// Decrypts a master secret and says which account of it the file is for.
/// Keys are derived from [`account_secret`] of the two.
pub fn load_account(path: &Path, password: &str, address: &Address) -> Result<(Entropy, u32), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let file: SeedFile = serde_json::from_str(&text).map_err(|e| format!("{} is not a seed file: {e}", path.display()))?;
    if file.version != SEED_FILE_VERSION {
        return Err(format!("unsupported seed file version {}", file.version));
    }
    if file.kdf.name != KDF_NAME || file.cipher.name != CIPHER_NAME {
        return Err("unsupported seed file encryption".into());
    }
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&file.kdf.iterations) {
        return Err(format!("seed file claims {} key-derivation iterations; refusing to open", file.kdf.iterations));
    }
    let salt = from_hex(&file.kdf.salt).map_err(|e| e.to_string())?;
    let nonce: [u8; 12] = from_hex(&file.cipher.nonce).map_err(|e| e.to_string())?.try_into().map_err(|_| "bad nonce length".to_string())?;
    let mut data = Zeroizing::new(from_hex(&file.cipher.ciphertext).map_err(|e| e.to_string())?);
    let cipher = derive(password, &salt, file.kdf.iterations)?;
    let plain = cipher
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(associated_data(address, file.account)), &mut data[..])
        .map_err(|_| "wrong password, or the seed file has been altered".to_string())?;
    let mut entropy = Zeroizing::new([0u8; ENTROPY_LEN]);
    if plain.len() != ENTROPY_LEN {
        return Err("seed file holds a secret of the wrong length".into());
    }
    entropy.copy_from_slice(plain);
    Ok((entropy, file.account))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_word_list_is_the_standard_one() {
        assert_eq!(words().len(), 2048);
        assert!(words().windows(2).all(|pair| pair[0] < pair[1]), "list must be sorted for binary search");
        let hash = digest::digest(&digest::SHA256, include_str!("bip39_english.txt").as_bytes());
        assert_eq!(to_hex(hash.as_ref()), "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
    }

    /// The 256-bit vectors published with BIP-39.
    #[test]
    fn phrases_match_the_bip39_test_vectors() {
        let abandon = format!("{}art", "abandon ".repeat(23));
        let zoo = format!("{}vote", "zoo ".repeat(23));
        let legal = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
        let letter = "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless";
        let void = "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold";
        let void_entropy = from_hex("f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f").unwrap();
        for (entropy, phrase) in [
            (vec![0x00u8; 32], abandon.as_str()),
            (vec![0x7f; 32], legal),
            (vec![0x80; 32], letter),
            (vec![0xff; 32], zoo.as_str()),
            (void_entropy, void),
        ] {
            let entropy: [u8; 32] = entropy.try_into().unwrap();
            assert_eq!(to_phrase(&entropy).as_str(), phrase);
            assert_eq!(*from_phrase(phrase).unwrap(), entropy);
        }
    }

    #[test]
    fn mistakes_in_a_phrase_are_caught() {
        let entropy = new_entropy().unwrap();
        let phrase = to_phrase(&entropy);
        assert_eq!(*from_phrase(&phrase).unwrap(), *entropy);
        // Case and spacing are forgiven.
        let messy = format!("  {}\n", phrase.to_uppercase().replace(' ', "   "));
        assert_eq!(*from_phrase(&messy).unwrap(), *entropy);

        let list: Vec<&str> = phrase.split(' ').collect();
        assert!(from_phrase(&list[..23].join(" ")).unwrap_err().contains("23"));
        let mut misspelt = list.clone();
        misspelt[4] = "eonproof";
        assert!(from_phrase(&misspelt.join(" ")).unwrap_err().contains("Word 5"));
        // Replacing a word with a different valid word fails the checksum in all but 1 case in 256;
        // across every position at least one must fail, and none may return the original secret.
        let mut caught = 0;
        for position in 0..PHRASE_WORDS {
            let mut changed = list.clone();
            changed[position] = if list[position] == "abandon" { "zoo" } else { "abandon" };
            match from_phrase(&changed.join(" ")) {
                Err(_) => caught += 1,
                Ok(other) => assert_ne!(*other, *entropy),
            }
        }
        assert!(caught >= PHRASE_WORDS - 2);
    }

    #[test]
    fn keys_derive_deterministically_and_independently() {
        let a = [7u8; 32];
        let b = [8u8; 32];
        for scheme in Scheme::ALL {
            let key = derive_key(&a, scheme, 0).unwrap();
            assert_eq!(key.scheme(), scheme);
            let public = key.public_key().unwrap();
            assert_eq!(derive_key(&a, scheme, 0).unwrap().public_key().unwrap(), public);
            assert_ne!(derive_key(&a, scheme, 1).unwrap().public_key().unwrap(), public);
            assert_ne!(derive_key(&b, scheme, 0).unwrap().public_key().unwrap(), public);
        }
        // Schemes sharing a seed length still get unrelated keys.
        let ml65 = derive_key(&a, Scheme::MlDsa65, 0).unwrap();
        let ml87 = derive_key(&a, Scheme::MlDsa87, 0).unwrap();
        assert_ne!(ml65.expose_bytes(), ml87.expose_bytes());
    }

    /// Fixed answers. If any of these changes, wallets recovered from a
    /// phrase would get different addresses and their funds would be
    /// unreachable: never update these values to make the test pass.
    #[test]
    fn derivation_is_frozen() {
        let entropy: [u8; 32] = std::array::from_fn(|i| i as u8);
        let got: Vec<String> = Scheme::ALL
            .iter()
            .flat_map(|scheme| [0u32, 1].map(|index| derive_key(&entropy, *scheme, index).unwrap().public_key().unwrap().address().stored()))
            .collect();
        let expected: [&str; 10] = FROZEN;
        assert_eq!(got, expected, "\n{got:#?}");
    }

    /// Master secret 00 01 .. 1f; each scheme in `Scheme::ALL` order, key 0 then key 1.
    const FROZEN: [&str; 10] = [
        "ep1020d34d02a0889bd87ffefeaf10dc43d9ee029b6491b12aafc9148d92d469e05938e02c",
        "ep93b409e8be3f3cb64a29855c6ea7fe5c6a6937aece4f3bf5adbbe47e260a697589f0b872",
        "ep5b01fa81ac17678257a3e08df113de4516e4d5ddc203db8b84a7fc0473fc631ceb86ebc4",
        "epe8dc7280d558bfd9b4c489b07de933c32cf2ebea6fec106c3e9c2a1fd0c57f30ec56b65d",
        "ep81fc2c7adb40d384a29ca7fcee9dfd40b8af932768d36a47a38f11f4e27d9047f4c7a6c3",
        "ep257d443a72a219cb82caa7ff5f0bd5e0c2ce2a64a68b3ead2e5336a6c0ebc60f14014b9a",
        "ep4a57cd8f49ff678c4fa402efbd6b493c3513337da360d1f47d864e3c58bc89ce4fec8cdc",
        "epf19c24da1a504e7ea34e8108dd5d6acfd02a12a1bb67150aaf65c621a5a971562dd5b74d",
        "epa739bdadc241b93b20929b43894fae71df8d2607f63b7672537f88588c48bddef95171be",
        "ep8efdab5376e63c2fc1ab60905437d6512959d6021695782fa8bd297a1a0b61341ff8589f",
    ];

    #[test]
    fn seed_files_round_trip_and_resist_tampering() {
        let dir = std::env::temp_dir().join(format!("eonproof-seed-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.seed.json");
        let entropy = new_entropy().unwrap();
        let address = Address([5; 32]);
        save_new(&path, "a long password", MIN_KDF_ITERATIONS, &entropy, &address).unwrap();
        assert!(save_new(&path, "a long password", MIN_KDF_ITERATIONS, &entropy, &address).unwrap_err().contains("already exists"));
        assert_eq!(*load(&path, "a long password", &address).unwrap(), *entropy);
        assert!(load(&path, "another password", &address).unwrap_err().contains("wrong password"));
        // The file is bound to its account.
        assert!(load(&path, "a long password", &Address([6; 32])).is_err());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&to_hex(&entropy[..])));
        // A file edited to make the password cheap to guess is refused.
        std::fs::write(&path, text.replace(&MIN_KDF_ITERATIONS.to_string(), "1")).unwrap();
        assert!(load(&path, "a long password", &address).unwrap_err().contains("iterations"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The account formula is permanent once anyone holds coins under it.
    #[test]
    fn account_derivation_is_frozen() {
        let master: [u8; 32] = std::array::from_fn(|i| i as u8);
        assert_eq!(*account_secret(&master, 0), master, "account 0 is the phrase as it always was");
        let got: Vec<String> = [1u32, 2, u32::MAX]
            .iter()
            .flat_map(|account| {
                let secret = account_secret(&master, *account);
                [to_hex(&secret[..]), derive_key(&secret, Scheme::DEFAULT, 0).unwrap().public_key().unwrap().address().stored()]
            })
            .collect();
        let expected: [&str; 6] = FROZEN_ACCOUNTS;
        assert_eq!(got, expected, "\n{got:#?}");
    }

    #[test]
    fn accounts_are_separate_from_each_other_and_from_the_master() {
        let master = new_entropy().unwrap();
        let mut seen = std::collections::HashSet::new();
        for account in 0..50u32 {
            assert!(seen.insert(account_secret(&master, account).to_vec()), "account {account} repeats another");
        }
        // Another phrase gives other accounts, and an account's keys differ from every other's.
        assert_ne!(*account_secret(&master, 1), *account_secret(&new_entropy().unwrap(), 1));
        let address = |account| derive_key(&account_secret(&master, account), Scheme::MlDsa65, 0).unwrap().public_key().unwrap().address();
        assert_ne!(address(0), address(1));
        assert_ne!(address(1), address(2));
        // An account's later keys are its own too.
        let later = |account| derive_key(&account_secret(&master, account), Scheme::MlDsa65, 1).unwrap().public_key().unwrap().digest();
        assert_ne!(later(0), later(1));
    }

    #[test]
    fn a_seed_file_says_which_account_it_is_for_and_cannot_be_made_to_lie() {
        let dir = std::env::temp_dir().join(format!("eonproof-seed-account-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (first, third) = (dir.join("first.seed.json"), dir.join("third.seed.json"));
        let master = new_entropy().unwrap();
        let address = Address([5; 32]);
        save_new(&first, "a long password", MIN_KDF_ITERATIONS, &master, &address).unwrap();
        save_account(&third, "a long password", MIN_KDF_ITERATIONS, &master, &address, 2).unwrap();

        // Account 0's file is what it always was: no new field for older software to trip over.
        assert!(!std::fs::read_to_string(&first).unwrap().contains("account"));
        assert_eq!(account_of(&first).unwrap(), 0);
        assert_eq!(account_of(&third).unwrap(), 2);
        let (opened, account) = load_account(&third, "a long password", &address).unwrap();
        assert_eq!((*opened, account), (*master, 2), "the master secret is stored, whichever account the file is for");
        // The plain loader, which derives keys as for account 0, refuses a later account's file.
        assert!(load(&third, "a long password", &address).unwrap_err().contains("account 2"));
        assert_eq!(*load(&first, "a long password", &address).unwrap(), *master);

        // Editing the number, removing it, or adding one is caught by the encryption.
        let text = std::fs::read_to_string(&third).unwrap();
        std::fs::write(&third, text.replace("\"account\": 2", "\"account\": 1")).unwrap();
        assert!(load_account(&third, "a long password", &address).unwrap_err().contains("altered"));
        std::fs::write(&third, text.replace("  \"account\": 2,\n", "")).unwrap();
        assert!(load_account(&third, "a long password", &address).unwrap_err().contains("altered"));
        let text = std::fs::read_to_string(&first).unwrap();
        std::fs::write(&first, text.replace("  \"kdf\"", "  \"account\": 1,\n  \"kdf\"")).unwrap();
        assert_eq!(account_of(&first).unwrap(), 1, "the edit took");
        assert!(load_account(&first, "a long password", &address).unwrap_err().contains("altered"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    const FROZEN_ACCOUNTS: [&str; 6] = [
        "09d677195f25c86055fb9f1998dbc39e23896fbb30d51d3b8ee618a201db3407",
        "ep9881f7faff7433331f08e52602c38157ad806991ce165f97806448b15521103c34db5727",
        "0101de9f6bb2b5e101230baf965d31b3271b18f083f3f9ea5d98e16fe085a4ed",
        "ep272789059b4a68bca8339968c8d39e2b121f0c23b92488a65d58d2260f1f0c697ebf0fe2",
        "68a21073aa6a52a85d2cbc0726b645f997c9e2381aea42b40ef3399135fa01a4",
        "ep86d117d2cd4e10786b048b62dcf05468254dce38536cbad8c4bb2b36cb5371a8f38037e9",
    ];
}
