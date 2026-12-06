//! How a network's own address prefix behaves. One test, in its own process:
//! the prefix in use is process-wide.

use eonproof::networks;
use eonproof::spec::ChainSpec;
use eonproof::wallet::Wallet;
use eonproof_core::params::ChainParams;
use eonproof_core::sig::{Address, Scheme};

#[test]
fn a_test_network_writes_addresses_its_own_way_and_files_stay_the_same() {
    let dir = std::env::temp_dir().join(format!("eonproof-network-names-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("w.wallet.json");
    let wallet = Wallet::generate(Scheme::MlDsa65).unwrap();
    wallet.save_new(&path, "a long password", eonproof::wallet::MIN_KDF_ITERATIONS).unwrap();
    let mainnet_form = wallet.address.to_string();
    assert!(mainnet_form.starts_with("ep"));

    // A chain file written before prefixes existed means `ep`.
    let old = serde_json::to_value(ChainSpec::from_params("old", &ChainParams::dev(1_800_000_000))).unwrap();
    let mut without = old.clone();
    without.as_object_mut().unwrap().remove("address_prefix");
    assert_eq!(serde_json::from_value::<ChainSpec>(without).unwrap().address_prefix, "ep");
    let mut bad = old;
    bad["address_prefix"] = "T3".into();
    assert!(serde_json::from_value::<ChainSpec>(bad).unwrap().to_params().is_err());

    networks::by_name("testnet").unwrap().spec().announce().unwrap();
    assert_eq!(networks::current_name(), "eonproof-testnet");
    let testnet_form = wallet.address.to_string();
    assert!(testnet_form.starts_with("tep"));
    assert_eq!(&testnet_form[3..], &mainnet_form[2..], "only the prefix differs");
    assert_eq!(Address::parse(&testnet_form).unwrap(), wallet.address);
    // The mainnet form is refused here, and said to be another network's rather than a typo.
    assert!(Address::parse(&mainnet_form).unwrap_err().to_string().contains("different Eonproof network"));

    // The file made before the switch still opens, and still holds the stored form.
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains(&mainnet_form) && !text.contains(&testnet_form));
    assert_eq!(Wallet::load(&path, "a long password").unwrap().address, wallet.address);
    assert_eq!(Wallet::info(&path).unwrap().address, wallet.address);
    // And one made after it is written the same way.
    let second = dir.join("second.wallet.json");
    wallet.save_new(&second, "a long password", eonproof::wallet::MIN_KDF_ITERATIONS).unwrap();
    assert!(std::fs::read_to_string(&second).unwrap().contains(&mainnet_form));
    let _ = std::fs::remove_dir_all(&dir);
}
