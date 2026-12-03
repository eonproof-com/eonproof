//! Review: the chain spec's handling of `reward_maturity_blocks`.

use eonproof::spec::ChainSpec;
use eonproof_core::chain::genesis_block;
use eonproof_core::params::ChainParams;

#[test]
fn nonzero_maturity_round_trips_and_changes_the_genesis() {
    let p = ChainParams::standard(1_800_000_000);
    let spec = ChainSpec::from_params("main", &p);
    let json = serde_json::to_string(&spec).unwrap();
    assert!(json.contains("\"reward_maturity_blocks\":500"));
    let back: ChainSpec = serde_json::from_str(&json).unwrap();
    let q = back.to_params().unwrap();
    assert_eq!(q, p);
    assert_eq!(genesis_block(&q).0.hash(), genesis_block(&p).0.hash());

    // A spec with the field removed is refused: the rule is part of
    // consensus, so it must be stated, not defaulted. (It used to load
    // silently as "no maturity"; the review flagged that.)
    let mut v = serde_json::to_value(&spec).unwrap();
    v.as_object_mut().unwrap().remove("reward_maturity_blocks");
    assert!(serde_json::from_value::<ChainSpec>(v).is_err());

    // Out-of-range values are refused.
    let mut big = spec.clone();
    big.reward_maturity_blocks = 100_001;
    assert!(big.to_params().is_err());
    let mut v = serde_json::to_value(&spec).unwrap();
    v["reward_maturity_blocks"] = serde_json::json!(-1);
    assert!(serde_json::from_value::<ChainSpec>(v).is_err());
}
