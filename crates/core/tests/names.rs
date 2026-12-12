//! Names: registering one in two steps, keeping it, handing it on, and losing it.

use eonproof_core::block::Block;
use eonproof_core::chain::{Added, Chain};
use eonproof_core::codec::{Reader, Writer};
use eonproof_core::hash::{Hash32, tagged};
use eonproof_core::mempool::Mempool;
use eonproof_core::miner::build_template;
use eonproof_core::names::{COMMIT_MIN_AGE, NameAction, commit_max_age, commitment, grace, max_ahead, name_key, names_account, price, year};
use eonproof_core::params::{AccountCharge, COIN, ChainParams};
use eonproof_core::sig::{Address, Scheme, SecretKey};
use eonproof_core::state::{Account, NameProof, State, TxError, apply_tx};
use eonproof_core::tx::{Tx, TxAction, TxBody};

const T0: u64 = 1_800_000_000;
const FEE: u64 = 100_000;
const SALT: [u8; 32] = [7; 32];

fn addr(n: u32) -> Address {
    Address(tagged("test-addr", &[&n.to_be_bytes()]).0)
}

fn params() -> ChainParams {
    let mut p = ChainParams::dev(T0);
    p.initial_difficulty = 16;
    p.min_difficulty = 1;
    p
}

struct Who {
    key: SecretKey,
    addr: Address,
}

fn who() -> Who {
    let key = SecretKey::generate(Scheme::MlDsa65).unwrap();
    let addr = key.public_key().unwrap().address();
    Who { key, addr }
}

fn funded(people: &[&Who]) -> State {
    let mut s = State::new();
    for p in people {
        s.set(p.addr, Account { balance: 1_000 * COIN, nonce: 0, key: None });
    }
    s
}

fn tx(p: &ChainParams, s: &State, w: &Who, action: NameAction) -> Tx {
    let nonce = s.account(&w.addr).nonce;
    let body = TxBody { chain_id: p.chain_id, from: w.addr, nonce, fee: FEE, valid_until: None, action: TxAction::Name(action) };
    Tx::sign(body, &w.key, nonce == 0).unwrap()
}

fn act(p: &ChainParams, s: &mut State, w: &Who, action: NameAction, height: u64) -> Result<u64, TxError> {
    let tx = tx(p, s, w, action);
    apply_tx(s, &tx, p, height)
}

fn commit(name: &str, w: &Who) -> NameAction {
    NameAction::Commit { commitment: commitment(name, &w.addr, &SALT) }
}

fn register(name: &str) -> NameAction {
    NameAction::Register { name: name.into(), salt: SALT }
}

/// Commits at `height` and registers as soon as it may; returns the height it registered at.
fn take(p: &ChainParams, s: &mut State, w: &Who, name: &str, height: u64) -> u64 {
    act(p, s, w, commit(name, w), height).unwrap();
    act(p, s, w, register(name), height + COMMIT_MIN_AGE).unwrap();
    height + COMMIT_MIN_AGE
}

#[test]
fn a_name_is_registered_in_two_steps_and_its_price_is_set_aside() {
    let (p, a) = (params(), who());
    let mut s = funded(&[&a]);
    let supply = s.total_supply();

    // Without a commitment, or before it is buried deep enough, nothing is registered.
    assert_eq!(act(&p, &mut s, &a, register("glibx"), 10), Err(TxError::NoCommitment));
    act(&p, &mut s, &a, commit("glibx", &a), 10).unwrap();
    assert_eq!(act(&p, &mut s, &a, commit("glibx", &a), 11), Err(TxError::AlreadyCommitted));
    assert_eq!(act(&p, &mut s, &a, register("glibx"), 10 + COMMIT_MIN_AGE - 1), Err(TxError::CommitmentTooNew { wait: 1 }));
    assert!(s.name("glibx").is_none());

    let before = s.account(&a.addr).balance;
    let at = 10 + COMMIT_MIN_AGE;
    assert_eq!(act(&p, &mut s, &a, register("glibx"), at), Ok(FEE));
    let record = s.name("glibx").unwrap();
    assert_eq!((record.owner, record.expires, record.name.as_str()), (a.addr, at + year(&p), "glibx"));
    assert_eq!(s.names().len(), 1);

    // The sender paid the fee and the price; the price went where nobody can spend it.
    let cost = price(&p, "glibx", at);
    assert_eq!(cost, p.subsidy(at) / 10);
    assert_eq!(s.account(&a.addr).balance, before - FEE - cost);
    assert_eq!(s.paid_for_names(), cost);
    // Only the fees left the accounts (two commitments' worth and the registration's).
    assert_eq!(s.total_supply() + u128::from(2 * FEE), supply);

    // The commitment is used up: the same one registers nothing again.
    assert_eq!(act(&p, &mut s, &a, register("glibx"), at + 1), Err(TxError::NoCommitment));
}

#[test]
fn seeing_the_registration_does_not_let_anyone_take_the_name_first() {
    let (p, a, thief) = (params(), who(), who());
    let mut s = funded(&[&a, &thief]);
    act(&p, &mut s, &a, commit("glibx", &a), 10).unwrap();
    // The thief sees the name and the secret in the registration, and uses them:
    // the commitment was for the other address, so there is none for this one.
    assert_eq!(act(&p, &mut s, &thief, register("glibx"), 13), Err(TxError::NoCommitment));
    // Committing now means waiting, and by then the name is taken.
    act(&p, &mut s, &thief, commit("glibx", &thief), 13).unwrap();
    act(&p, &mut s, &a, register("glibx"), 13).unwrap();
    assert_eq!(act(&p, &mut s, &thief, register("glibx"), 13 + COMMIT_MIN_AGE), Err(TxError::NameTaken));
    assert_eq!(s.name("glibx").unwrap().owner, a.addr);
}

#[test]
fn a_commitment_is_good_for_a_day_and_no_longer() {
    let (p, a) = (params(), who());
    let mut s = funded(&[&a]);
    act(&p, &mut s, &a, commit("glibx", &a), 10).unwrap();
    let last = 10 + commit_max_age(&p);
    assert_eq!(act(&p, &mut s, &a, register("glibx"), last + 1), Err(TxError::NoCommitment));
    // A stale one can be made again, and then it works.
    act(&p, &mut s, &a, commit("glibx", &a), last + 1).unwrap();
    act(&p, &mut s, &a, register("glibx"), last + 1 + COMMIT_MIN_AGE).unwrap();
}

#[test]
fn shorter_names_cost_more_and_must_be_affordable() {
    let (p, a, poor) = (params(), who(), who());
    let mut s = funded(&[&a]);
    for (name, times_tenth) in [("eon", 100), ("glib", 10), ("glibx", 1)] {
        let before = s.paid_for_names();
        let at = take(&p, &mut s, &a, name, 10);
        assert_eq!(s.paid_for_names() - before, p.subsidy(at) / 10 * times_tenth, "{name}");
    }
    // Enough for the fees but not the price: nothing changes.
    s.set(poor.addr, Account { balance: 3 * FEE, nonce: 0, key: None });
    act(&p, &mut s, &poor, commit("abc", &poor), 20).unwrap();
    let root = s.root_hash();
    assert!(matches!(act(&p, &mut s, &poor, register("abc"), 23), Err(TxError::InsufficientFunds { .. })));
    assert_eq!(s.root_hash(), root);
    assert!(s.name("abc").is_none());
}

#[test]
fn a_name_is_kept_by_renewing_and_lost_after_the_grace_period() {
    let (p, a, b) = (params(), who(), who());
    let mut s = funded(&[&a, &b]);
    let at = take(&p, &mut s, &a, "glibx", 10);
    let expires = at + year(&p);

    // While it is held, and for the grace period after, nobody else can register it.
    act(&p, &mut s, &b, commit("glibx", &b), expires + grace(&p) - COMMIT_MIN_AGE).unwrap();
    assert_eq!(act(&p, &mut s, &b, register("glibx"), expires + grace(&p)), Err(TxError::NameTaken));

    // Anyone may pay to renew; the owner stays the same, and the year is added to the old end, not to today.
    let paid = s.paid_for_names();
    act(&p, &mut s, &b, NameAction::Renew { name: "glibx".into() }, expires + grace(&p)).unwrap();
    let record = s.name("glibx").unwrap();
    assert_eq!((record.owner, record.expires), (a.addr, expires + year(&p)));
    assert_eq!(s.paid_for_names() - paid, price(&p, "glibx", expires + grace(&p)));

    // Left alone past the new end and its grace period, it is anyone's.
    let free = record.expires + grace(&p) + 1;
    assert_eq!(act(&p, &mut s, &a, NameAction::Renew { name: "glibx".into() }, free), Err(TxError::NameNotRegistered));
    act(&p, &mut s, &b, commit("glibx", &b), free).unwrap();
    act(&p, &mut s, &b, register("glibx"), free + COMMIT_MIN_AGE).unwrap();
    assert_eq!(s.name("glibx").unwrap().owner, b.addr);
    assert_eq!(s.names().len(), 1);
    // A name nobody ever had cannot be renewed.
    assert_eq!(act(&p, &mut s, &a, NameAction::Renew { name: "never".into() }, free), Err(TxError::NameNotRegistered));
}

#[test]
fn a_name_can_be_paid_for_five_years_ahead_and_no_further() {
    let (p, a) = (params(), who());
    let mut s = funded(&[&a]);
    let at = take(&p, &mut s, &a, "glibx", 10);
    let renew = NameAction::Renew { name: "glibx".into() };
    for _ in 0..4 {
        act(&p, &mut s, &a, renew.clone(), at).unwrap();
    }
    assert_eq!(s.name("glibx").unwrap().expires - at, max_ahead(&p));
    assert_eq!(act(&p, &mut s, &a, renew, at), Err(TxError::NameTooFarAhead));
}

#[test]
fn only_the_owner_hands_a_name_on_and_only_while_it_is_theirs() {
    let (p, a, b) = (params(), who(), who());
    let mut s = funded(&[&a, &b]);
    let at = take(&p, &mut s, &a, "glibx", 10);
    let to_b = NameAction::Transfer { name: "glibx".into(), to: b.addr };
    assert_eq!(act(&p, &mut s, &b, to_b.clone(), at + 1), Err(TxError::NotNameOwner));
    assert_eq!(act(&p, &mut s, &a, NameAction::Transfer { name: "other".into(), to: b.addr }, at + 1), Err(TxError::NameNotRegistered));

    let paid = s.paid_for_names();
    act(&p, &mut s, &a, to_b.clone(), at + 1).unwrap();
    let record = s.name("glibx").unwrap();
    assert_eq!((record.owner, record.expires), (b.addr, at + year(&p)));
    assert_eq!(s.paid_for_names(), paid, "handing a name on costs the fee alone");
    assert_eq!(act(&p, &mut s, &a, to_b, at + 2), Err(TxError::NotNameOwner));

    // Once its time has run out it is not the owner's to give, though it can still be renewed.
    let back = NameAction::Transfer { name: "glibx".into(), to: a.addr };
    assert_eq!(act(&p, &mut s, &b, back.clone(), record.expires + 1), Err(TxError::NameNotRegistered));
    act(&p, &mut s, &b, back, record.expires).unwrap();
}

#[test]
fn names_wait_for_the_height_the_network_names() {
    let (mut p, a) = (params(), who());
    let mut s = funded(&[&a]);
    p.names_height = None;
    assert_eq!(act(&p, &mut s, &a, commit("glibx", &a), 1_000_000), Err(TxError::NotYetAllowed));
    p.names_height = Some(500);
    assert_eq!(act(&p, &mut s, &a, commit("glibx", &a), 499), Err(TxError::NotYetAllowed));
    act(&p, &mut s, &a, commit("glibx", &a), 500).unwrap();
    // Like the other upgrade heights, it is not part of the network's identity.
    let mut other = p.clone();
    other.names_height = Some(9);
    assert_eq!(other.digest(), p.digest());
    // The standard network has none until one is announced.
    assert_eq!(ChainParams::standard(T0).names_height, None);
}

#[test]
fn a_name_that_cannot_be_registered_is_refused_however_it_is_built() {
    let (p, a) = (params(), who());
    let mut s = funded(&[&a]);
    for bad in ["Glibx", "ab", "a--b", "-abc", "glíbx"] {
        // Built directly, it is refused by the rules.
        let action = NameAction::Register { name: bad.into(), salt: SALT };
        act(&p, &mut s, &a, NameAction::Commit { commitment: commitment(bad, &a.addr, &SALT) }, 10).unwrap();
        assert_eq!(act(&p, &mut s, &a, action.clone(), 13), Err(TxError::BadName), "{bad}");
        // Sent over the network, it does not even decode.
        let bytes = tx(&p, &s, &a, action).encode();
        assert!(Tx::decode(&bytes).is_err(), "{bad}");
    }
}

#[test]
fn name_transactions_round_trip_and_carry_no_second_signature() {
    let (p, a) = (params(), who());
    let mut s = funded(&[&a]);
    let actions =
        [commit("glibx", &a), register("glibx"), NameAction::Renew { name: "glibx".into() }, NameAction::Transfer { name: "glibx".into(), to: addr(3) }];
    for action in actions {
        let tx = tx(&p, &s, &a, action);
        let bytes = tx.encode();
        assert_eq!(Tx::decode(&bytes).unwrap(), tx);
        assert_eq!(tx.strip().for_display().body, tx.body);
    }
    let mut forged = tx(&p, &s, &a, commit("glibx", &a));
    forged.rotation_proof = vec![1, 2, 3];
    assert_eq!(apply_tx(&mut s, &forged, &p, 10), Err(TxError::UnexpectedRotationProof));
}

/// What a wallet that has only block headers does: the state root proves the
/// names account, whose leaf gives the root of the names, which proves the name.
fn proven(s: &State, name: &str) -> Option<(Address, u64)> {
    let account = s.prove(&names_account()).verify(&s.root_hash(), &names_account()).unwrap();
    let Some(names_root) = account.key_digest else {
        return None;
    };
    assert_eq!(names_root, s.names_root());
    // Through its encoding, as it would travel.
    let mut w = Writer::new();
    s.prove_name(name).encode(&mut w);
    let bytes = w.finish();
    let mut r = Reader::new(&bytes);
    let proof = NameProof::decode(&mut r).unwrap();
    r.finish().unwrap();
    match proof.verify(&names_root, &name_key(name)).unwrap() {
        Some(eonproof_core::names::NameEntry::Name { owner, expires, name: n }) => {
            assert_eq!(n, name);
            Some((owner, expires))
        }
        _ => None,
    }
}

#[test]
fn the_state_root_commits_to_every_name_and_a_proof_shows_one() {
    let (p, a, b) = (params(), who(), who());
    let mut s = funded(&[&a, &b]);
    assert_eq!(proven(&s, "glibx"), None);
    let plain = s.root_hash();
    act(&p, &mut s, &a, commit("glibx", &a), 10).unwrap();
    let committed = s.root_hash();
    assert_ne!(committed, plain);
    assert_eq!(proven(&s, "glibx"), None, "a commitment is not a name");

    let at = take(&p, &mut s, &b, "eon-proof", 10);
    act(&p, &mut s, &a, register("glibx"), at).unwrap();
    assert_eq!(proven(&s, "glibx"), Some((a.addr, at + year(&p))));
    assert_eq!(proven(&s, "eon-proof"), Some((b.addr, at + year(&p))));
    assert_eq!(proven(&s, "nobody"), None);

    // Every change to a name changes the state root.
    let mut roots = vec![plain, committed, s.root_hash()];
    act(&p, &mut s, &a, NameAction::Renew { name: "glibx".into() }, at).unwrap();
    roots.push(s.root_hash());
    act(&p, &mut s, &a, NameAction::Transfer { name: "glibx".into(), to: b.addr }, at).unwrap();
    roots.push(s.root_hash());
    assert_eq!(proven(&s, "glibx"), Some((b.addr, at + 2 * year(&p))));
    for (i, root) in roots.iter().enumerate() {
        assert!(!roots[..i].contains(root));
    }

    // A proof for one name says nothing about another, and a changed one fails.
    let names_root = s.names_root();
    let proof = s.prove_name("glibx");
    assert!(proof.verify(&names_root, &name_key("eon-proof")).is_err() || proof.verify(&names_root, &name_key("eon-proof")).unwrap().is_none());
    let mut wrong = proof.clone();
    if let Some((_, eonproof_core::names::NameEntry::Name { owner, .. })) = &mut wrong.leaf {
        *owner = a.addr;
    }
    assert!(wrong.verify(&names_root, &name_key("glibx")).is_err());
    assert!(proof.verify(&Hash32([0; 32]), &name_key("glibx")).is_err());

    // Coins sent to the names account are stuck there, and its leaf still commits to the names.
    let pay = Tx::transfer(p.chain_id, &a.key, a.addr, s.account(&a.addr).nonce, FEE, names_account(), COIN, false).unwrap();
    let held = s.paid_for_names();
    apply_tx(&mut s, &pay, &p, at).unwrap();
    assert_eq!(s.paid_for_names(), held + COIN);
    assert_eq!(proven(&s, "glibx"), Some((b.addr, at + 2 * year(&p))));
}

// ------------------------------------------------------------- in real blocks

fn mine(chain: &mut Chain, txs: Vec<Tx>) -> Block {
    let mut pool = Mempool::new(chain.params().clone(), 8 << 20);
    for tx in txs {
        pool.add_at_tip(tx, chain).unwrap();
    }
    let p = chain.params().clone();
    let mut block = build_template(chain, &pool, addr(1), p.genesis_time + (chain.height() + 1) * p.block_time);
    assert!(block.header.grind(50_000_000));
    assert!(matches!(chain.add_block(&block, block.header.timestamp).unwrap(), Added::NewTip { .. }));
    block
}

#[test]
fn names_are_registered_in_blocks_and_survive_a_rebuild_of_the_chain() {
    let a = who();
    let mut p = params();
    p.alloc = vec![(a.addr, 1_000 * COIN)];
    p.names_height = Some(3);
    let mut chain = Chain::new(p.clone()).unwrap();
    let mut blocks = Vec::new();

    // Before the height, the waiting pool does not take it and no block may hold it.
    let early = tx(&p, chain.tip_state(), &a, commit("glibx", &a));
    assert!(Mempool::new(p.clone(), 8 << 20).add_at_tip(early, &chain).is_err());
    blocks.push(mine(&mut chain, vec![]));
    blocks.push(mine(&mut chain, vec![]));

    let c = tx(&p, chain.tip_state(), &a, commit("glibx", &a));
    blocks.push(mine(&mut chain, vec![c]));
    // Too soon for the waiting pool as well.
    let r = tx(&p, chain.tip_state(), &a, register("glibx"));
    assert!(Mempool::new(p.clone(), 8 << 20).add_at_tip(r.clone(), &chain).is_err());
    for _ in 1..COMMIT_MIN_AGE {
        blocks.push(mine(&mut chain, vec![]));
    }
    blocks.push(mine(&mut chain, vec![r]));

    let record = chain.tip_state().name("glibx").unwrap();
    assert_eq!((record.owner, record.expires), (a.addr, chain.height() + year(&p)));
    assert_eq!(proven(chain.tip_state(), "glibx"), Some((a.addr, record.expires)));
    // Nothing was created or lost: the price sits in the names account.
    let issued = u128::from(chain.height()) * u128::from(p.initial_subsidy);
    assert_eq!(chain.tip_state().total_supply(), u128::from(1_000 * COIN) + issued);
    assert_eq!(chain.tip_state().paid_for_names(), price(&p, "glibx", chain.height()));

    // Another node, given the same blocks, arrives at the same names and the same root.
    let mut other = Chain::new(p).unwrap();
    for block in &blocks {
        other.add_block(block, block.header.timestamp).unwrap();
    }
    assert_eq!(other.tip_state().root_hash(), chain.tip_state().root_hash());
    assert_eq!(other.tip_state().name("glibx"), chain.tip_state().name("glibx"));
}

/// A reservation nobody uses stays in the names tree for ever. Once opening
/// an account is charged for, a reservation pays the same, so the tree cannot
/// be filled for the price of a fee; a name that is registered costs no more.
#[test]
fn a_reservation_pays_a_deposit_that_comes_off_the_price() {
    let (mut p, a) = (params(), who());
    p.account_charge = Some(AccountCharge { height: 100, amount: COIN / 100 });
    let mut s = funded(&[&a]);
    let start = s.account(&a.addr).balance;
    let price = price(&p, "glibx", 50);

    // Before the charge starts a reservation costs its fee, and a name its price.
    take(&p, &mut s, &a, "early", 50);
    assert_eq!(start - s.account(&a.addr).balance, 2 * FEE + price);

    // From then on a reservation pays the deposit, used or not.
    let before = s.account(&a.addr).balance;
    let held = s.paid_for_names();
    act(&p, &mut s, &a, commit("never", &a), 100).unwrap();
    assert_eq!(before - s.account(&a.addr).balance, FEE + COIN / 100);
    assert_eq!(s.paid_for_names() - held, COIN / 100);

    // A name registered from a paid reservation costs its price in all.
    let before = s.account(&a.addr).balance;
    take(&p, &mut s, &a, "glibx", 200);
    assert_eq!(before - s.account(&a.addr).balance, 2 * FEE + price);

    // One reserved just before the charge and registered after paid nothing to reserve, and owes the whole price.
    let before = s.account(&a.addr).balance;
    act(&p, &mut s, &a, commit("across", &a), 99).unwrap();
    act(&p, &mut s, &a, register("across"), 99 + COMMIT_MIN_AGE).unwrap();
    assert_eq!(before - s.account(&a.addr).balance, 2 * FEE + price);

    // Someone who cannot pay the deposit reserves nothing.
    let poor = who();
    let mut account = s.account(&poor.addr);
    account.balance = FEE + COIN / 100 - 1;
    s.set(poor.addr, account);
    assert!(matches!(act(&p, &mut s, &poor, commit("cheap", &poor), 300), Err(TxError::InsufficientFunds { .. })));
}
