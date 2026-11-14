//! A node skips the ed25519 check of transactions it already verified on admission (same bytes);
//! every other transaction of a proposed block is verified, so a forged signature cannot pass.
//! Certificates are kept only where needed, and a node still syncs and restarts from that.

use std::io::Write;

use btcf_node::chain::{Chain, Snapshot, Storage, CHECKPOINT, SNAPSHOT_EVERY};
use btcf_node::consensus::App;
use btcf_node::types::{Block, BlockHeader, Certificate, Identity, Precommit, Vote, VoteKind};
use btcf_runtime::instruction as ix;
use btcf_runtime::{BlockContext, Genesis, GenesisParams, Hash, Keypair, Pubkey, Signature, Signer, Transaction};

const T: i64 = 1_800_000_000;

fn genesis(keys: &[Keypair]) -> Genesis {
    Genesis {
        genesis_ts: T - 5,
        params: GenesisParams { min_deposit_sats: 1_000, ..Default::default() },
        validators: keys.iter().map(|k| k.pubkey()).collect(),
        fee_per_signature: 1_000,
        pq_keys: Vec::new(),
        bitcoin_keys: Vec::new(),
    }
}

/// The block a proposer would announce for `txs`: its state hash is the one obtained by executing
/// them without checking their signatures.
fn block_for(chain: &Chain, producer: Pubkey, txs: Vec<Transaction>) -> Block {
    let ctx = BlockContext { slot: 1, timestamp: T, producer };
    let mut rt = chain.runtime().clone();
    rt.begin_block(&ctx);
    for tx in &txs {
        rt.process_verified(&ctx, tx).unwrap();
    }
    let header = BlockHeader { height: 1, parent: chain.tip_hash(), timestamp: T, producer, tx_root: Block::tx_root(&txs), state_hash: rt.state_hash() };
    Block { header, txs }
}

#[test]
fn a_block_with_a_forged_signature_is_refused_even_when_its_state_hash_matches() {
    let keys: Vec<Keypair> = (0..4).map(|i| Keypair::new_from_array([60 + i as u8; 32])).collect();
    let g = genesis(&keys);
    let me = keys[3].pubkey();
    let alice = Keypair::new_from_array([7; 32]).pubkey();
    let fresh = || Chain::new(g.clone(), me, Box::new(|| T)).unwrap();
    let chain = fresh();

    let quorum: Vec<&Keypair> = keys.iter().take(3).collect();
    let by: Vec<Pubkey> = quorum.iter().map(|k| k.pubkey()).collect();
    let tx = Transaction::new_signed_with_payer(&[ix::deposit(&alice, [1; 32], 0, 50_000, &by)], Some(&by[0]), &quorum, chain.runtime().latest_blockhash());
    let mut forged = tx.clone();
    let mut sig = forged.signatures[1].as_ref().to_vec();
    sig[10] ^= 1;
    forged.signatures[1] = Signature::try_from(sig.as_slice()).unwrap();
    assert!(forged.verify().is_err());

    let honest = block_for(&chain, keys[0].pubkey(), vec![tx.clone()]);
    let bad = block_for(&chain, keys[0].pubkey(), vec![forged.clone()]);
    assert!(fresh().validate(1, &honest), "a node that never saw the transaction verifies it and accepts the block");
    assert!(!fresh().validate(1, &bad), "the forged signature is caught although everything else matches");

    // A node that admitted the genuine transaction skips its check, but not for different bytes.
    let mut seen = fresh();
    seen.submit(tx, true).unwrap();
    assert!(seen.validate(1, &honest));
    let mut seen = fresh();
    seen.submit(Transaction::new_signed_with_payer(&[ix::deposit(&alice, [1; 32], 0, 50_000, &by)], Some(&by[0]), &quorum, chain.runtime().latest_blockhash()), true).unwrap();
    assert!(!seen.validate(1, &bad));
}

/// The precommits of the first three of `keys` (a quorum of four) for `block`.
fn certify(chain_id: Hash, keys: &[Keypair], block: &Block) -> Certificate {
    let votes = keys
        .iter()
        .take(3)
        .map(|k| {
            let v = Vote::new(&Identity::from(k.insecure_clone()), chain_id, VoteKind::Precommit, block.header.height, 0, Some(block.hash()));
            Precommit { validator: v.validator, signature: v.signature, pq_signature: v.pq_signature }
        })
        .collect();
    Certificate { height: block.header.height, round: 0, block: block.hash(), votes }
}

/// Finalizes `n` empty blocks; returns them with their certificates.
fn finalize(chain: &mut Chain, keys: &[Keypair], n: u64) -> Vec<(Block, Certificate)> {
    (0..n)
        .map(|_| {
            let block = chain.build(chain.height() + 1);
            let cert = certify(chain.chain_id(), keys, &block);
            chain.apply_finalized(block.clone(), cert.clone()).unwrap();
            (block, cert)
        })
        .collect()
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("btcf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn only_checkpoints_and_the_tip_keep_a_certificate_yet_a_node_restarts_and_a_peer_syncs() {
    let keys: Vec<Keypair> = (0..4).map(|i| Keypair::new_from_array([60 + i as u8; 32])).collect();
    let g = genesis(&keys);
    let dir = temp_dir("certs");
    let open = || Chain::open(g.clone(), keys[0].pubkey(), Box::new(|| T), &dir).unwrap();
    let mut a = open();
    finalize(&mut a, &keys, 70);
    for h in 1..=70 {
        assert_eq!(a.block(h).unwrap().1.is_some(), h % CHECKPOINT == 0 || h == 70, "height {h}");
    }
    // 70 headers and two certificates, instead of 70 certificates.
    let size = std::fs::metadata(Chain::log_path(&dir)).unwrap().len();
    let cert = bincode::serialized_size(&a.block(CHECKPOINT).unwrap().1).unwrap();
    eprintln!("block log: {size} bytes for 70 empty blocks, of which 2 certificates of {cert} bytes");
    assert!(size < 70 * 200 + 2 * 400, "{size} bytes");

    let (tip, state) = (a.tip_hash(), a.runtime().state_hash());
    drop(a);
    let a = open();
    assert_eq!((a.height(), a.tip_hash(), a.runtime().state_hash()), (70, tip, state));
    assert!(a.block(70).unwrap().1.is_some(), "the last block's certificate survives a restart");
    assert!(a.block(69).unwrap().1.is_none());

    // A peer catching up as the node serves it: it advances at each certified block.
    let served = |h: u64| a.block(h).unwrap();
    let mut b = Chain::new(g.clone(), keys[1].pubkey(), Box::new(|| T)).unwrap();
    for h in 1..=70 {
        let (block, cert) = served(h);
        assert_eq!(b.apply_synced(block, cert).unwrap(), h % CHECKPOINT == 0 || h == 70, "height {h}");
    }
    assert_eq!((b.height(), b.runtime().state_hash()), (70, state));

    // A checkpoint stripped of its certificate is refused.
    let mut c = Chain::new(g.clone(), keys[1].pubkey(), Box::new(|| T)).unwrap();
    for h in 1..CHECKPOINT {
        assert!(!c.apply_synced(served(h).0, None).unwrap());
    }
    assert!(c.apply_synced(served(CHECKPOINT).0, None).is_err());
    assert_eq!(c.height(), 0);

    // A forged block waiting for a descendant is replaced by the real one, which then finalizes;
    // a certificate of another block certifies nothing.
    let mut d = Chain::new(g.clone(), keys[1].pubkey(), Box::new(|| T)).unwrap();
    let mut forged = served(1).0;
    forged.header.timestamp += 1;
    assert!(!d.apply_synced(forged.clone(), None).unwrap());
    assert!(d.apply_synced(forged, served(CHECKPOINT).1).is_err());
    for h in 1..CHECKPOINT {
        assert!(!d.apply_synced(served(h).0, None).unwrap());
    }
    assert!(d.apply_synced(served(CHECKPOINT).0, served(2 * CHECKPOINT).1).is_err());
    assert_eq!(d.height(), 0);
    for h in 1..=CHECKPOINT {
        let (block, cert) = served(h);
        d.apply_synced(block, cert).unwrap();
    }
    assert_eq!(d.height(), CHECKPOINT);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_v0_2_log_with_a_certificate_per_block_is_migrated() {
    let keys: Vec<Keypair> = (0..4).map(|i| Keypair::new_from_array([60 + i as u8; 32])).collect();
    let g = genesis(&keys);
    let mut mem = Chain::new(g.clone(), keys[0].pubkey(), Box::new(|| T)).unwrap();
    let blocks = finalize(&mut mem, &keys, 40);
    let dir = temp_dir("migrate");
    std::fs::create_dir_all(&dir).unwrap();
    let mut old = std::fs::File::create(dir.join("blocks.log")).unwrap();
    for record in &blocks {
        let bytes = bincode::serialize(record).unwrap();
        old.write_all(&(bytes.len() as u32).to_le_bytes()).unwrap();
        old.write_all(&bytes).unwrap();
    }
    drop(old);

    let chain = Chain::open(g.clone(), keys[0].pubkey(), Box::new(|| T), &dir).unwrap();
    assert_eq!((chain.height(), chain.runtime().state_hash()), (40, mem.runtime().state_hash()));
    assert!(!dir.join("blocks.log").exists());
    assert!(chain.block(CHECKPOINT).unwrap().1.is_some() && chain.block(39).unwrap().1.is_none());
    drop(chain);
    let chain = Chain::open(g.clone(), keys[0].pubkey(), Box::new(|| T), &dir).unwrap();
    assert_eq!((chain.height(), chain.tip_hash()), (40, mem.tip_hash()));
    assert!(chain.block(40).unwrap().1.is_some());
    drop(chain);

    // A record cut short by a crash is dropped on open.
    let log = Chain::log_path(&dir);
    let len = std::fs::metadata(&log).unwrap().len();
    std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(&[200, 0, 0, 0, 1, 2, 3]).unwrap();
    let chain = Chain::open(g, keys[0].pubkey(), Box::new(|| T), &dir).unwrap();
    assert_eq!((chain.height(), std::fs::metadata(&log).unwrap().len()), (40, len));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_node_restarts_from_its_snapshot_a_fresh_one_starts_from_a_trusted_snapshot_and_old_blocks_can_go() {
    let keys: Vec<Keypair> = (0..4).map(|i| Keypair::new_from_array([60 + i as u8; 32])).collect();
    let g = genesis(&keys);
    let dir = temp_dir("snapshots");
    let open = |storage: Storage| Chain::open_with(g.clone(), keys[0].pubkey(), Box::new(|| T), &dir, storage).unwrap();
    let mut a = open(Storage::default());
    let quorum: Vec<&Keypair> = keys.iter().take(3).collect();
    let by: Vec<Pubkey> = quorum.iter().map(|k| k.pubkey()).collect();
    let alice = Keypair::new_from_array([7; 32]).pubkey();
    let tx = Transaction::new_signed_with_payer(&[ix::deposit(&alice, [1; 32], 0, 50_000, &by)], Some(&by[0]), &quorum, a.runtime().latest_blockhash());
    let sig = a.submit(tx.clone(), true).unwrap();
    let n = SNAPSHOT_EVERY + 6;
    let blocks = finalize(&mut a, &keys, n);
    assert_eq!(a.runtime().account(&alice).btcf, 50_000);
    // The blocks up to the snapshot left memory but are still served, from the log.
    assert_eq!((a.height(), a.base()), (n, SNAPSHOT_EVERY));
    assert_eq!(a.block(1).unwrap().0, blocks[0].0);
    assert_eq!(a.transaction(a.tx(&sig).unwrap()), Some(tx.clone()));
    let (tip, state) = (a.tip_hash(), a.runtime().state_hash());
    drop(a);

    // Restart: the state comes from the snapshot, only the six blocks after it are replayed.
    let a = open(Storage::default());
    assert_eq!((a.height(), a.base(), a.tip_hash(), a.runtime().state_hash()), (n, SNAPSHOT_EVERY, tip, state));
    assert_eq!(a.block(3).unwrap().0, blocks[2].0);
    assert!(a.tx(&sig).is_none(), "transactions before the snapshot are not indexed by this run");
    drop(a);
    // Archive mode replays everything and indexes every transaction.
    let full = open(Storage { snapshots: false, ..Storage::default() });
    assert_eq!((full.height(), full.runtime().state_hash()), (n, state));
    assert!(full.tx(&sig).is_some());

    // A fresh node starts from the snapshot of a block it trusts, then syncs the rest as usual.
    let bytes = full.snapshot_bytes(SNAPSHOT_EVERY).unwrap();
    let trusted = blocks[SNAPSHOT_EVERY as usize - 1].0.hash();
    let fresh = || Chain::new(g.clone(), keys[1].pubkey(), Box::new(|| T)).unwrap();
    let mut b = fresh();
    assert!(b.install_snapshot(&bytes, blocks[0].0.hash()).is_err(), "not the trusted block");
    let mut corrupt = bytes.clone();
    corrupt[200] ^= 1;
    assert!(b.install_snapshot(&corrupt, trusted).is_err(), "checksum");
    // A well-formed snapshot whose state is not the one the block commits to.
    let mut forged = Snapshot::decode(&bytes).unwrap();
    forged.header = blocks[SNAPSHOT_EVERY as usize - 2].0.header.clone();
    let forged_hash = blocks[SNAPSHOT_EVERY as usize - 2].0.hash();
    assert!(b.install_snapshot(&forged.encode(), forged_hash).is_err(), "state hash mismatch");
    assert_eq!(b.height(), 0);
    b.install_snapshot(&bytes, trusted).unwrap();
    assert_eq!(b.height(), SNAPSHOT_EVERY);

    // An old-blockhash transaction already sitting in a fresh node's mempool is pruned once a snapshot lands.
    let mut c = fresh();
    let stale_sig = c.admit(tx.clone(), false, false).unwrap();
    assert_eq!(c.mempool_len(), 1);
    c.install_snapshot(&bytes, trusted).unwrap();
    assert_eq!(c.mempool_len(), 0);
    assert!(!c.is_pending(&stale_sig));
    assert_eq!(c.dropped(&stale_sig), Some(&btcf_runtime::TxError::BlockhashNotFound));
    for (block, cert) in &blocks[SNAPSHOT_EVERY as usize..] {
        assert!(b.apply_synced(block.clone(), Some(cert.clone())).unwrap());
    }
    assert_eq!((b.height(), b.runtime().state_hash()), (n, state));
    drop(full);

    // Pruning: at the next snapshot everything before it goes; the node still restarts.
    let mut p = open(Storage { prune: true, ..Storage::default() });
    finalize(&mut p, &keys, 2 * SNAPSHOT_EVERY - n);
    assert_eq!((p.height(), p.first_block()), (2 * SNAPSHOT_EVERY, 2 * SNAPSHOT_EVERY + 1));
    assert!(p.block(10).is_none());
    finalize(&mut p, &keys, 3);
    let (tip, state) = (p.tip_hash(), p.runtime().state_hash());
    let log = std::fs::metadata(Chain::log_path(&dir)).unwrap().len();
    assert!(log < 3 * 400, "only the blocks after the snapshot: {log} bytes");
    drop(p);
    let p = open(Storage { prune: true, ..Storage::default() });
    assert_eq!((p.height(), p.tip_hash(), p.runtime().state_hash()), (2 * SNAPSHOT_EVERY + 3, tip, state));
    assert_eq!(p.block(2 * SNAPSHOT_EVERY + 2).unwrap().0.header.height, 2 * SNAPSHOT_EVERY + 2);
    let _ = std::fs::remove_dir_all(&dir);
}