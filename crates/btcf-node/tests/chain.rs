//! A node skips the ed25519 check of transactions it already verified on admission (same bytes);
//! every other transaction of a proposed block is verified, so a forged signature cannot pass.

use btcf_node::chain::Chain;
use btcf_node::consensus::App;
use btcf_node::types::{Block, BlockHeader};
use btcf_runtime::instruction as ix;
use btcf_runtime::{BlockContext, Genesis, GenesisParams, Keypair, Pubkey, Signature, Signer, Transaction};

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
