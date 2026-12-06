"""Coordinator's independent review of the issuance rules, written from the attacker's side.

The implementer's own tests are in test_tokenomics.py. These ask one question each: can a miner,
a bystander or a second claimer end up with value the rules meant for someone else?
"""

from dataclasses import replace

import pytest

from prototype.chain import Block, check_supply
from prototype.codec import DEFAULT_SUITE
from prototype.consensus import Invalid, Outpoint, Output, Status, txid
from prototype.experiments.common import LATTICE, try_tx
from prototype.primitives import EC_ID
from prototype.tests.test_tokenomics import claim, miner_take, node_with, oracle_canaries, payout
from prototype.wallet import Wallet, immediate

SUITE = DEFAULT_SUITE
RULES = dict(subsidy=1000, canary_pool_bps=1000)


def funded(*alg_ids, blocks=4, **extra):
    oracle, canaries = oracle_canaries(*alg_ids)
    node = node_with(canaries, **{**RULES, **extra})
    peer = node_with(canaries, **{**RULES, **extra})
    for _ in range(blocks):
        peer.add_block(node.mine(()))
    return oracle, node, peer


def test_miner_cannot_redirect_the_payout_to_itself():
    oracle, node, peer = funded(EC_ID)
    pool = node.state.canary_pool[EC_ID]
    winner, thief = Wallet().single(SUITE), Wallet().single(SUITE)
    tx = claim(node, oracle, winner, EC_ID)
    # The payout follows outputs[0], and outputs are covered by the canary signature.
    stolen = replace(tx, outputs=(replace(tx.outputs[0], lock_root=thief.root),))
    assert try_tx(node, stolen) != "accepted"
    with pytest.raises(Invalid):
        node.make_block((stolen,))
    assert node.state.canary_pool[EC_ID] == pool
    assert node.state.registry[EC_ID].status == Status.ACTIVE


def test_miner_cannot_add_the_pool_to_its_coinbase():
    oracle, node, peer = funded(EC_ID)
    pool = node.state.canary_pool[EC_ID]
    tx = claim(node, oracle, Wallet().single(SUITE), EC_ID)
    block = node.make_block((tx,))
    coinbase = block.transactions[0]
    for bonus in (1, pool - node.params.cancel_max_fee, pool):
        greedy = replace(coinbase, outputs=(
            replace(coinbase.outputs[0], value=coinbase.outputs[0].value + bonus),
            *coinbase.outputs[1:]))
        with pytest.raises(Invalid):
            peer.add_block(Block(block.header, (greedy, *block.transactions[1:]), block.upgrade))
    # A block that keeps the cut but drops the claim (to bank the cut without paying out).
    with pytest.raises(Invalid):
        peer.add_block(Block(block.header, (coinbase,), block.upgrade))
    peer.add_block(block)
    assert payout(peer, tx) == pool - node.params.cancel_max_fee
    check_supply(peer)


def test_payout_coin_belongs_to_the_claimer_and_is_spendable():
    oracle, node, _ = funded(EC_ID)
    pool = node.state.canary_pool[EC_ID]
    owner, stranger = Wallet(), Wallet()
    lock = owner.single(SUITE, LATTICE)  # EC is BROKEN after the claim, so pay to a live family
    tx = claim(node, oracle, lock, EC_ID)
    node.mine((tx,))
    point = Outpoint(txid(SUITE, tx), len(tx.outputs))
    value = pool - node.params.cancel_max_fee
    assert node.state.utxos[point].output == Output(value, lock.root)
    target = Wallet().single(SUITE, LATTICE)
    theft = immediate(node, point, stranger.single(SUITE, LATTICE), (target.output(value - 1),),
                      stranger.secret)
    assert try_tx(node, theft) != "accepted"
    spend = immediate(node, point, lock, (target.output(value - 1),), owner.secret)
    node.mine((spend,))
    assert point not in node.state.utxos
    check_supply(node)


def test_claim_cannot_be_replayed_and_second_claimer_gets_no_pool():
    oracle, node, _ = funded(EC_ID, EC_ID)
    first = claim(node, oracle, Wallet().single(SUITE, LATTICE), EC_ID, index=0)
    late = claim(node, oracle, Wallet().single(SUITE, LATTICE), EC_ID, index=1)
    node.mine((first,))
    assert try_tx(node, first) != "accepted"
    with pytest.raises(Invalid):
        node.make_block((first,))
    for _ in range(3):
        node.mine(())  # a BROKEN algorithm stops accruing, so there is nothing to wait for
    assert EC_ID not in node.state.canary_pool
    block = node.mine((late,))
    assert payout(node, late) == 0 and miner_take(node, block) == 0
    check_supply(node)


def test_pool_not_above_the_cut_cap_makes_no_dust_coin():
    oracle, node, _ = funded(EC_ID, blocks=1, subsidy=100, cancel_max_fee=10)
    assert node.state.canary_pool[EC_ID] == 10  # exactly the cap
    tx = claim(node, oracle, Wallet().single(SUITE, LATTICE), EC_ID)
    block = node.mine((tx,))
    assert payout(node, tx) == 0 and miner_take(node, block) == 10
    assert Outpoint(txid(SUITE, tx), len(tx.outputs)) not in node.state.utxos
    check_supply(node)


@pytest.mark.parametrize("wait", (0, 1, 7, 30))
def test_miner_take_is_flat_in_the_waiting_time(wait):
    oracle, node, _ = funded(EC_ID, LATTICE)
    tx = claim(node, oracle, Wallet().single(SUITE, LATTICE), EC_ID)
    before = node.state.canary_pool[EC_ID]
    for _ in range(wait):
        node.mine(())
    block = node.mine((tx,))
    assert miner_take(node, block) == node.params.cancel_max_fee
    assert payout(node, tx) == before + wait * 50 - node.params.cancel_max_fee
    check_supply(node)
