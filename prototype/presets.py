"""Planned issuance parameters (docs/05 §2–3) and a pure emission calculator."""

from .consensus import Params, require, subsidy_split

COIN = 100_000_000


def detent_testnet_params(dev_fund_lock, *, halving_interval=210_000, chain_id="detent-testnet",
                          canary_weights=(), **overrides):
    """50 coins halving every halving_interval blocks down to a 0.5-coin tail; 10% to the dev fund
    for the first halving_interval blocks; 5% to the canary pool forever."""
    return Params(
        chain_id=chain_id, subsidy=50 * COIN, halving_interval=halving_interval,
        tail_subsidy=50_000_000, dev_fund_bps=1000, dev_fund_blocks=halving_interval,
        dev_fund_lock=dev_fund_lock, canary_pool_bps=500, canary_weights=canary_weights,
        **overrides,
    )


def emission_table(params, eras):
    """Per-era totals in base units, before fees and before the pool remainder that is not issued
    when no canary (or an indivisible weight split) can take it. `pool` is the gross pool share."""
    interval = params.halving_interval
    require(type(interval) is int and interval >= 1, "emission table needs a halving interval")
    rows, cumulative = [], 0
    for era in range(eras):
        first, last = era * interval + 1, (era + 1) * interval
        subsidy, dev, pool = subsidy_split(params, first)
        dev_heights = max(0, min(last, params.dev_fund_blocks) - first + 1) if dev else 0
        issued = subsidy * interval
        dev_total, pool_total = dev * dev_heights, pool * interval
        cumulative += issued
        rows.append({"era": era + 1, "first_height": first, "last_height": last,
                     "per_block": subsidy, "issued": issued, "miner": issued - dev_total - pool_total,
                     "dev": dev_total, "pool": pool_total, "cumulative": cumulative})
    return rows


def detent_public_testnet_params(dev_fund_lock, **overrides):
    """One-minute blocks on commodity CPUs, with twelve-block adjustment windows."""
    defaults = dict(chain_id="detent-public-testnet", difficulty=22, min_difficulty=12,
                    target_spacing=60, retarget_window=12, retarget_factor=4,
                    max_future_drift=120, weight_limit=1_000_000, tripwire_genesis=True)
    return detent_testnet_params(dev_fund_lock, **(defaults | overrides))
