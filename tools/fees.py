#!/usr/bin/env python3
"""Soroban resource fees for the verifier's transactions, from the live network settings.

    python3 tools/fees.py [limits/mainnet-settings.json] [live Soroban state size in bytes]

Same formulas as soroban-env-host 30 (src/fees.rs): compute per 10,000 instructions, write
entries and bytes, transaction size (bandwidth) and historical storage per KiB, and rent for
the staged part (temporary entry, minimum TTL). Soroban data reads are in memory (no disk
read fee). The inclusion fee (100 stroops minimum, more under surge pricing) comes on top.
"""
import json
import math
import sys

settings = sys.argv[1] if len(sys.argv) > 1 else "limits/mainnet-settings.json"
state_size = int(sys.argv[2]) if len(sys.argv) > 2 else 1_671_236_765  # mainnet, 14 Dec 2026

cfg = {}
for e in json.load(open(settings))["updated_entry"]:
    for k, v in e.items():
        if isinstance(v, dict):
            cfg.update({kk: vv for kk, vv in v.items()})
I = lambda k: int(cfg[k])

def per(value, rate, inc):
    return math.ceil(value * rate / inc)

def rent_fee_1kb():
    lo, hi = I("rent_fee1_kb_soroban_state_size_low"), I("rent_fee1_kb_soroban_state_size_high")
    target = I("soroban_state_target_size_bytes")
    if state_size < target:
        f = math.ceil((hi - lo) * state_size / target) + lo
    else:
        f = hi + math.ceil((hi - lo) * (state_size - target) * I("soroban_state_rent_fee_growth_factor") / target)
    return max(f, 1000)

def resource_fee(instructions, tx_bytes, write_entries=0, write_bytes=0, events=0):
    return (
        per(instructions, I("fee_rate_per_instructions_increment"), 10_000)
        + write_entries * I("fee_write_ledger_entry")
        + per(write_bytes, I("fee_write1_kb"), 1024)
        + per(tx_bytes + 300, I("fee_historical1_kb"), 1024)
        + per(events, I("fee_contract_events1_kb"), 1024)
        + per(tx_bytes, I("fee_tx_size1_kb"), 1024)
    )

def temp_rent(entry_bytes, ledgers):
    rent = math.ceil(entry_bytes * rent_fee_1kb() * ledgers / (1024 * I("temp_rent_rate_denominator")))
    # the new TTL entry is written too
    return rent + I("fee_write_ledger_entry") + per(48, I("fee_write1_kb"), 1024)

XLM = 10_000_000
ttl = I("min_temporary_ttl")
print(f"settings {settings}; live Soroban state {state_size:,} B; rent {rent_fee_1kb()} stroops per KiB; temporary TTL {ttl} ledgers")

def show(label, fee):
    print(f"  {label:<58} {fee:>9,} stroops  {fee / XLM:.4f} XLM")

# Measured on testnet (tools/testnet.sh, testnet/summary.json): instructions and sizes as the
# transactions declared them after simulation. Staging cuts the proof so the tail is 120,000 B.
shield = resource_fee(188_749_783, 61_504)
show("shield: verify (one transaction)", shield)

for name, first, stage_cpu, stage_tx, stage_write, cpu, tail_tx in [
    ("transfer", 32_800, 3_290_272, 33_544, 32_984, 316_022_325, 121_216),
    ("unshield", 30_528, 3_098_253, 31_272, 30_712, 311_296_030, 121_296),
]:
    stage = resource_fee(stage_cpu, stage_tx, write_entries=1, write_bytes=stage_write) + temp_rent(stage_write, ttl)
    tail = resource_fee(cpu, tail_tx, write_entries=1)
    show(f"{name}: stage {first:,} B", stage)
    show(f"{name}: verify_staged with 120,000 B", tail)
    show(f"{name}: both", stage + tail)

# Keeping the verifiers: persistent rent, prepaid at deploy for KEEP_TTL ledgers (about 174
# days) and again by keep(). The blobs are rented at their size. The code is rented at more
# than its 78,581 wasm bytes: on testnet its rent matched an entry of about 641,400 bytes
# (Soroban counts the parsed module's memory), set against a blob part's rent in the same hour.
KEEP_TTL = 3_000_000
BLOBS = 54_464 + 100_672 + 103_168
CODE_RENT_BYTES = 641_400

def persistent_rent(entry_bytes, ledgers):
    return math.ceil(entry_bytes * rent_fee_1kb() * ledgers / (1024 * I("persistent_rent_rate_denominator")))

code = persistent_rent(CODE_RENT_BYTES, KEEP_TTL)
blobs = persistent_rent(BLOBS, KEEP_TTL)
show(f"keep the code {KEEP_TTL:,} ledgers (one copy for all three)", code)
show(f"keep the three blobs {KEEP_TTL:,} ledgers", blobs)
show("per day, code and blobs", round((code + blobs) * 17_280 / KEEP_TTL))
