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

# Measured: instructions from the Soroban test host (mainnet limits), sizes from the fixtures.
# Transaction envelope overhead (footprint, auth, signature, args) taken as 1,500 bytes.
OVER = 1_500
shield = resource_fee(177_416_433, 60_960 + OVER)
show("shield: verify (one transaction)", shield)

for name, proof, cpu in [("transfer", 152_800, 294_978_634), ("unshield", 150_528, 290_422_876)]:
    for first in (64_000, proof - 120_000):
        stage = resource_fee(400_000, first + OVER, write_entries=1, write_bytes=first + 252) + temp_rent(first + 252, ttl)
        tail = resource_fee(cpu, proof - first + OVER, write_entries=1)
        show(f"{name}: stage {first:,} B", stage)
        show(f"{name}: verify_staged with {proof - first:,} B", tail)
        show(f"{name}: both", stage + tail)
