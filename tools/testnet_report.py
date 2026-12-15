#!/usr/bin/env python3
"""Summarize the transactions tools/testnet.sh recorded: resources declared, size, fee charged.

  python3 tools/testnet_report.py testnet
"""
import base64
import json
import os
import subprocess
import sys

d = sys.argv[1] if len(sys.argv) > 1 else "testnet"
XLM = 10_000_000
ORDER = ["upload", "deploy-shield", "load-shield-0", "deploy-transfer", "load-transfer-0", "load-transfer-1",
         "deploy-unshield", "load-unshield-0", "load-unshield-1", "verify-shield", "stage-transfer",
         "verify-staged-transfer", "stage-unshield", "verify-staged-unshield"]


def envelope_size(step, h):
    path = os.path.join(d, f"{step}.xdr")
    if not os.path.exists(path):
        out = subprocess.run(["stellar", "tx", "fetch", "--hash", h, "--network", "testnet", "--output", "xdr"],
                             capture_output=True, text=True)
        if out.returncode != 0:
            return None
        open(path, "w").write(out.stdout)
    raw = open(path).read().strip()
    return len(base64.b64decode(raw)) if raw else None


rows = []
for step in ORDER:
    hp = os.path.join(d, f"{step}.hash")
    if not os.path.exists(hp):
        continue
    h = open(hp).read().strip()
    env = json.load(open(os.path.join(d, f"{step}.envelope.json")))
    fee = json.load(open(os.path.join(d, f"{step}.fee.json")))
    # the CLI wraps some transactions in a fee bump
    tx = env["tx_fee_bump"]["tx"]["inner_tx"]["tx"] if "tx_fee_bump" in env else env["tx"]
    res = tx["tx"]["ext"]["v1"]["resources"]
    ch = fee["charged"]
    rows.append((step, res["instructions"], res["disk_read_bytes"], res["write_bytes"], envelope_size(step, h),
                 ch["fee"], ch["non_refundable_resource_fee"], ch["refundable_resource_fee"], h))

print(f"{'step':<24}{'instructions':>13}{'read B':>8}{'write B':>9}{'tx B':>9}{'fee XLM':>11}{'of it rent':>12}  tx")
for s, ins, rb, wb, size, f, nr, rf, h in rows:
    print(f"{s:<24}{ins:>13,}{rb:>8,}{wb:>9,}{size or 0:>9,}{f / XLM:>11.4f}{rf / XLM:>12.4f}  {h}")
json.dump([dict(zip(["step", "instructions", "disk_read_bytes", "write_bytes", "tx_bytes", "fee_charged",
                     "non_refundable_resource_fee", "refundable_resource_fee", "hash"], r)) for r in rows],
          open(os.path.join(d, "summary.json"), "w"), indent=1)
