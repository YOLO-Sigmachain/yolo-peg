# Relay throughput test: post several relay updates that spend each other while still unconfirmed, so they can
# all be mined in one block. No contract change. Uses the round-trip run's relay.
import json, sys, time, os
import chain_run as C
import chain_run2 as R
S, api, height = C.S, C.api, C.height
N = int(sys.argv[1]) if len(sys.argv) > 1 else 8
C.OUT_F = os.path.join(C.HERE, "results-throughput.txt")

first = S["e_h0"] + len(S["e_done"]) + 1
ids = R.headers_upto(first + N - 1)
cur = dict(S["e_relay_cur"]); cur_bytes = api("/utxo/byIdBinary/" + cur["box"])["bytes"]
h0 = height(); t0 = time.time(); sent = []
for n in range(first, first + N):
    fund = C.fund_box(1 * C.YOLO); fund_bytes = api("/utxo/byIdBinary/" + fund["boxId"])["bytes"]
    unsigned, note = R.tool2("relay-step", next=ids[n], self=cur["box"], selfValue=cur["value"], nft=S["e_relay_nft"], height=height(),
                             fund=fund["boxId"], fundValue=fund["value"], changeTree=C.CHANGE_TREE, fee=C.FEE, **R.relay_args())
    signed = api("/wallet/transaction/sign", {"tx": unsigned, "inputsRaw": [cur_bytes, fund_bytes], "dataInputsRaw": []})
    C.send(signed)
    out = signed["outputs"][0]
    cur = {"box": out["boxId"], "value": out["value"]}
    cur_bytes = api("/utxo/withPool/byIdBinary/" + cur["box"])["bytes"]
    S["e_done"].append(ids[n]); S["e_relay_cur"] = cur; C.save()
    sent.append((n, signed["id"], signed["size"]))
    C.log(f"sent  | relay: YOLO header {n} | tx {signed['id'][:12]}, {signed['size']} bytes | {time.time() - t0:.0f} s after start, chain at {height()}")
C.wait_box(cur["box"], "last relay update")
blocks = {}
for n, txid, size in sent:
    try:
        t = api("/blockchain/transaction/byId/" + txid); blocks.setdefault(t["inclusionHeight"], []).append(n)
    except RuntimeError as e:
        blocks.setdefault("unknown", []).append(n)
C.log(f"RESULT | {N} chained relay updates sent from block {h0}; mined as: " + "; ".join(f"block {b}: {len(v)} updates" for b, v in sorted(blocks.items(), key=lambda x: str(x[0]))))
C.log(f"RESULT | relay tip now {first + N - 1}, chain at {height()}, relay is {height() - (first + N - 1)} blocks behind (was {h0 - (first - 1)})")
