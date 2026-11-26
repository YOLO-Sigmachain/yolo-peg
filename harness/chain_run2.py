# Full round trip on ONE private test chain: lock -> claim -> return -> release.
# Both halves of the peg sit on the same chain, and one relay (the Relay E stand-in) follows that chain's own
# headers and serves both. Depth is cut to 6 blocks for the test (the drafts say 720 and 30).
# Resumable; shares run-state.json with chain_run.py. Results: results-roundtrip.txt.
import json, os, subprocess, time, hashlib, urllib.request
import chain_run as C

C.OUT_F = os.path.join(C.HERE, "results-roundtrip.txt")
S, log, done, mark, api, height = C.S, C.log, C.done, C.mark, C.api, C.height
YOLO = C.YOLO
SUPPLY1 = 177291451 * YOLO + 1
DEPTH = 6
HFILE = os.path.join(C.HERE, "yolo-live-headers.txt")
G1 = C.G1
ME = hashlib.blake2b(bytes.fromhex(C.CHANGE_TREE), digest_size=32).hexdigest()   # recipient: the test wallet's own script

def tool2(cmd, **kw):
    args = ["java", "-Xmx1g", "-jar", os.path.join(C.HERE, "chainrun2.jar"), cmd, "dir=" + os.path.join(C.HERE, "..")] + [f"{k}={v}" for k, v in kw.items()]
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0: raise RuntimeError("tool failed: " + r.stderr[-700:])
    return json.loads(r.stdout.strip().splitlines()[-1]), " ".join(r.stderr.strip().splitlines()[-1:])

def wait_height(h):
    while height() < h: time.sleep(5)

def headers_upto(h):
    wait_height(h)
    env = dict(os.environ, NODE=C.NODE)
    out = subprocess.run(["python3", os.path.join(C.HERE, "fetch_headers.py"), str(S["e_h0"]), str(h)], capture_output=True, text=True, env=env)
    if out.returncode != 0: raise RuntimeError(out.stderr[-300:])
    open(HFILE, "w").write(out.stdout)
    return {int(l.split()[0]): l.split()[1] for l in out.stdout.splitlines() if l.strip()}

def mint(step, name, amount=1, decimals=0):
    if done(step): return S[step]
    tx = api("/wallet/transaction/generate", {"requests": [{"address": C.ADDR, "amount": amount, "name": name, "description": "peg round-trip test", "decimals": decimals}], "fee": C.FEE})
    tok = tx["inputs"][0]["boxId"]; C.send(tx)
    out = [o for o in tx["outputs"] if any(a["tokenId"] == tok for a in o["assets"])][0]
    C.wait_box(out["boxId"], name)
    log(f"PASS | mined   | mint {name}: {amount} unit(s), token {tok[:12]}, block {height()}")
    mark(step, tok); return tok

def create(step, name, tree, registers, value, assets):
    if done(step): return S[step]
    p2s = api("/utils/ergoTreeToAddress/" + tree)["address"]
    tx = api("/wallet/transaction/generate", {"requests": [{"address": p2s, "value": value, "assets": [{"tokenId": t, "amount": n} for t, n in assets], "registers": registers}], "fee": C.FEE})
    out = [o for o in tx["outputs"] if o["ergoTree"] == tree][0]
    got = [(x["tokenId"], x["amount"]) for x in out["assets"]]
    if got != list(assets): raise RuntimeError(f"token order in {name} is not what the contract needs: {got}")
    C.send(tx); C.wait_box(out["boxId"], name)
    log(f"PASS | mined   | create {name}: box {out['boxId'][:12]}, {len(tree)//2}-byte script, tx {tx['size']} bytes, block {height()}")
    mark(step, {"box": out["boxId"], "value": value}); return S[step]

def run(step, name, cmd, expect_ok=True, min_fund=1 * YOLO, **kw):
    """Build, sign, send, wait. Returns the signed transaction, or None if refused / already done."""
    if done(step): return None
    fund = C.fund_box(min_fund)
    kw.update(height=height(), fund=fund["boxId"], fundValue=fund["value"], changeTree=C.CHANGE_TREE, fee=C.FEE)
    unsigned, note = tool2(cmd, **kw)
    signed = C.sign_and_send(unsigned, name, expect_ok)
    if not expect_ok:
        S["used"].remove(fund["boxId"]); mark(step, "refused" if signed is None else "ACCEPTED"); return None
    C.wait_box(signed["outputs"][0]["boxId"], name)
    log(f"PASS | mined   | {name} | tx {signed['id'][:12]}, {signed['size']} bytes, block {height()} | {note}")
    S[step + "_tx"] = signed; mark(step, signed["id"])
    return signed

def relay_args():
    return dict(headers=HFILE, start=S["e_start"], done=",".join(S["e_done"]), relayFile="relay_e_v0.es")

def relay_to(target):
    """Feed the relay every header up to height `target`, one transaction per block."""
    ids = headers_upto(target)
    nxt = S["e_h0"] + len(S["e_done"]) + 1
    while nxt <= target:
        step = f"e_r{nxt}"
        cur = S["e_relay_cur"]
        signed = run(step, f"relay: YOLO header {nxt}", "relay-step", next=ids[nxt], self=cur["box"], selfValue=cur["value"], nft=S["e_relay_nft"], **relay_args())
        if signed is not None:
            S["e_relay_cur"] = {"box": signed["outputs"][0]["boxId"], "value": signed["outputs"][0]["value"]}
            S["e_done"].append(ids[nxt]); C.save()
        S.pop(step + "_tx", None)
        nxt += 1

def capture(step, box_id, what):
    """The box's bytes and the node's proof that it is in the state, taken while one block is the tip."""
    if done(step): return S[step]
    while True:
        t1 = api("/info")
        try:
            b = api("/utxo/byIdBinary/" + box_id)["bytes"]
            proof = api("/utxo/getBoxesBinaryProof", [box_id])
        except RuntimeError:
            time.sleep(3); continue
        t2 = api("/info")
        if t1["bestFullHeaderId"] == t2["bestFullHeaderId"] and t1["fullHeight"] == t1["headersHeight"]:
            break
        time.sleep(2)
    log(f"PASS | proof   | {what}: {len(b)//2}-byte box, {len(proof)//2}-byte proof, at block {t1['fullHeight']} ({t1['bestFullHeaderId'][:12]})")
    mark(step, {"height": t1["fullHeight"], "header": t1["bestFullHeaderId"], "bytes": b, "proof": proof}); return S[step]

def main():
    log(f"--- round trip, started at block {height()}; test depth {DEPTH} blocks ---")
    k = C.wallet_keys(); signers = ",".join([k[0], k[1], G1])
    rnft = mint("e_relay_nft", "RelayE-standin-test"); vnft = mint("e_vault_nft", "VaultC-test"); pnft = mint("e_pool_nft", "Pool-test")
    wy = mint("e_wyolo", "wYOLO-test", SUPPLY1, 9)

    # the relay starts at a block already on the chain
    if not done("e_h0"):
        mark("e_h0", height() - 1)
    ids = headers_upto(S["e_h0"]); S.setdefault("e_start", ids[S["e_h0"]]); S.setdefault("e_done", []); C.save()
    init, _ = tool2("relay-init", headers=HFILE, start=S["e_start"], relayFile="relay_e_v0.es")
    if not done("e_relay_cur"):
        mark("e_relay_cur", create("e_relay_box", f"Relay E stand-in, starting at YOLO block {S['e_h0']}", init["tree"], init["registers"], 2 * YOLO, [(rnft, 1)]))
    vi, _ = tool2("init", side="vault", relayNft=rnft, otherNft=pnft, signers=signers, depth=DEPTH)
    pi, _ = tool2("init", side="pool", relayNft=rnft, otherNft=vnft, signers=signers, depth=DEPTH)
    S.setdefault("e_vault_tree", vi["tree"]); S.setdefault("e_pool_tree", pi["tree"])
    if not done("e_vault_cur"): mark("e_vault_cur", create("e_vault_box", "Vault C", vi["tree"], vi["registers"], 1 * YOLO, [(vnft, 1)]))
    if not done("e_pool_cur"): mark("e_pool_cur", create("e_pool_box", "Pool (holds the whole wYOLO supply)", pi["tree"], pi["registers"], 1 * YOLO, [(pnft, 1), (wy, SUPPLY1)]))
    VT, PT = S["e_vault_tree"], S["e_pool_tree"]

    # 1. LOCK 10 YOLO, naming the test wallet as recipient
    vc = S["e_vault_cur"]
    tx = run("e_lock", "LOCK 10 YOLO in the Vault", "add", min_fund=11 * YOLO, side="vault", tree=VT, nft=vnft, self=vc["box"], selfValue=vc["value"],
             grow="", paid="", capStart=0, capUsed=0, until=0, amount=10 * YOLO, recipient=ME)
    if tx: mark("e_vault_cur", {"box": tx["outputs"][0]["boxId"], "value": tx["outputs"][0]["value"]})
    vlocks = f"{ME}:{10 * YOLO}"

    # 2. prove the Vault box at a block, relay that block and enough on top, then CLAIM
    cap1 = capture("e_cap1", S["e_vault_cur"]["box"], "Vault box with the lock")
    H1 = cap1["height"]
    def claim(step, name, ok=True):
        pc = S["e_pool_cur"]
        return run(step, name, "pay", expect_ok=ok, side="pool", tree=PT, nft=pnft, wyolo=wy, self=pc["box"], selfValue=pc["value"], held=S.get("e_pool_held", SUPPLY1),
                   grow="", paid=S.get("e_pool_paid", ""), capStart=S.get("e_pool_cs", 0), capUsed=S.get("e_pool_cu", 0), until=0,
                   relay=S["e_relay_cur"]["box"], header=cap1["header"], srcBytes=cap1["bytes"], stateProof=cap1["proof"], srcGrow=vlocks, keyN=0,
                   payTree=C.CHANGE_TREE, **relay_args())
    relay_to(H1 + DEPTH - 2)
    claim("e_claim_early", f"CLAIM when only {DEPTH - 2} blocks are on top of the proven block", ok=False)
    relay_to(H1 + DEPTH + 1)
    tx = claim("e_claim", "CLAIM 10 wYOLO from the Pool")
    if tx:
        mark("e_pool_cur", {"box": tx["outputs"][0]["boxId"], "value": tx["outputs"][0]["value"]})
        S["e_pool_held"] = SUPPLY1 - 10 * YOLO; S["e_pool_paid"] = f"0:{ME}:{10 * YOLO}"
        S["e_pool_cs"] = tx["outputs"][0]["creationHeight"]; S["e_pool_cu"] = 10 * YOLO
        S["e_wy_box"] = {"box": tx["outputs"][1]["boxId"], "value": tx["outputs"][1]["value"], "amount": 10 * YOLO}; C.save()
    claim("e_claim_twice", "CLAIM the same lock a second time", ok=False)

    # 3. RETURN 4 wYOLO to the Pool, naming the test wallet as recipient on the YOLO side
    pc = S["e_pool_cur"]; wb = S["e_wy_box"]
    tx = run("e_return", "RETURN 4 wYOLO to the Pool", "add", side="pool", tree=PT, nft=pnft, wyolo=wy, self=pc["box"], selfValue=pc["value"], held=S["e_pool_held"],
             grow="", paid=S["e_pool_paid"], capStart=S["e_pool_cs"], capUsed=S["e_pool_cu"], until=0, amount=4 * YOLO, recipient=ME,
             tokenBox=wb["box"], tokenBoxValue=wb["value"], tokenBoxAmount=wb["amount"], relay=S["e_relay_cur"]["box"])
    if tx:
        mark("e_pool_cur", {"box": tx["outputs"][0]["boxId"], "value": tx["outputs"][0]["value"]}); S["e_pool_held"] += 4 * YOLO; C.save()
    preturns = f"{ME}:{4 * YOLO}"

    # 4. prove the Pool box, relay, then RELEASE
    cap2 = capture("e_cap2", S["e_pool_cur"]["box"], "Pool box with the return")
    H2 = cap2["height"]
    def release(step, name, ok=True):
        vc = S["e_vault_cur"]
        return run(step, name, "pay", expect_ok=ok, side="vault", tree=VT, nft=vnft, self=vc["box"], selfValue=vc["value"],
                   grow=vlocks, paid=S.get("e_vault_paid", ""), capStart=S.get("e_vault_cs", 0), capUsed=S.get("e_vault_cu", 0), until=0,
                   relay=S["e_relay_cur"]["box"], header=cap2["header"], srcBytes=cap2["bytes"], stateProof=cap2["proof"], srcGrow=preturns, keyN=0,
                   payTree=C.CHANGE_TREE, **relay_args())
    relay_to(H2 + DEPTH + 1)
    tx = release("e_release", "RELEASE 4 YOLO from the Vault")
    if tx:
        mark("e_vault_cur", {"box": tx["outputs"][0]["boxId"], "value": tx["outputs"][0]["value"]})
        S["e_vault_paid"] = f"0:{ME}:{4 * YOLO}"; S["e_vault_cs"] = tx["outputs"][0]["creationHeight"]; S["e_vault_cu"] = 4 * YOLO; C.save()
    release("e_release_twice", "RELEASE the same return a second time", ok=False)

    # 5. the books
    v = api("/utxo/byId/" + S["e_vault_cur"]["box"]); p = api("/utxo/byId/" + S["e_pool_cur"]["box"])
    locked = v["value"] - 1 * YOLO; outside = SUPPLY1 - p["assets"][1]["amount"]
    log(f"{'PASS' if locked == outside == 6 * YOLO else 'FAIL'} | books   | Vault holds {locked / YOLO} locked YOLO; wYOLO outside the Pool: {outside / YOLO}")
    log("round trip finished")

if __name__ == "__main__":
    main()
