# Runs the peg drafts on the private YOLO test chain (node at 127.0.0.1:9062, test wallet).
# Builds each transaction with chainrun.jar, signs it with the node wallet, sends it, and waits for a block.
# Resumable: progress is kept in run-state.json. Results go to results-chain.txt.
# The API key is read from a file and never printed.
import json, subprocess, sys, time, urllib.request, urllib.error, os

HERE = os.path.dirname(os.path.abspath(__file__))
NODE = "http://127.0.0.1:9062"
KEY = open(os.environ["YOLO_API_KEY_FILE"]).read().strip()   # path to a file holding the test node's API key
STATE_F = os.path.join(HERE, "run-state.json")
OUT_F = os.path.join(HERE, "results-chain.txt")
FEE = 5000000
YOLO = 1000000000

def api(path, body=None, raw=False):
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    req = urllib.request.Request(NODE + path, data=data, headers={"api_key": KEY, "Content-Type": "application/json"})
    try:
        return json.load(urllib.request.urlopen(req, timeout=60))
    except urllib.error.HTTPError as e:
        txt = e.read().decode(errors="replace")
        try: txt = json.loads(txt).get("detail", txt)
        except Exception: pass
        raise RuntimeError(str(txt)[:400])

S = json.load(open(STATE_F)) if os.path.exists(STATE_F) else {"used": [], "log": []}
def save(): json.dump(S, open(STATE_F, "w"), indent=1)
def log(line):
    print(line, flush=True)
    open(OUT_F, "a").write(line + "\n")

def height(): return api("/info")["fullHeight"]
def tool(cmd, **kw):
    args = ["java", "-Xmx1g", "-jar", os.path.join(HERE, "chainrun.jar"), cmd, "dir=" + os.path.join(HERE, "..")] + [f"{k}={v}" for k, v in kw.items()]
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0: raise RuntimeError("tool failed: " + r.stderr[-600:])
    return json.loads(r.stdout.strip().splitlines()[-1]), r.stderr.strip().splitlines()[-1:]

ADDR = api("/wallet/addresses")[0]
CHANGE_TREE = api("/script/addressToTree/" + ADDR)["tree"]

def fund_box(min_value):
    # a confirmed wallet box with no tokens (tokens must never be burned), not used by this run before
    for b in api("/wallet/boxes/unspent?minConfirmations=1&minInclusionHeight=0"):
        bx = b["box"]
        if bx["boxId"] in S["used"] or bx["assets"] or bx["value"] < min_value: continue
        # a plain wallet box, or a mining reward old enough to spend (rewards are locked for 2,880 blocks)
        if bx["ergoTree"] != CHANGE_TREE and b["inclusionHeight"] > height() - 2900: continue
        S["used"].append(bx["boxId"]); save()
        return bx
    raise RuntimeError("no funding box")

def wait_box(box_id, what):
    t0 = time.time()
    while True:
        try:
            api("/utxo/byId/" + box_id); return
        except RuntimeError: pass
        if time.time() - t0 > 6 * 3600: raise RuntimeError("gave up waiting for " + what)
        time.sleep(5)

def send(tx):
    return api("/transactions", tx)

def sign_and_send(unsigned, name, expect_ok=True):
    try:
        signed = api("/wallet/transaction/sign", {"tx": unsigned})
    except RuntimeError as e:
        if expect_ok: raise
        log(f"PASS | refused | {name} | node would not sign: {str(e)[:150]}")
        return None
    if not expect_ok:
        try:
            send(signed)
        except RuntimeError as e:
            log(f"PASS | refused | {name} | node refused the transaction: {str(e)[:150]}")
            return None
        log(f"FAIL | {name} | the node ACCEPTED a transaction that should be refused: {signed['id']}")
        return signed
    txid = send(signed)
    return signed

def done(step): return step in S
def mark(step, val): S[step] = val; save()

# ---------------- Relay Y ----------------
HEADERS = os.path.join(HERE, "ergo-headers-fork.txt")
rows = [l.split() for l in open(HEADERS) if l.strip()]
def hid(h, tag="main"): return [r[1] for r in rows if int(r[0]) == h and r[3] == tag][0]
START = hid(1924816)

def mint(step, name):
    if done(step): return S[step]
    tx = api("/wallet/transaction/generate", {"requests": [{"address": ADDR, "amount": 1, "name": name, "description": "peg test", "decimals": 0}], "fee": FEE})
    nft = tx["inputs"][0]["boxId"]
    send(tx)
    out = [o for o in tx["outputs"] if any(a["tokenId"] == nft for a in o["assets"])][0]
    wait_box(out["boxId"], name)
    log(f"PASS | mined   | mint {name}: token {nft[:12]}, tx {tx['id'][:12]}, {tx['size']} bytes, block {height()}")
    mark(step, nft); return nft

def create(step, name, tree, registers, value, nft):
    if done(step): return S[step]
    p2s = api("/utils/ergoTreeToAddress/" + tree)["address"]
    tx = api("/wallet/transaction/generate", {"requests": [{"address": p2s, "value": value, "assets": [{"tokenId": nft, "amount": 1}], "registers": registers}], "fee": FEE})
    out = [o for o in tx["outputs"] if o["ergoTree"] == tree][0]
    send(tx); wait_box(out["boxId"], name)
    log(f"PASS | mined   | create {name}: box {out['boxId'][:12]}, {len(tree)//2}-byte script, tx {tx['size']} bytes, block {height()}")
    mark(step, {"box": out["boxId"], "value": value}); return S[step]

def relay_step(step, name, next_id, expect_ok=True, take=0, bend=None):
    if done(step): return
    cur = S["relay_cur"]; fund = fund_box(1 * YOLO)
    kw = dict(headers=HEADERS, start=START, done=",".join(S["relay_done"]), next=next_id, self=cur["box"], selfValue=cur["value"],
              nft=S["relay_nft"], height=height(), fund=fund["boxId"], fundValue=fund["value"], changeTree=CHANGE_TREE, fee=FEE, take=take)
    if bend: kw["bend"] = bend
    unsigned, note = tool("relay-step", **kw)
    signed = sign_and_send(unsigned, name, expect_ok)
    if not expect_ok:
        S["used"].remove(fund["boxId"]); mark(step, "refused" if signed is None else "ACCEPTED"); return
    out = signed["outputs"][0]
    wait_box(out["boxId"], name)
    S["relay_cur"] = {"box": out["boxId"], "value": out["value"]}; S["relay_done"].append(next_id)
    log(f"PASS | mined   | {name} | tx {signed['id'][:12]}, {signed['size']} bytes, block {height()} | {' '.join(note)}")
    mark(step, signed["id"])

def run_relay():
    nft = mint("relay_nft", "RelayY-test")
    init, _ = tool("relay-init", headers=HEADERS, start=START)
    S.setdefault("relay_tree", init["tree"])
    if not done("relay_cur"):
        S["relay_cur"] = create("relay_box", "Relay Y, starting at Ergo header 1924816", init["tree"], init["registers"], 2 * YOLO, nft)
        S["relay_done"] = []; save()
    relay_step("r1", "extend the tip (1924817)", hid(1924817))
    relay_step("r1x", "bad work: nonce changed by one bit", hid(1924818, "orphan"), expect_ok=False, bend="nonce")
    relay_step("r1y", "output moved to another script", hid(1924818, "orphan"), expect_ok=False, bend="script")
    relay_step("r1z", "tip moves but the relayer takes twice the reward", hid(1924818, "orphan"), expect_ok=False, take=20000000)
    relay_step("r2", "extend the tip with the block that later lost (1924818 orphan), relayer takes the reward", hid(1924818, "orphan"), take=10000000)
    relay_step("r3x", "side branch taking the reward", hid(1924818), expect_ok=False, take=10000000)
    relay_step("r3", "add a side branch of equal work (1924818 main), tip stays", hid(1924818))
    relay_step("r4", "switch to the heavier branch (1924819 main)", hid(1924819))
    relay_step("r5", "add the second real orphan (1924819 orphan), tip stays", hid(1924819, "orphan"))
    relay_step("r6", "extend (1924820)", hid(1924820))
    relay_step("r7", "extend (1924821)", hid(1924821))

# ---------------- Vault ----------------
G1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"   # keys the wallet does not hold
G2 = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
RECIPIENT = "11" * 32

def wallet_keys():
    if done("keys"): return S["keys"]
    addrs = api("/wallet/addresses")   # this test wallet holds two keys and cannot derive more
    keys = []
    for ad in addrs[:2]:
        t = api("/script/addressToTree/" + ad)["tree"]
        assert t.startswith("0008cd") and len(t) == 72
        keys.append(t[6:])
    mark("keys", keys); return keys

def vault_tx(v, step, name, cmd, expect_ok=True, **kw):
    if done(step): return
    cur = S[v + "_cur"]; amount = int(kw.get("amount", 0))
    fund = fund_box(amount + 1 * YOLO)
    args = dict(tree=S[v + "_tree"], nft=S[v + "_nft"], locks=",".join(S[v + "_locks"]), until=S[v + "_until"], self=cur["box"],
                selfValue=cur["value"], height=height(), fund=fund["boxId"], fundValue=fund["value"], changeTree=CHANGE_TREE, fee=FEE)
    args.update(kw)
    unsigned, _ = tool(cmd, **args)
    signed = sign_and_send(unsigned, name, expect_ok)
    if not expect_ok:
        S["used"].remove(fund["boxId"]); mark(step, "refused" if signed is None else "ACCEPTED"); return
    out = signed["outputs"][0]; wait_box(out["boxId"], name)
    S[v + "_cur"] = {"box": out["boxId"], "value": out["value"]}
    if cmd == "vault-lock": S[v + "_locks"].append(f"{kw['recipient']}:{amount}")
    if cmd == "vault-pause": S[v + "_until"] = int(kw["newUntil"])
    log(f"PASS | mined   | {name} | tx {signed['id'][:12]}, {signed['size']} bytes, block {height()}")
    mark(step, signed["id"])

def make_vault(v, label, signers):
    nft = mint(v + "_nft", label + "-test")
    init, _ = tool("vault-init", relayNft=S["relay_nft"], poolNft="22" * 32, signers=",".join(signers))
    S.setdefault(v + "_tree", init["tree"])
    if not done(v + "_cur"):
        S[v + "_cur"] = create(v + "_box", label, init["tree"], init["registers"], 1 * YOLO, nft)
        S[v + "_locks"] = []; S[v + "_until"] = 0; save()

def run_vault():
    k = wallet_keys()
    make_vault("va", "Vault A (wallet holds exactly two of the three signer keys)", [k[0], k[1], G1])
    A = "va"
    vault_tx(A, "a1", "lock 10 YOLO", "vault-lock", amount=10 * YOLO, recipient=RECIPIENT)
    vault_tx(A, "a1x", "lock that records one nano more than was paid in", "vault-lock", expect_ok=False, amount=10 * YOLO, recorded=10 * YOLO + 1, recipient=RECIPIENT)
    vault_tx(A, "a1y", "lock below the 1 YOLO minimum", "vault-lock", expect_ok=False, amount=YOLO // 2, recipient=RECIPIENT)
    vault_tx(A, "a2", "lock 25 YOLO", "vault-lock", amount=25 * YOLO, recipient=RECIPIENT)
    h = height()
    vault_tx(A, "a3x", "pause for a week and 50 blocks", "vault-pause", expect_ok=False, newUntil=h + 20160 + 50)
    vault_tx(A, "a3y", "pause that takes one nano out of the Vault", "vault-pause", expect_ok=False, newUntil=h + 200, valueDelta=-1)
    vault_tx(A, "a3", "pause for 200 blocks, signed with two of the three keys", "vault-pause", newUntil=h + 200)
    vault_tx(A, "a4", "lock 5 YOLO while paused (still works)", "vault-lock", amount=5 * YOLO, recipient=RECIPIENT)
    vault_tx(A, "a5", "signers remove the pause for good (-1)", "vault-pause", newUntil=-1)
    vault_tx(A, "a6x", "pause after it was removed for good", "vault-pause", expect_ok=False, newUntil=height() + 100)
    vault_tx(A, "a6", "lock 3 YOLO after the pause was removed", "vault-lock", amount=3 * YOLO, recipient=RECIPIENT)
    make_vault("vb", "Vault B (wallet holds only one of the three signer keys)", [k[0], G1, G2])
    vault_tx("vb", "b1x", "pause with only one of three signer keys available", "vault-pause", expect_ok=False, newUntil=height() + 100)
    vault_tx("vb", "b1", "lock 2 YOLO into Vault B (locks need no signer)", "vault-lock", amount=2 * YOLO, recipient=RECIPIENT)

if __name__ == "__main__":
    log(f"--- run at block {height()} ---")
    run_relay()
    log("relay part finished")
    run_vault()
    log("vault part finished")
