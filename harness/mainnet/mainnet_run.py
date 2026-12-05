# Ergo mainnet peg test run of 26 Nov 2026. Kept as the record of that run; results are in results/mainnet.txt.
# Ergo side: payer wallet, local mainnet node (127.0.0.1:9053). YOLO side: the private test chain (9062).
#
# Safety rules built in:
#  - payer phrase and node API key are held in memory only; never printed, never logged.
#  - Only payer boxes with no tokens are used to pay; change always back to the payer; tokens never burned.
#  - Every Ergo transaction: checked with POST /transactions/check, payer ERG ceiling checked, no other user of
#    the payer wallet running, signed tx saved BEFORE it is sent, then witnessed by who spent its first input
#    (ergo-chain-witness doctrine: SETTLED / SUPERSEDED / DEAD). Anything other than SETTLED stops the run.
#  - Resumable: state in mainnet-state.json. A step already sent is re-witnessed, never rebuilt.
import json, os, re, sys, time, hashlib, subprocess, urllib.request, urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
HARN = os.path.dirname(HERE)
sys.path.insert(0, HARN)
import payer
import chain_run as C            # YOLO test chain helpers (node wallet on 9062)
import chain_run2 as R
C.OUT_F = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mainnet-run.txt")

MAIN = "http://127.0.0.1:9053"
STATE_F = os.path.join(HERE, "mainnet-state.json")
LOG_F = os.path.join(HERE, "mainnet-run.txt")
REC_F = os.path.join(HARN, "..", "MAINNET-RUN-RECORD.md")
FEE = 2000000
CEILING = 130000000                     # 0.13 ERG (raised from 0.1 on the user's word, 26 Nov)
SUPPLY1 = 177291451 * 10**9 + 1
DEPTH = 6
PAYER_ADDR = os.environ["PEG_PAYER_ADDRESS"]   # the payer wallet's address; must match the phrase's EIP-3 address
MNEMONIC, EXPECTED = payer.load()
assert EXPECTED == PAYER_ADDR

def load_key():
    for line in open(os.environ["ERGO_API_KEY_FILE"]):   # a file with an ERGO_NODE_API_KEY= line
        m = re.match(r'^\s*(?:export\s+)?ERGO_NODE_API_KEY=(.*)$', line.strip())
        if m: return m.group(1).strip().strip('"').strip("'")
    raise RuntimeError("ERGO_NODE_API_KEY not found")
KEY = load_key()

M = json.load(open(STATE_F)) if os.path.exists(STATE_F) else {"spent": 0, "used": []}
def save(): json.dump(M, open(STATE_F, "w"), indent=1)

def log(line):
    line = payer.scrub(payer.scrub(line, MNEMONIC), KEY)
    print(line, flush=True); open(LOG_F, "a").write(line + "\n")

def record(row):
    if not os.path.exists(REC_F):
        open(REC_F, "w").write("# Ergo mainnet run record\n\nRun approved 26 Nov 2026. Every row below was witnessed on chain: the transaction's first input box was spent by this transaction id.\n\n| # | What it did | Transaction id (full) | Ergo block | payer ERG out |\n|---|---|---|---|---|\n")
    open(REC_F, "a").write(row + "\n")

def mapi(path, body=None, key=False, raw_text=False):
    data = None
    hdr = {"Content-Type": "application/json"}
    if body is not None:
        data = body.encode() if raw_text else json.dumps(body).encode()
        if raw_text: hdr["Content-Type"] = "text/plain"
    if key: hdr["api_key"] = KEY
    req = urllib.request.Request(MAIN + path, data=data, headers=hdr)
    try:
        return json.load(urllib.request.urlopen(req, timeout=60))
    except urllib.error.HTTPError as e:
        txt = e.read().decode(errors="replace")
        try: txt = json.loads(txt).get("detail", txt)
        except Exception: pass
        raise RuntimeError(f"HTTP {e.code}: {str(txt)[:400]}")

def mheight(): return mapi("/info")["fullHeight"]
PAYER_TREE = mapi("/script/addressToTree/" + PAYER_ADDR)["tree"]
PAYER_PK = PAYER_TREE[6:]
PAYER_HASH = hashlib.blake2b(bytes.fromhex(PAYER_TREE), digest_size=32).hexdigest()

# Path or command-line fragment of another program that spends from the payer wallet; the run stops while one is running.
OTHER_USER = os.environ["PEG_PAYER_OTHER_USER"]

def other_user_running():
    me = os.getpid()
    for p in os.listdir("/proc"):
        if not p.isdigit() or int(p) == me: continue
        try:
            cwd = os.readlink(f"/proc/{p}/cwd")
            cl = open(f"/proc/{p}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")
        except Exception:
            continue
        if OTHER_USER in cwd or OTHER_USER in cl:
            if "mainnet_run.py" in cl: continue
            return f"pid {p}: {cl[:80]}"
    return None

def fund_box():
    boxes = mapi("/blockchain/box/unspent/byAddress?offset=0&limit=100", PAYER_ADDR, raw_text=True)
    free = [b for b in boxes if not b["assets"] and b["boxId"] not in M["used"] and b["value"] >= 50000000]
    if not free: raise RuntimeError("no token-free payer box of at least 0.05 ERG")
    return max(free, key=lambda b: b["value"])

def signer(*args):
    env = dict(os.environ, PAYER_MNEMONIC=MNEMONIC, NODE_URL=MAIN + "/", PAYER_ADDRESS=PAYER_ADDR)
    r = subprocess.run(["java", "-Xmx1g", "-jar", os.path.join(HERE, "signer.jar")] + list(args), capture_output=True, text=True, env=env)
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError("signer failed: " + payer.scrub(r.stderr[-800:], MNEMONIC))
    out = r.stdout; return json.loads(out[out.index("{"):])

def payer_delta(tx):
    ins = 0
    for i in tx["inputs"]:
        b = mapi("/utxo/byId/" + i["boxId"])
        if b["ergoTree"] == PAYER_TREE: ins += b["value"]
    outs = sum(o["value"] for o in tx["outputs"] if o["ergoTree"] == PAYER_TREE)
    return ins - outs

def witness(tx):
    """ergo-chain-witness: the fate of tx is who spent its first input box."""
    box, txid, refusals = tx["inputs"][0]["boxId"], tx["id"], 0
    while True:
        try:
            b = mapi("/blockchain/box/byId/" + box)
        except RuntimeError:
            b = None
        if b and "boxId" in b:
            spent = b.get("spentTransactionId")
            if spent == txid: return "SETTLED"
            if spent: return f"SUPERSEDED by {spent}"
            try:
                in_pool = "id" in mapi("/transactions/unconfirmed/byTransactionId/" + txid)
            except RuntimeError:
                in_pool = False
            if not in_pool:
                try:
                    mapi("/transactions", tx); refusals = 0
                    log(f"note  | {txid} not in mempool and input unspent: rebroadcast the same signed tx")
                except RuntimeError as e:
                    refusals += 1
                    log(f"note  | rebroadcast refused ({refusals}): {e}")
                    if refusals >= 4: return "DEAD"
        time.sleep(15)

def send_step(step, what, build):
    """build() returns a signed tx. Saved before sending; re-witnessed if already sent."""
    if M.get(step, {}).get("state") == "SETTLED": return M[step]["tx"]
    if step not in M:
        tx = build()
        try:
            mapi("/transactions/check", tx, key=True)
        except RuntimeError as e:
            log(f"STOP  | {what}: node check refused the transaction: {e}"); sys.exit(2)
        d = payer_delta(tx)
        if os.environ.get("DRYRUN"):
            log(f"DRYRUN | {what}: node check accepted {tx['id']}; payer would pay {d / 1e9:.4f} ERG; {len(json.dumps(tx))} bytes of JSON. Nothing sent.")
            sys.exit(0)
        if M["spent"] + d > CEILING:
            log(f"STOP  | {what}: would take the payer to {(M['spent'] + d) / 1e9:.4f} ERG, over the 0.1 ERG ceiling"); sys.exit(2)
        who = other_user_running()
        if who:
            log(f"STOP  | {what}: another program that spends from the payer wallet is running ({who})"); sys.exit(2)
        M[step] = {"tx": tx, "delta": d, "state": "SIGNED"}
        for i in tx["inputs"]: M["used"].append(i["boxId"])
        save()
        mapi("/transactions", tx)
        M[step]["state"] = "SENT"; save()
        log(f"sent  | {what} | {tx['id']} | payer out {d / 1e9:.4f} ERG")
    tx = M[step]["tx"]
    fate = witness(tx)
    if fate != "SETTLED":
        M[step]["state"] = fate; save()
        log(f"STOP  | {what}: {fate}"); sys.exit(3)
    t = {}
    for _ in range(40):   # enrichment only: the indexer can lag the witness by a block
        try:
            t = mapi("/blockchain/transaction/byId/" + tx["id"]); break
        except RuntimeError:
            time.sleep(15)
    M["spent"] += M[step]["delta"]; M[step]["state"] = "SETTLED"; M[step]["block"] = t.get("inclusionHeight"); save()
    log(f"SETTLED | {what} | {tx['id']} | block {t.get('inclusionHeight')} | payer total out {M['spent'] / 1e9:.4f} ERG")
    record(f"| {step} | {what} | `{tx['id']}` | {t.get('inclusionHeight')} | {M[step]['delta'] / 1e9:.4f} |")
    return tx

def strip_fee_change(spec, n=2):
    assert spec["outputs"][-2]["ergoTree"].startswith("1005040004000e36"), "expected the fee output second to last"
    spec["outputs"] = spec["outputs"][:-n]
    return spec

def build_from_spec(spec, fund):
    """Replace any funding input with a payer box and sign."""
    ids = [i["boxId"] for i in spec["inputs"]]
    if fund["boxId"] not in ids: spec["inputs"].append({"boxId": fund["boxId"], "extension": {}})
    p = os.path.join(HERE, "spec.json"); json.dump(spec, open(p, "w"))
    return signer("build", p, str(FEE))

def mint(step, what, name, desc, amount, decimals):
    def b():
        f = fund_box(); return signer("mint", f["boxId"], name, desc, str(amount), str(decimals), str(FEE))
    tx = send_step(step, what, b)
    tok = tx["inputs"][0]["boxId"]
    box = [o for o in tx["outputs"] if any(a["tokenId"] == tok for a in o["assets"])][0]
    return tok, box

def yolo_headers(lo, hi, path):
    while C.height() < hi: time.sleep(5)
    out = subprocess.run(["python3", os.path.join(HARN, "fetch_headers.py"), str(lo), str(hi)], capture_output=True, text=True, env=dict(os.environ, NODE=C.NODE))
    open(path, "w").write(out.stdout)
    return {int(l.split()[0]): l.split()[1] for l in out.stdout.splitlines() if l.strip()}

def ergo_headers(lo, hi, path):
    while mheight() < hi: time.sleep(10)
    out = subprocess.run(["python3", os.path.join(HARN, "fetch_headers.py"), str(lo), str(hi)], capture_output=True, text=True, env=dict(os.environ, NODE=MAIN))
    open(path, "w").write(out.stdout)
    return {int(l.split()[0]): l.split()[1] for l in out.stdout.splitlines() if l.strip()}

def main():
    log(f"--- mainnet run at Ergo block {mheight()}, YOLO block {C.height()} ---")
    S = C.S
    k = C.wallet_keys()
    # YOLO side, free: the two NFTs the Ergo contracts must name
    ry_nft = R.mint("m_relayY_nft", "RelayY2-test")
    vd_nft = R.mint("m_vaultD_nft", "VaultD-test")

    # Tx 1 to 3
    re_nft, re_nft_box = mint("Tx1", "Mint the Relay E NFT", "yoloTESTv0 Relay E", "Relay NFT for the YOLO peg test. Backs nothing.", 1, 0)
    p_nft, p_nft_box = mint("Tx2", "Mint the Pool NFT", "yoloTESTv0 Pool", "Pool NFT for the YOLO peg test. Backs nothing.", 1, 0)
    wy, wy_box = mint("Tx3", "Mint yoloTESTv0, the whole test supply", "yoloTESTv0", "YOLO peg test token. Backs nothing.", SUPPLY1, 9)

    # YOLO side: Vault D, naming the Pool NFT and Relay Y2
    vi, _ = R.tool2("init", side="vault", relayNft=ry_nft, otherNft=p_nft, signers=",".join([k[0], k[1], C.G1]), depth=DEPTH)
    S.setdefault("m_vault_tree", vi["tree"]); C.save()
    if not C.done("m_vault_cur"):
        C.mark("m_vault_cur", R.create("m_vault_box", "Vault D (names the mainnet Pool NFT)", vi["tree"], vi["registers"], 1 * C.YOLO, [(vd_nft, 1)]))

    # Tx 4: Relay E on mainnet, starting at a YOLO header already on the chain
    yfile = os.path.join(HERE, "yolo-headers-m.txt")
    if "re_start_h" not in M:
        M["re_start_h"] = C.height() - 1; save()
    y0 = M["re_start_h"]
    ids = yolo_headers(y0, y0, yfile); M.setdefault("re_start", ids[y0]); M.setdefault("re_done", []); save()
    ri, _ = R.tool2("relay-init", headers=yfile, start=M["re_start"], relayFile="relay_e_mainnet_v0.es")
    def b4():
        f = fund_box()
        spec = {"inputs": [{"boxId": re_nft_box["boxId"], "extension": {}}], "dataInputs": [],
                "outputs": [{"value": 10000000, "ergoTree": ri["tree"], "assets": [{"tokenId": re_nft, "amount": 1}], "additionalRegisters": ri["registers"]}]}
        return build_from_spec(spec, f)
    tx4 = send_step("Tx4", f"Create the Relay E box, starting at YOLO header {y0}", b4)
    relay = {"box": tx4["outputs"][0]["boxId"], "value": tx4["outputs"][0]["value"]}
    M.setdefault("relay", relay); save()

    # Tx 5: the Pool, holding the Pool NFT and every unit of yoloTESTv0
    pi, _ = R.tool2("init", side="pool", relayNft=re_nft, otherNft=vd_nft, signers=",".join([PAYER_PK, k[0], k[1]]), depth=DEPTH)
    M.setdefault("pool_tree", pi["tree"]); save()
    def b5():
        f = fund_box()
        spec = {"inputs": [{"boxId": p_nft_box["boxId"], "extension": {}}, {"boxId": wy_box["boxId"], "extension": {}}], "dataInputs": [],
                "outputs": [{"value": 10000000, "ergoTree": pi["tree"], "assets": [{"tokenId": p_nft, "amount": 1}, {"tokenId": wy, "amount": SUPPLY1}], "additionalRegisters": pi["registers"]}]}
        return build_from_spec(spec, f)
    tx5 = send_step("Tx5", "Create the Pool box with the Pool NFT and the whole yoloTESTv0 supply", b5)
    o = tx5["outputs"][0]
    assert [(a["tokenId"], a["amount"]) for a in o["assets"]] == [(p_nft, 1), (wy, SUPPLY1)], "Pool tokens not as required"
    M.setdefault("pool", {"box": o["boxId"], "value": o["value"]}); save()

    # YOLO side: lock 10 test YOLO in Vault D, naming the payer as recipient on Ergo
    vc = S["m_vault_cur"]
    t = R.run("m_lock", "LOCK 10 test YOLO in Vault D for the payer", "add", min_fund=11 * C.YOLO, side="vault", tree=S["m_vault_tree"], nft=vd_nft,
              self=vc["box"], selfValue=vc["value"], grow="", paid="", capStart=0, capUsed=0, until=0, amount=10 * C.YOLO, recipient=PAYER_HASH)
    if t: C.mark("m_vault_cur", {"box": t["outputs"][0]["boxId"], "value": t["outputs"][0]["value"]})
    vlocks = f"{PAYER_HASH}:{10 * C.YOLO}"
    cap1 = R.capture("m_cap1", S["m_vault_cur"]["box"], "Vault D box with the lock, on the YOLO test chain")
    H1 = cap1["height"]

    # Tx 6 onward: relay YOLO headers to Relay E until the lock's block has DEPTH blocks on top
    ids = yolo_headers(y0, H1 + DEPTH, yfile)
    n = y0 + len(M["re_done"]) + 1
    while n <= H1 + DEPTH:
        step = f"Tx-relay-{n}"
        rel = M["relay"]
        def br(n=n, rel=rel):
            f = fund_box()
            spec, _ = R.tool2("relay-step", headers=yfile, start=M["re_start"], done=",".join(M["re_done"]), next=ids[n], relayFile="relay_e_mainnet_v0.es",
                              self=rel["box"], selfValue=rel["value"], nft=re_nft, height=mheight(), fund=f["boxId"], fundValue=f["value"],
                              changeTree=PAYER_TREE, fee=FEE)
            return build_from_spec(strip_fee_change(spec), f)
        tx = send_step(step, f"Relay E update: YOLO header {n}", br)
        if ids[n] not in M["re_done"]:
            M["re_done"].append(ids[n]); M["relay"] = {"box": tx["outputs"][0]["boxId"], "value": tx["outputs"][0]["value"]}; save()
        n += 1

    # Tx 13: claim 10 yoloTESTv0
    def b13():
        f = fund_box(); pool = M["pool"]
        spec, note = R.tool2("pay", side="pool", tree=M["pool_tree"], nft=p_nft, wyolo=wy, self=pool["box"], selfValue=pool["value"], held=SUPPLY1,
                             grow="", paid="", capStart=0, capUsed=0, until=0, relay=M["relay"]["box"], header=cap1["header"],
                             srcBytes=cap1["bytes"], stateProof=cap1["proof"], srcGrow=vlocks, keyN=0, payTree=PAYER_TREE,
                             headers=yfile, start=M["re_start"], done=",".join(M["re_done"]), relayFile="relay_e_mainnet_v0.es",
                             height=mheight(), fund=f["boxId"], fundValue=f["value"], changeTree=PAYER_TREE, fee=FEE)
        log(f"note  | claim: {note}")
        return build_from_spec(strip_fee_change(spec), f)
    tx13 = send_step("Tx13", "Claim 10 yoloTESTv0 from the Pool, against the YOLO lock proven through Relay E", b13)
    M.setdefault("pool13", {"box": tx13["outputs"][0]["boxId"], "value": tx13["outputs"][0]["value"], "cs": tx13["outputs"][0]["creationHeight"]})
    M.setdefault("pay13", {"box": tx13["outputs"][1]["boxId"], "value": tx13["outputs"][1]["value"]}); save()

    # Tx 14: return 4 yoloTESTv0, naming the YOLO test wallet as recipient
    def b14():
        f = fund_box(); pool = M["pool13"]; pb = M["pay13"]
        spec, _ = R.tool2("add", side="pool", tree=M["pool_tree"], nft=p_nft, wyolo=wy, self=pool["box"], selfValue=pool["value"], held=SUPPLY1 - 10 * 10**9,
                          grow="", paid=f"0:{PAYER_HASH}:{10 * 10**9}", capStart=pool["cs"], capUsed=10 * 10**9, until=0, amount=4 * 10**9,
                          recipient=R.ME, tokenBox=pb["box"], tokenBoxValue=pb["value"], tokenBoxAmount=10 * 10**9, relay=M["relay"]["box"],
                          height=mheight(), fund=f["boxId"], fundValue=f["value"], changeTree=PAYER_TREE, fee=FEE)
        return build_from_spec(strip_fee_change(spec), f)
    tx14 = send_step("Tx14", "Return 4 yoloTESTv0 to the Pool; 6 come back to the payer", b14)
    M.setdefault("pool14", {"box": tx14["outputs"][0]["boxId"], "value": tx14["outputs"][0]["value"]}); save()

    # YOLO side: prove the Pool box on Ergo mainnet, follow Ergo with Relay Y2, release 4 test YOLO
    if "cap2" not in M:
        while True:
            t1 = mapi("/info")
            try:
                bb = mapi("/utxo/byIdBinary/" + M["pool14"]["box"])["bytes"]
                pf = mapi("/utxo/getBoxesBinaryProof", [M["pool14"]["box"]], key=True)
            except RuntimeError:
                time.sleep(10); continue
            t2 = mapi("/info")
            if t1["bestFullHeaderId"] == t2["bestFullHeaderId"] and t1["fullHeight"] == t1["headersHeight"]: break
            time.sleep(5)
        M["cap2"] = {"height": t1["fullHeight"], "header": t1["bestFullHeaderId"], "bytes": bb, "proof": pf}; save()
        log(f"proof | Pool box on Ergo mainnet: {len(bb)//2}-byte box, {len(pf)//2}-byte proof, at Ergo block {t1['fullHeight']}")
    cap2 = M["cap2"]; H2 = cap2["height"]
    efile = os.path.join(HERE, "ergo-headers-m.txt")
    eids = ergo_headers(H2, H2, efile)
    assert eids[H2] == cap2["header"]
    yi, _ = R.tool2("relay-init", headers=efile, start=cap2["header"], relayFile="relay_y_v0.es")
    if not C.done("m_relayY_cur"):
        C.mark("m_relayY_cur", R.create("m_relayY_box", f"Relay Y2, starting at Ergo mainnet header {H2}", yi["tree"], yi["registers"], 2 * C.YOLO, [(ry_nft, 1)]))
        S["m_relayY_done"] = []; C.save()
    eids = ergo_headers(H2, H2 + DEPTH, efile)
    nn = H2 + len(S["m_relayY_done"]) + 1
    while nn <= H2 + DEPTH:
        cur = S["m_relayY_cur"]
        t = R.run(f"m_ry_{nn}", f"Relay Y2: Ergo mainnet header {nn}", "relay-step", headers=efile, start=cap2["header"], done=",".join(S["m_relayY_done"]),
                  next=eids[nn], relayFile="relay_y_v0.es", self=cur["box"], selfValue=cur["value"], nft=ry_nft)
        if t:
            S["m_relayY_cur"] = {"box": t["outputs"][0]["boxId"], "value": t["outputs"][0]["value"]}; S["m_relayY_done"].append(eids[nn]); C.save()
        nn += 1
    vc = S["m_vault_cur"]
    t = R.run("m_release", "RELEASE 4 test YOLO from Vault D, against the return proven on Ergo mainnet", "pay", side="vault", tree=S["m_vault_tree"], nft=vd_nft,
              self=vc["box"], selfValue=vc["value"], grow=vlocks, paid="", capStart=0, capUsed=0, until=0, relay=S["m_relayY_cur"]["box"],
              header=cap2["header"], srcBytes=cap2["bytes"], stateProof=cap2["proof"], srcGrow=f"{R.ME}:{4 * C.YOLO}", keyN=0, payTree=C.CHANGE_TREE,
              headers=efile, start=cap2["header"], done=",".join(S["m_relayY_done"]), relayFile="relay_y_v0.es")
    if t: C.mark("m_vault_cur", {"box": t["outputs"][0]["boxId"], "value": t["outputs"][0]["value"]})

    v = C.api("/utxo/byId/" + S["m_vault_cur"]["box"]); p = mapi("/utxo/byId/" + M["pool14"]["box"])
    locked = v["value"] - 1 * C.YOLO; outside = SUPPLY1 - [a for a in p["assets"] if a["tokenId"] == wy][0]["amount"]
    log(f"{'PASS' if locked == outside == 6 * 10**9 else 'FAIL'} | books | Vault D holds {locked / 1e9} test YOLO; yoloTESTv0 outside the Pool {outside / 1e9}; payer ERG out {M['spent'] / 1e9:.4f}")
    log("mainnet run finished")

if __name__ == "__main__":
    main()
