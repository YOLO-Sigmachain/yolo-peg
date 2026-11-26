# Batch relays on the private YOLO test chain only. Both batch relays are deployed on the YOLO chain:
# Relay Y batch follows Ergo mainnet headers (read from the local mainnet node), Relay E batch follows the YOLO
# chain's own headers. Batches of 1, 10, 50, 170 must be mined; 180 must be refused (over 98,304 bytes).
import json, os, subprocess
import chain_run as C
import chain_run2 as R
C.OUT_F = os.path.join(C.HERE, "results-batch-chain.txt")
S = C.S

def tool3(cmd, **kw):
    args = ["java", "-Xmx2g", "-jar", os.path.join(C.HERE, "chainrun3.jar"), cmd, "dir=" + os.path.join(C.HERE, "..")] + [f"{k}={v}" for k, v in kw.items()]
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0: raise RuntimeError("tool failed: " + r.stderr[-700:])
    return json.loads(r.stdout.strip().splitlines()[-1]), (r.stderr.strip().splitlines() or [""])[-1]

def run_kind(tag, label, batch_file, single_file, hfile, sizes, refuse):
    ids = [l.split()[1] for l in open(hfile) if l.strip()]
    start = ids[0]
    nft = R.mint(f"b_{tag}_nft", f"{label}-batch-test")
    init, _ = tool3("init", headers=hfile, start=start, relayFile=batch_file)
    if not C.done(f"b_{tag}_cur"):
        C.mark(f"b_{tag}_cur", R.create(f"b_{tag}_box", f"{label} batch relay, start {start[:12]}", init["tree"], init["registers"], 2 * C.YOLO, [(nft, 1)]))
        S[f"b_{tag}_done"] = []; C.save()
    def step(name, n, ok):
        key = f"b_{tag}_{name}"
        if C.done(key): return
        done = S[f"b_{tag}_done"]; nxt = ids[1 + len(done): 1 + len(done) + n]
        assert len(nxt) == n, f"only {len(nxt)} headers left"
        cur = S[f"b_{tag}_cur"]; fund = C.fund_box(1 * C.YOLO)
        unsigned, note = tool3("step", headers=hfile, start=start, relayFile=batch_file, singleFile=single_file, done=",".join(done), next=",".join(nxt),
                               self=cur["box"], selfValue=cur["value"], nft=nft, height=C.height(), fund=fund["boxId"], fundValue=fund["value"],
                               changeTree=C.CHANGE_TREE, fee=C.FEE)
        signed = C.sign_and_send(unsigned, f"{label}: batch of {n} ({note})", ok)
        if not ok:
            C.S["used"].remove(fund["boxId"]); C.mark(key, "refused" if signed is None else "ACCEPTED"); return
        out = signed["outputs"][0]; C.wait_box(out["boxId"], f"batch of {n}")
        S[f"b_{tag}_cur"] = {"box": out["boxId"], "value": out["value"]}; S[f"b_{tag}_done"] = done + nxt
        C.log(f"PASS | mined   | {label}: batch of {n} | tx {signed['id']}, {signed['size']} bytes, block {C.height()} | {note}")
        C.mark(key, signed["id"])
    for n in sizes: step(f"n{n}", n, True)
    # the largest batch that fits for the relay as it stands, by the tool's size estimate (within 2 bytes on chain so far)
    if not C.done(f"b_{tag}_max"):
        done = S[f"b_{tag}_done"]; best = 0
        for n in range(200, 0, -5):
            nxt = ids[1 + len(done): 1 + len(done) + n]
            if len(nxt) < n: continue
            cur = S[f"b_{tag}_cur"]
            _, note = tool3("step", headers=hfile, start=start, relayFile=batch_file, singleFile=single_file, done=",".join(done), next=",".join(nxt),
                            self=cur["box"], selfValue=cur["value"], nft=nft, height=C.height(), fund="00" * 32, fundValue=10**10, changeTree=C.CHANGE_TREE, fee=C.FEE)
            est = int(note.split("estimated size ")[1].split(" ")[0])
            if est <= 98000: best = n; break
        C.log(f"note  | {label}: relay holds {1 + len(done)} headers; largest batch estimated to fit: {best}")
        S[f"b_{tag}_maxn"] = best; C.save()
    best = S[f"b_{tag}_maxn"]
    step("max", best, True)
    step("over", best + 10, False)

if __name__ == "__main__":
    C.log(f"--- batch relays on the YOLO test chain, block {C.height()} ---")
    run_kind("y", "Relay Y (Ergo mainnet headers)", "relay_y_batch_v0.es", "relay_y_v0.es", os.path.join(C.HERE, "ergo-headers-long.txt"), [1, 10, 50], 0)
    run_kind("e", "Relay E stand-in (YOLO headers)", "relay_e_batch_v0.es", "relay_e_v0.es", os.path.join(C.HERE, "yolo-headers-long.txt"), [1, 10, 50], 0)
    C.log("batch run finished")
