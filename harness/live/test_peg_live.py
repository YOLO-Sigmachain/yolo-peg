#!/usr/bin/env python3
"""Tests of peg_live.py with no real node: two mock nodes (yolo and ergo) on ephemeral loopback ports, and stub
builder and signer commands that the driver runs exactly as it runs the jars (inside capped systemd-run units): the
tests replace Run.program, the function that names the child's program, and nothing else. Every key, address, phrase
and id here is a TEST value made up for the test.

Run:  python3 -I harness/live/test_peg_live.py        (from the repository root, or with any working directory)
"""

import contextlib
import fcntl
import hashlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LIVE = os.path.dirname(os.path.abspath(__file__))
TEST_PHRASE = "TESTONLY gadget orbit lumber fiscal novel ribbon tackle wisdom violin harbor cabin pepper spider nominee"
FEE_TREE = ("1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a7017300"
            "73011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def blake(b):
    return hashlib.blake2b(b, digest_size=32).digest()


def b58encode(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def test_address(prefix, tag):
    pk = b"\x02" + blake(("TEST key " + tag).encode())
    body = bytes([prefix + 1]) + pk
    return b58encode(body + blake(body)[:4]), "0008cd" + pk.hex()


def load_driver():
    import importlib.util
    spec = importlib.util.spec_from_file_location("peg_live", os.path.join(LIVE, "peg_live.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


DRV = load_driver()      # for its pure helpers (header bytes, routes, new_state); importing it does nothing
ALL_ROUTES = [m + " " + t for m, t, _, _ in DRV.ROUTES]

# A box as ErgoBox.sigmaSerializer writes it (no token indexes, registers R4 upward). Shared by the mock, which serves
# the outputs of a mined transaction, and the stub signer, which names them: their ids agree.
BOX_SRC = r'''
def vlq(n):
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def box_bytes(value, tree, height, assets, regs, txid, index):
    b = vlq(value) + bytes.fromhex(tree) + vlq(height) + bytes([len(assets)])
    for a in assets:
        b += bytes.fromhex(a["tokenId"]) + vlq(a["amount"])
    rs = sorted(regs.items())
    b += bytes([len(rs)]) + b"".join(bytes.fromhex(v) for _, v in rs)
    return b + bytes.fromhex(txid) + vlq(index)
'''
exec(BOX_SRC)


# ---------------------------------------------------------------- the mock node

class Mock:
    """A node: a payer listing, a UTXO set of real-shaped boxes, a mempool, a header chain, and a send route that
    applies a transaction (inputs spent, outputs served). Hooks let a test answer anything it likes."""

    def __init__(self, name, payer_tree):
        self.name, self.payer_tree = name, payer_tree
        self.requests = []
        self.height = 1000
        self.genesis = blake(("TEST genesis " + name).encode()).hex()
        self.block_version = 4
        self.bytes = {}          # box id -> hex bytes (in the UTXO set)
        self.spent = {}          # box id -> spending tx id (the indexer's view)
        self.mempool = set()
        self.included = {}       # tx id -> height
        self.payer = []          # (box id, value) of payer boxes
        self.assets = {}         # box id -> assets
        self.foreign = []        # (box id, value, tree): listed under the payer's address but another script
        self.check_accepts = True
        self.policy = lambda tx: self.check_accepts
        self.on_send = "mine"    # mine | drop | supersede | supersede-unmined
        self.sent_bodies = []
        self.proof = "ab" * 24
        self.bump_every = 0      # every n-th /blockchain/box/byId the chain grows a block
        self.box_calls = 0
        self.info_calls = 0
        self.info_hook = None    # f(mock) -> None, or (code, obj)
        self.get_hook = None     # f(path) -> None, or (code, obj)
        self.post_hook = None    # f(path, body) -> None, or (code, obj)
        self.raw_hook = None     # f(method, path) -> None, or (code, headers, body bytes)
        self.hdr, self.by_id, self.salt = {}, {}, 0
        self.lock = threading.Lock()
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send_raw(self, code, headers, body):
                self.send_response(code)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def reply(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_raw(code, {"Content-Type": "application/json", "Content-Length": str(len(b))}, b)

            def do_GET(self):
                with mock.lock:
                    mock.requests.append(("GET", self.path))
                    raw = mock.raw_hook("GET", self.path) if mock.raw_hook else None
                    if raw is None:
                        code, obj = mock.get(self.path)
                if raw is not None:
                    self.send_raw(*raw)
                else:
                    self.reply(code, obj)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"null")
                with mock.lock:
                    mock.requests.append(("POST", self.path))
                    raw = mock.raw_hook("POST", self.path) if mock.raw_hook else None
                    if raw is None:
                        code, obj = mock.post(self.path, body)
                if raw is not None:
                    self.send_raw(*raw)
                else:
                    self.reply(code, obj)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    # ---- headers: a chain of real-shaped headers, made on demand; a fork changes them from a height on
    def make_header(self, h, parent):
        t = ("%s %d %d" % (self.name, h, self.salt if h >= getattr(self, "fork_from", 10 ** 9) else 0)).encode()
        hj = {"version": 2, "parentId": parent, "adProofsRoot": blake(b"ad" + t).hex(), "transactionsRoot": blake(b"tx" + t).hex(),
              "stateRoot": blake(b"st" + t).hex() + "00", "timestamp": 1700000000000 + h * 120000, "extensionHash": blake(b"ex" + t).hex(),
              "nBits": 0x1d00ffff, "height": h, "votes": "000000", "unparsedBytes": "",
              "powSolutions": {"pk": "02" + blake(b"pk" + t).hex(), "n": "00" * 8}}
        hj["id"] = blake(DRV.header_bytes(hj)).hex()
        return hj

    def header_at(self, h):
        top = max(self.hdr) if self.hdr else 0
        for k in range(top + 1, h + 1):
            hj = self.make_header(k, self.hdr[k - 1]["id"] if k > 1 else "00" * 32)
            self.hdr[k] = hj
            self.by_id[hj["id"]] = hj
        return self.hdr[h]

    def fork_at(self, h):
        """Every header from height h on is replaced (the old ones stay known by id, as a node keeps a fork)."""
        self.salt += 1
        self.fork_from = h
        for k in [k for k in self.hdr if k >= h]:
            del self.hdr[k]

    # ---- boxes
    def add_box(self, tag, value, payer=True, assets=None, tree=None, height=1):
        txid = blake(("TEST tx %s %s" % (self.name, tag)).encode() + os.urandom(8)).hex()
        b = box_bytes(value, tree or self.payer_tree, height, assets or [], {}, txid, 0)
        bid = blake(b).hex()
        self.bytes[bid] = b.hex()
        if payer:
            self.payer.append((bid, value))
            self.assets[bid] = assets or []
        return bid

    def get(self, path):
        p = path.split("?")[0]
        if self.get_hook:
            r = self.get_hook(path)
            if r is not None:
                return r
        if p == "/info":
            self.info_calls += 1
            if self.info_hook:
                r = self.info_hook(self)
                if r is not None:
                    return r
            return 200, {"fullHeight": self.height, "bestFullHeaderId": self.header_at(self.height)["id"], "genesisBlockId": self.genesis,
                         "parameters": {"blockVersion": self.block_version}}
        if p.startswith("/blocks/at/"):
            h = int(p.rsplit("/", 1)[1])
            return 200, ([self.header_at(h)["id"]] if 1 <= h <= self.height else [])
        if p.startswith("/blocks/") and p.endswith("/header"):
            i = p.split("/")[2]
            return (200, dict(self.by_id[i])) if i in self.by_id else (404, {"error": 404, "reason": "not-found", "detail": None})
        if p.startswith("/blockchain/box/unspent/byAddress/"):
            out = [{"boxId": b, "value": v, "ergoTree": self.payer_tree, "assets": self.assets.get(b, []), "creationHeight": 1}
                   for b, v in self.payer if b not in self.spent]
            out += [{"boxId": b, "value": v, "ergoTree": t, "assets": [], "creationHeight": 1} for b, v, t in self.foreign if b not in self.spent]
            return 200, out
        if p.startswith("/utxo/byIdBinary/"):
            i = p.rsplit("/", 1)[1]
            return (200, {"boxId": i, "bytes": self.bytes[i]}) if i in self.bytes and i not in self.spent else (404, {"error": 404, "reason": "not-found", "detail": None})
        if p.startswith("/utxo/byId/"):
            i = p.rsplit("/", 1)[1]
            return (200, {"boxId": i}) if i not in self.spent else (404, {"error": 404, "reason": "not-found", "detail": None})
        if p.startswith("/blockchain/box/byId/"):
            self.box_calls += 1
            if self.bump_every and self.box_calls % self.bump_every == 0:
                self.height += 1
            i = p.rsplit("/", 1)[1]
            return 200, {"boxId": i, "spentTransactionId": self.spent.get(i)}
        if p.startswith("/blockchain/transaction/byId/"):
            i = p.rsplit("/", 1)[1]
            # the block it is in: the node's block at that height (a test makes the index stale with a hook)
            return (200, {"id": i, "inclusionHeight": self.included[i], "blockId": self.header_at(self.included[i])["id"]}) if i in self.included else (404, {"error": 404})
        if p.startswith("/transactions/unconfirmed/byTransactionId/"):
            i = p.rsplit("/", 1)[1]
            return (200, {"id": i}) if i in self.mempool else (404, {"error": 404})
        return 404, {"error": 404, "reason": "mock: unknown route"}

    def apply(self, body):
        self.height += 1
        for i in body["inputs"]:
            self.spent[i["boxId"]] = body["id"]
        for k, o in enumerate(body["outputs"]):
            b = box_bytes(o["value"], o["ergoTree"], o["creationHeight"], o["assets"], o["additionalRegisters"], body["id"], k)
            bid = blake(b).hex()
            self.bytes[bid] = b.hex()
            if o["ergoTree"] == self.payer_tree:
                self.payer.append((bid, o["value"]))
                self.assets[bid] = o["assets"]
        self.included[body["id"]] = self.height

    def post(self, path, body):
        if self.post_hook:
            r = self.post_hook(path, body)
            if r is not None:
                return r
        if path == "/transactions/check":
            return (200, body["id"]) if self.policy(body) else (400, {"error": 400, "reason": "bad.request", "detail": "TEST: Script reduced to false"})
        if path == "/transactions":
            self.sent_bodies.append(body)
            first, txid = body["inputs"][0]["boxId"], body["id"]
            if self.on_send == "mine":
                self.apply(body)
            elif self.on_send == "supersede":
                self.height += 1
                self.spent[first] = "ee" * 32
                self.included["ee" * 32] = self.height
            elif self.on_send == "supersede-unmined":
                self.spent[first] = "ee" * 32
            return 200, txid
        if path == "/utxo/getBoxesBinaryProof":
            return 200, self.proof
        return 404, {"error": 404}

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


ChainMock = Mock      # the real-jar test's name for it


# ---------------------------------------------------------------- stubs: they stand where the jars stand

STUB_BUILDER = r'''
import sys, json, hashlib
ctl = json.load(open(sys.argv[1]))
cmd = sys.argv[2]
open(ctl["log"], "a").write("builder " + cmd + "\n")
a = dict(x.split("=", 1) for x in sys.argv[3:])
blake = lambda b: hashlib.blake2b(b, digest_size=32).hexdigest()
if ctl.get("argLog"):
    open(ctl["argLog"], "a").write(json.dumps([cmd, a]) + "\n")
if ctl.get("builderRefuse"):
    sys.stderr.write("TEST report line\nREFUSED: TEST builder refuses " + cmd + "\n")
    sys.exit(1)
if ctl.get("builderCrash"):
    sys.stderr.write("Exception in thread main: TEST builder crash\n")
    sys.exit(1)
if cmd == "pair-check":
    print("pair-check: all hold")
    sys.exit(0)
h = int(a["height"])
self_id = blake(bytes.fromhex(a["self"])) if "self" in a else None
mint = a.get("mintFrom")
label = {"lock": "Vault", "release": "Vault", "return": "Pool", "claim": "Pool", "relay-update": "relay", "pause-set": "pause", "pause-refresh": "pause"}.get(cmd)
assets = [{"tokenId": mint, "amount": 1}] if mint else []
fund_tokens = list(ctl.get("fundTokens", []))
if cmd == "start-pool":
    assets.append({"tokenId": a["wyolo"], "amount": int(a["supply"])})
    fund_tokens.append({"tokenId": a["wyolo"], "amount": int(a["supply"])})
value = {"lock": int(a.get("amount", 0)), "claim": int(a.get("payValue", 1000000)), "pause-set": int(a.get("add", 0)),
         "relay-update": int(a.get("add", 0)) - int(a.get("take", 0))}.get(cmd, int(a["value"]) if cmd.startswith("start-") else 0)
outs = [{"value": 1000000000, "ergoTree": "00", "creationHeight": h, "assets": assets, "additionalRegisters": {}}]
if cmd == "start-relay":
    # as the builder does: the start header is the relay's tip, its id in R7, its work in R8
    outs[0]["additionalRegisters"] = {"R7": "0e20" + ctl.get("startInBox", a["start"]), "R8": "060105"}
if cmd == "claim":
    outs.append({"value": 1000000, "ergoTree": "00", "creationHeight": h, "assets": [], "additionalRegisters": {}})
if cmd == "release":
    # as the builder does: the Vault pays record n's amount (from the source Pool's returns) to payTree
    src = [l.strip() for l in open(a["srcReturns"].lstrip("@")) if l.strip()]
    outs.append({"value": int(src[int(a["n"])].rsplit(":", 1)[1]), "ergoTree": a["payTree"], "creationHeight": h, "assets": [], "additionalRegisters": {}})
refuse = a.get("expect") == "refuse"
interp = {"inputs": [{"input": label, "ok": not refuse}] if self_id else []}
if self_id and not refuse:
    interp["acceptedThroughHeight"] = h + int(ctl.get("through", 20))


# As the builder does: the relay rebuilt from its header files, start and done (the tip moves only on more work), for
# the relay-update tip note and a payout's off-best-chain note.
def hdr_info(paths):
    m = {}
    for path in paths.split(","):
        for l in open(path):
            x = l.split()
            if x:
                bs = bytes.fromhex(x[2])
                i = 1 + 32 * 3 + 33
                while bs[i] & 0x80:
                    i += 1
                i += 1 + 32
                m[x[1]] = (int(x[0]), bs[1:33].hex(), int.from_bytes(bs[i:i + 4], "big"))
    return m


def work(nb):
    size, word = nb >> 24, nb & 0x007fffff
    return word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))


def replay(m, start, done):
    cum, tip = {start: work(m[start][2])}, start
    for i in done:
        cum[i] = cum[m[i][1]] + work(m[i][2])
        if cum[i] > cum[tip]:
            tip = i
    return cum, tip


def listarg(v):
    return [l.strip() for l in open(v[1:]) if l.strip()] if v.startswith("@") else [x for x in v.split(",") if x]


notes = []
try:
    if cmd == "relay-update":
        m = hdr_info(a["headers"])
        done, nxt = listarg(a.get("done", "")), listarg(a["next"])
        _, before = replay(m, a["start"], done)
        cum2, after = replay(m, a["start"], done + nxt)
        tipnote = ("the tip moves to %s.. at %d" % (after[:16], m[after][0])) if after != before else ("the tip stays at %d" % m[before][0])
        if ctl.get("wrongTipNote"):
            tipnote = "the tip stays at 0"
        tipnote += ctl.get("tipNoteSuffix", "")
        notes.append("%d header(s), heights %d to %d; %s; the relay then holds %d headers" % (len(nxt), m[nxt[0]][0], m[nxt[-1]][0], tipnote, len(cum2)))
    if cmd in ("claim", "release") and not ctl.get("noOffNote"):
        m = hdr_info(a["relayHeaders"])
        _, x = replay(m, a["relayStart"], listarg(a.get("relayDone", "")))
        best = set()
        while x in m:
            best.add(x)
            if x == a["relayStart"]:
                break
            x = m[x][1]
        if a["header"] not in best:
            notes.append("the header is not on the relay's best chain")
except (KeyError, OSError, IndexError, ValueError):
    pass
spec = {"action": cmd, "chain": a.get("chain", "yolo"), "height": h, "expect": "refuse" if refuse else "accept",
        "interpreter": interp, "permanentlyLocked": 0, "contractInputs": 1 if self_id else 0,
        "inputs": ([{"boxId": mint, "extension": {}}] if mint else []) + ([{"boxId": self_id, "extension": {}}] if self_id else []),
        "dataInputs": [], "outputs": outs, "funding": {"value": value, "tokens": fund_tokens}, "notes": notes}
if mint:
    spec["mintFirstInput"] = mint
open(a["out"], "w").write(json.dumps(spec))
'''

STUB_SIGNER = r'''
import sys, json, hashlib
ctl = json.load(open(sys.argv[1]))
cmd = sys.argv[2]
L = open(ctl["log"], "a")
L.write("signer " + cmd + "\n")
a = dict(x.split("=", 1) for x in sys.argv[3:])
blake = lambda b: hashlib.blake2b(b, digest_size=32).hexdigest()
''' + BOX_SRC + r'''
if cmd == "proof-check":
    if ctl.get("proofRefuse"):
        sys.stderr.write("REFUSED: TEST the proof does NOT show the box\n")
        sys.exit(1)
    if ctl.get("proofCrash"):
        sys.stderr.write("ERROR: TEST NullPointerException\n")
        sys.exit(1)
    print(json.dumps({"ok": True}))
    sys.exit(0)
phrase = ""
if a.get("mnemonicStdin") == "yes":
    phrase = sys.stdin.read().strip()
    L.write("signer got a phrase of %d words\n" % len(phrase.split()))
    if ctl.get("echo"):
        sys.stderr.write("TEST stub echoes the phrase: " + phrase + "\n")
if "fundTokens" not in a:
    sys.stderr.write("REFUSED: sign: fundTokens is needed\n")
    sys.exit(1)
L.write("signer fundTokens=" + a["fundTokens"] + "\n")
L.flush()
if ctl.get("signerRefuse"):
    sys.stderr.write("REFUSED: TEST signer refuses\n")
    sys.exit(1)
if ctl.get("signerCrash"):
    sys.stderr.write("Exception in thread main java.lang.OutOfMemoryError\n")
    sys.exit(1)
spec = json.load(open(a["spec"]))
funding = [l.strip() for l in open(a["funding"]) if l.strip()]
fids = [blake(bytes.fromhex(x)) for x in funding]
fee = int(a["fee"])
spec_in = [i["boxId"] for i in spec["inputs"]]
rest = [f for f in fids if f not in spec_in]
pick = rest if (spec["funding"]["tokens"] or ctl.get("allFunding")) else rest[:1]
if ctl.get("unrelatedBox"):
    pick = [ctl["unrelatedBox"]] + [x for x in pick if x != ctl["unrelatedBox"]]
ins = spec_in + pick
outs = [dict(o) for o in spec["outputs"]]
in_tokens = [dict(t) for t in spec["funding"]["tokens"]]
if ctl.get("unrelatedBox"):
    t = {"tokenId": ctl["unrelatedToken"], "amount": ctl["unrelatedAmount"]}
    outs.append({"value": 1000000, "ergoTree": "00", "creationHeight": spec["height"], "assets": [t], "additionalRegisters": {}})
    in_tokens.append(t)
outs += [{"value": fee, "ergoTree": ctl["feeTree"], "creationHeight": spec["height"], "assets": [], "additionalRegisters": {}},
         {"value": 10000000, "ergoTree": a["payerTree"], "creationHeight": spec["height"], "assets": [], "additionalRegisters": {}}]
if ctl.get("burn"):
    in_tokens.append({"tokenId": "cc" * 32, "amount": 5})
if ctl.get("mintInInput") and spec.get("mintFirstInput"):
    in_tokens.append({"tokenId": spec["mintFirstInput"], "amount": spec.get("mintAmount", 1)})
txid = blake(json.dumps([spec, funding, ctl.get("salt", 0)]).encode())
oids = [blake(box_bytes(o["value"], o["ergoTree"], o["creationHeight"], o["assets"], o["additionalRegisters"], txid, k)) for k, o in enumerate(outs)]
total = sum(o["value"] for o in outs)
led_out = [{"boxId": oids[k], "value": o["value"], "tokens": [{"tokenId": t["tokenId"], "amount": t["amount"]} for t in o["assets"]], "whose": "x"} for k, o in enumerate(outs)]
led_in = [{"boxId": ins[0], "value": total, "tokens": in_tokens, "whose": "x"}] + [{"boxId": i, "value": 0, "tokens": [], "whose": "x"} for i in ins[1:]]
minted = spec.get("mintFirstInput")
tx = {"id": txid, "inputs": [{"boxId": i, "spendingProof": {"proofBytes": "", "extension": {}}} for i in ins], "dataInputs": [], "outputs": outs}
back = sum(o["value"] for o in spec["outputs"] if o["ergoTree"] == a["payerTree"]) if spec["action"] == "release" else 0   # a release paid to the payer
ledger = {"inputs": led_in, "outputs": led_out, "fee": fee,
          "payerNetOutflow": (0 if spec["action"] in ("split", "mint-token") else spec["funding"]["value"]) + fee - back + ctl.get("outflowDelta", 0),
          "payerTokensIn": {}, "payerTokensOut": {}, "minted": {"tokenId": minted, "amount": spec.get("mintAmount", 1)} if minted else None,
          "sizeBytes": 400, "cost": 20000, "notes": ["TEST " + phrase] if ctl.get("echo") else []}
signed = {"sendTo": "check-only" if spec["expect"] == "refuse" else "send", "txId": txid, "outputIds": oids, "firstInput": ins[0], "tx": tx,
          "ledger": ledger, "notes": ledger["notes"]}
if ctl.get("unbalance"):
    ledger["outputs"][-1]["value"] += 1
if ctl.get("feeMoved"):
    for xs in (tx["outputs"], ledger["outputs"], signed["outputIds"]):
        xs[-1], xs[-2] = xs[-2], xs[-1]
if ctl.get("feeAltered"):
    tx["outputs"][-2]["value"] += 1
if ctl.get("changeAltered"):
    tx["outputs"][-1]["ergoTree"] = "00"
if ctl.get("txIdChanged"):
    signed["txId"] = "dd" * 32
if ctl.get("firstInputChanged"):
    signed["firstInput"] = "dd" * 32
if ctl.get("txIdUpper"):
    signed["txId"] = tx["id"] = txid.upper()
if ctl.get("out0Height"):
    tx["outputs"][0]["creationHeight"] += 1
if ctl.get("sendTo"):
    signed["sendTo"] = ctl["sendTo"]
print(json.dumps(signed))
'''


class Shim:
    """Stands in for the subprocess module inside one loaded driver: records every child's argv and standard input."""
    TimeoutExpired = subprocess.TimeoutExpired

    def __init__(self, timeout=False):
        self.calls, self.timeout = [], timeout

    def run(self, argv, **kw):
        self.calls.append((list(argv), kw.get("input")))
        if self.timeout:
            raise subprocess.TimeoutExpired(argv, 3600)
        return subprocess.run(argv, **kw)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="peg-live-test-")
        self.run_dir = os.path.join(self.tmp, "run")
        os.makedirs(self.run_dir)
        self.yaddr, self.ytree = test_address(32, "yolo payer")
        self.eaddr, self.etree = test_address(0, "ergo payer")
        self.y = Mock("yolo", self.ytree)
        self.e = Mock("ergo", self.etree)
        for m in (self.y, self.e):
            for k in range(3):
                m.add_box("fund %d" % k, 10 ** 10)
        self.ctl = os.path.join(self.tmp, "ctl.json")
        self.stublog = os.path.join(self.tmp, "stub.log")
        open(self.stublog, "w").close()
        self.set_ctl()
        for n, src in (("stub_builder.py", STUB_BUILDER), ("stub_signer.py", STUB_SIGNER)):
            with open(os.path.join(self.tmp, n), "w") as f:
                f.write(src)
        for n in ("TEST-builder.jar", "TEST-signer.jar"):
            with open(os.path.join(self.tmp, n), "w") as f:
                f.write("TEST jar stand-in " + n)
        self.env_file = os.path.join(self.tmp, "test.env")
        with open(self.env_file, "w") as f:
            f.write('OTHER=1\nPEG_TEST_PHRASE="%s"\n' % TEST_PHRASE)
        os.chmod(self.env_file, 0o600)
        self.cfg = {
            "chains": {
                "yolo": {"node": self.y.url, "genesisId": self.y.genesis, "prefix": 32, "fee": 1000000, "confirmations": 1, "payerAddress": self.yaddr,
                         "keyFile": os.path.join(self.tmp, "TEST-no-such.keys")},
                "ergo": {"node": self.e.url, "genesisId": self.e.genesis, "prefix": 0, "fee": 2000000, "confirmations": 1, "payerAddress": self.eaddr,
                         "envFile": self.env_file, "envVar": "PEG_TEST_PHRASE"}},
            "ceiling": 100000000, "pauseKeyFile": os.path.join(self.tmp, "TEST-pause.keys"), "pauseUse": "1,2",
            "builderJar": os.path.join(self.tmp, "TEST-builder.jar"), "signerJar": os.path.join(self.tmp, "TEST-signer.jar"), "esDir": "unused",
            "childMemory": "256M", "childHeap": "128M", "memoryHeadroomMB": 256,
            "exclusiveWith": [], "pollSeconds": 0.05, "witnessMinutes": 0.02, "maxCandidates": 2}
        self.write_cfg()
        self.runbook([{"id": "y1", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 2000000000, "as": "mintA"}]}},
                      {"id": "e1", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000, "as": "mintB"}]}}])

    def tearDown(self):
        self.y.close()
        self.e.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fresh(self):
        self.tearDown()
        self.setUp()

    def set_ctl(self, **kw):
        c = {"log": self.stublog, "feeTree": FEE_TREE}
        c.update(kw)
        with open(self.ctl, "w") as f:
            json.dump(c, f)

    def write_cfg(self):
        with open(os.path.join(self.run_dir, "config.json"), "w") as f:
            json.dump(self.cfg, f)

    def runbook(self, steps):
        self.steps = steps
        with open(os.path.join(self.run_dir, "runbook.json"), "w") as f:
            json.dump(steps, f)

    def sha(self, name="runbook.json"):
        with open(os.path.join(self.run_dir, name), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def fsha(self, path):
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def ensure_state(self):
        """state.json as the driver writes it on a run's first command (a fresh runId); kept when it exists."""
        path = os.path.join(self.run_dir, "state.json")
        if os.path.exists(path):
            st = self.state()
            if "runId" not in st:
                st["runId"] = os.urandom(16).hex()
                self.write_state(st)
            return st
        st = DRV.new_state(self.sha())
        self.write_state(st)
        return st

    def write_state(self, st):
        with open(os.path.join(self.run_dir, "state.json"), "w") as f:
            json.dump(st, f)

    def approval(self, steps=("e1",), routes=None, **kw):
        st = self.ensure_state()
        a = {"runId": st["runId"], "runbookSha256": self.sha(), "configSha256": self.sha("config.json"),
             "builderJarSha256": self.fsha(self.cfg["builderJar"]), "signerJarSha256": self.fsha(self.cfg["signerJar"]),
             "steps": list(steps), "routes": routes if routes is not None else {k: 100 for k in ALL_ROUTES},
             "ceiling": self.cfg["ceiling"], "payerAddress": self.eaddr}
        a.update(kw)
        return a

    def approve(self, steps=("e1",), routes=None, **kw):
        self.write_approval(self.approval(steps, routes, **kw))

    def write_approval(self, a, raw=None):
        with open(os.path.join(self.run_dir, "approved.json"), "w") as f:
            f.write(raw if raw is not None else json.dumps(a))

    def patch(self, d):
        tmp, ctl = self.tmp, self.ctl

        def program(run, kind):
            return [sys.executable, "-I", os.path.join(tmp, "stub_%s.py" % kind), ctl]
        d.Run.program = program

    def driver(self):
        d = load_driver()
        self.patch(d)
        return d

    def drive(self, *args, d=None):
        d = d or self.driver()
        return d.main(["--run-dir", self.run_dir] + list(args))

    def drive_err(self, *args, d=None):
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            rc = self.drive(*args, d=d)
        return rc, out.getvalue(), err.getvalue()

    def state(self):
        with open(os.path.join(self.run_dir, "state.json")) as f:
            return json.load(f)

    def log_text(self):
        p = os.path.join(self.run_dir, "run.log")
        if not os.path.exists(p):
            return ""
        with open(p) as f:
            return f.read()

    def stub_calls(self):
        with open(self.stublog) as f:
            return [l.strip() for l in f if l.strip()]

    def posts(self, m, path="/transactions"):
        return sum(1 for mm, p in m.requests if mm == "POST" and p == path)

    def route_counts(self, m):
        out = {}
        for meth, path in m.requests:
            k = meth + " " + DRV.match_route(meth, path)
            out[k] = out.get(k, 0) + 1
        return out

    def text_of_run_dir(self):
        out = []
        for root, _, files in os.walk(self.run_dir):
            for n in files:
                with open(os.path.join(root, n), errors="replace") as f:
                    out.append((os.path.join(root, n), f.read()))
        return out

    # ---- a started peg in the state: the six contract boxes on their mocks, the run's tokens, two relays, two proofs
    def world(self):
        st = self.ensure_state()
        hdir = os.path.join(self.run_dir, "headers")
        os.makedirs(hdir, exist_ok=True)

        def relay(role, src, h):
            hj = src.header_at(h)
            path = os.path.join(hdir, role + ".txt")
            with open(path, "w") as f:
                f.write("%d %s %s main\n" % (h, hj["id"], DRV.header_bytes(hj).hex()))
            return {"file": "relay_x_v0.es", "kind": "single", "start": hj["id"], "done": [], "headerFile": path}
        st["relays"] = {"relayY": relay("relayY", self.e, 990), "relayE": relay("relayE", self.y, 990)}
        for role, m in (("vault", self.y), ("relayY", self.y), ("pauseY", self.y), ("pool", self.e), ("relayE", self.e), ("pauseE", self.e)):
            st["boxes"][role] = m.add_box(role, 5 * 10 ** 9, payer=False)
        for name, ch, amt in (("vaultNft", "yolo", 1), ("poolNft", "ergo", 1), ("relayYNft", "yolo", 1), ("relayENft", "ergo", 1),
                              ("pauseYNft", "yolo", 1), ("pauseENft", "ergo", 1), ("wyolo", "ergo", 10 ** 15)):
            st["tokens"][name] = {"id": blake(("TEST token " + name).encode()).hex(), "chain": ch, "amount": amt}
        rec = blake(bytes.fromhex(self.etree)).hex()
        st["proofs"]["pv"] = {"of": "vault", "boxId": st["boxes"]["vault"], "boxBytes": self.y.bytes[st["boxes"]["vault"]],
                              "header": self.y.header_at(991)["id"], "height": 991, "headerBytes": "", "proof": "ab", "records": [[rec, 10 ** 9]]}
        st["proofs"]["pp"] = {"of": "pool", "boxId": st["boxes"]["pool"], "boxBytes": self.e.bytes[st["boxes"]["pool"]],
                              "header": self.e.header_at(991)["id"], "height": 991, "headerBytes": "", "proof": "ab",
                              "records": [[blake(bytes.fromhex(self.ytree)).hex(), 10 ** 9]]}
        self.write_state(st)
        return st


class TestImportAndPlan(Base):
    def test_import_reads_nothing_and_calls_nothing(self):
        code = r'''
import sys, json
events = []
LIVE = sys.argv[1]
def hook(ev, args):
    if ev in ("socket.connect", "socket.getaddrinfo", "urllib.Request", "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn"):
        events.append(ev)
    elif ev == "open":
        p = str(args[0])
        ok = p.startswith(sys.base_prefix) or p.startswith(sys.prefix) or p.startswith(LIVE + "/peg_live.py") or "/__pycache__/" in p or p.endswith((".so", ".pyc"))
        if not ok:
            events.append("open " + p)
sys.addaudithook(hook)
sys.path.insert(0, LIVE)
import peg_live
print(json.dumps(events))
'''
        r = subprocess.run([sys.executable, "-I", "-c", code, LIVE], cwd=self.run_dir, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), [])
        self.assertEqual(self.y.requests + self.e.requests, [])
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "state.json")))

    def test_plan_makes_no_request_and_writes_nothing(self):
        self.approve()
        with open(os.path.join(self.run_dir, "state.json")) as f:
            before = f.read()
        rc, out, _ = self.drive_err("plan")
        self.assertEqual(rc, 0)
        self.assertEqual(self.y.requests + self.e.requests, [])
        self.assertEqual(self.stub_calls(), [])
        with open(os.path.join(self.run_dir, "state.json")) as f:
            self.assertEqual(f.read(), before)
        self.assertIn("request bound", out)

    def test_plan_prints_the_tokens_each_step_moves(self):
        self.runbook([{"id": "em", "chain": "ergo", "action": "mint-token", "expect": "mined",
                       "params": {"from": "$boxes.m", "name": "W", "decimals": 0, "amount": 777, "as": "wyolo"}},
                      {"id": "ep", "chain": "ergo", "action": "start-pool", "expect": "mined",
                       "params": {"wyolo": "$tokens.wyolo", "supply": 777, "emission": 777, "value": 1000000000, "mintFrom": "$boxes.p"}},
                      {"id": "er", "chain": "ergo", "action": "return", "expect": "mined", "params": {"amount": 55, "recipientTree": "$payer.yolo"}}])
        self.cfg["ceiling"] = 2 * 10 ** 9
        self.write_cfg()
        rc, out, _ = self.drive_err("plan")
        self.assertEqual(rc, 0)
        self.assertIn("mints 777 as wyolo", out)
        self.assertIn("payer out 777 of $tokens.wyolo", out)
        self.assertIn("payer out 55 wYOLO", out)

    def test_plan_and_status_take_no_lock_and_never_write(self):
        self.runbook(self.steps[:1])
        lk = open(os.path.join(self.run_dir, "driver.lock"), "a")
        fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            self.assertEqual(self.drive_err("plan")[0], 0)
            self.assertEqual(self.drive_err("status")[0], 0)
            self.assertFalse(os.path.exists(os.path.join(self.run_dir, "state.json")))
        finally:
            lk.close()


class TestErgoGate(Base):
    def test_no_approval_no_ergo_request_in_any_subcommand(self):
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 2)
        self.assertTrue(len(self.y.requests) > 0)          # the yolo step ran
        self.assertEqual(self.state()["steps"]["y1"]["status"], "SETTLED")
        self.assertEqual(self.e.requests, [])
        self.assertEqual(self.drive("dry", "e1"), 2)
        self.assertEqual(self.e.requests, [])
        st = self.state()
        st["steps"]["e1"] = {"status": "SENT", "txId": "aa" * 32, "firstInput": "bb" * 32, "txFile": os.path.join(self.run_dir, "x.json")}
        with open(os.path.join(self.run_dir, "x.json"), "w") as f:
            json.dump({"tx": {"id": "aa" * 32, "inputs": [{"boxId": "bb" * 32}]}}, f)
        self.write_state(st)
        self.assertEqual(self.drive("witness", "e1"), 2)
        self.assertEqual(self.e.requests, [])
        self.assertIn("no approved.json", self.log_text())

    def test_unapproved_route_is_refused_before_the_node(self):
        self.approve(routes={"GET /info": 5})
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 2)
        self.assertEqual(self.e.requests, [("GET", "/info"), ("GET", "/info")])   # the chain check, then the tip
        with open(os.path.join(self.run_dir, "requests-ergo.log")) as f:
            self.assertEqual(len(f.read().strip().splitlines()), 2)
        self.assertIn("route GET /blockchain/box/unspent/byAddress/{address} is not approved", self.log_text())

    def test_count_over_the_maximum_is_refused(self):
        self.runbook([{"id": "e1", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000}]}},
                      {"id": "e2", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000}]}}])
        routes = {k: 100 for k in ALL_ROUTES}
        routes["GET /blockchain/box/unspent/byAddress/{address}"] = 1
        self.approve(steps=("e1", "e2"), routes=routes)
        rc = self.drive("run", "--upto", "e2")
        self.assertEqual(rc, 2)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SETTLED")
        self.assertEqual(sum(1 for m, p in self.e.requests if "unspent/byAddress" in p), 1)
        self.assertEqual(self.state()["ergoRequests"]["GET /blockchain/box/unspent/byAddress/{address}"], 1)

    def test_a_route_the_witness_needs_is_checked_before_the_save_and_the_send(self):
        routes = {k: 100 for k in ("GET /info", "GET /blockchain/box/unspent/byAddress/{address}", "GET /utxo/byIdBinary/{id}",
                                   "POST /transactions/check", "POST /transactions")}
        self.runbook(self.steps[1:])
        self.approve(routes=routes)
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 2)
        self.assertFalse(any(p == "/transactions" for m, p in self.e.requests))
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "tx", "e1.json")))

    def test_a_runbook_changed_mid_run_stops_the_ergo_chain_even_when_approved_again(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        n = len(self.e.requests)
        self.runbook(self.steps[1:] + [{"id": "e2", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000}]}}])
        self.approve(steps=("e1", "e2"))
        self.assertEqual(self.drive("run", "--upto", "e2"), 2)
        self.assertIn("changed since the run began", self.log_text())
        self.assertEqual(len(self.e.requests), n)

    def test_changed_runbook_stops_the_ergo_chain(self):
        self.approve()
        self.runbook(self.steps + [{"id": "e9", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 1}]}}])
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 2)
        self.assertEqual(self.e.requests, [])
        self.assertIn("runbook changed", self.log_text())


class TestGateDetails(Base):
    def test_a_route_the_driver_does_not_know_is_refused_before_any_request(self):
        self.runbook(self.steps[1:])
        self.approve()
        r = self.driver().Run(self.run_dir)
        for method, path in (("GET", "/wallet/status"), ("POST", "/wallet/transaction/send"),
                             ("GET", "/blockchain/box/unspent/byAddress/%s?offset=0&limit=1000&sortDirection=desc&includeUnconfirmed=false&excludeMempoolSpent=true" % self.eaddr),
                             ("GET", "/utxo/byIdBinary/" + "AB" * 32)):
            with self.subTest(path=path):
                with self.assertRaises(Exception) as cm:
                    r.request("ergo", method, path, sid="e1")
                self.assertEqual(type(cm.exception).__name__, "Stop")
                self.assertIn("route refused", str(cm.exception))
        self.assertEqual(self.e.requests, [])

    def test_the_approval_checks_the_runbook_itself_not_only_the_state(self):
        """A runbook changed after the approval, with the state following it (a state from another copy of the run):
        the approval's runbookSha256 still stops every Ergo request."""
        self.runbook(self.steps[1:])
        self.approve()
        self.runbook([dict(self.steps[0], params={"outputs": [{"value": 31000000, "as": "mintB"}]})])
        st = self.state()
        st["runbookSha256"] = self.sha()
        self.write_state(st)
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertEqual(self.e.requests, [])
        self.assertIn("the runbook changed", self.log_text())

    def test_a_request_is_counted_and_saved_before_it_is_made(self):
        """A request that gets no usable answer is still in state.json and the ledger: it may have reached the node."""
        self.runbook(self.steps[1:])
        self.approve()
        self.e.raw_hook = lambda m, p: (200, {"Content-Type": "application/json", "Content-Length": "500"}, b"[") if "unspent" in p else None
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertEqual(self.state()["ergoRequests"].get("GET /blockchain/box/unspent/byAddress/{address}"), 1)
        with open(os.path.join(self.run_dir, "ledger-ergo.log")) as f:
            self.assertIn("| REQ | GET /blockchain/box/unspent/byAddress/{address} | e1", f.read())


class TestRoutesGate(Base):
    """T1: for every route, an approval holding every route but that one: the node never sees it, and every count the
    node saw is within the approval and equal to the state's count."""

    def scenario(self, name, routes):
        if name in ("A-mine", "A-drop"):
            self.runbook(self.steps[1:])
            self.e.on_send = "mine" if name == "A-mine" else "drop"
            if name == "A-mine":
                self.cfg["chains"]["ergo"]["confirmations"] = 2      # one block, never two: every witness round reads the inclusion
                self.write_cfg()
            self.approve(steps=("e1",), routes=routes)
            return self.drive("run", "--upto", "e1")
        if name == "B":
            self.runbook([{"id": "ys", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 2000000000, "as": "mintR"}]}},
                          {"id": "yr", "chain": "yolo", "action": "start-relay", "expect": "mined",
                           "params": {"role": "relayY", "file": "relay_y_v0.es", "startHeight": 990, "value": 1000000000, "mintFrom": "$boxes.mintR"}}])
            self.approve(steps=("yr",), routes=routes)
            return self.drive("run", "--upto", "yr")
        if name == "C":
            self.runbook([{"id": "ef", "chain": "ergo", "action": "fetch-proof", "expect": "checked", "params": {"of": "pool", "as": "pp"}}])
            st = self.ensure_state()
            st["boxes"]["pool"] = self.e.add_box("pool", 10 ** 10, payer=False)
            self.write_state(st)
            self.approve(steps=("ef",), routes=routes)
            return self.drive("run", "--upto", "ef")
        raise AssertionError(name)

    def check_counts(self, routes):
        seen = self.route_counts(self.e)
        st = self.state()
        for k, n in seen.items():
            self.assertLessEqual(n, routes.get(k, 0), k)
            self.assertEqual(n, st["ergoRequests"].get(k, 0), k)
        return seen

    def test_controls_reach_every_route(self):
        union = set()
        for name in ("A-mine", "A-drop", "B", "C"):
            self.fresh()
            routes = {k: 1000 for k in ALL_ROUTES}
            self.scenario(name, routes)
            union |= set(self.check_counts(routes))
        self.assertEqual(union, set(ALL_ROUTES))

    def test_each_route_left_out_is_never_seen(self):
        where = {"GET /blocks/at/{height}": ["B"], "GET /blocks/{id}/header": ["B"], "POST /utxo/getBoxesBinaryProof": ["C"],
                 "GET /info": ["A-mine", "B", "C"]}
        for key in ALL_ROUTES:
            for name in where.get(key, ["A-mine", "A-drop"]):
                with self.subTest(route=key, scenario=name):
                    self.fresh()
                    routes = {k: 1000 for k in ALL_ROUTES if k != key}
                    rc = self.scenario(name, routes)
                    self.assertEqual(rc, 2)
                    seen = self.check_counts(routes)
                    self.assertNotIn(key, seen)


class TestApprovalShape(Base):
    """T2: an Ergo step missing from steps makes no Ergo request; a malformed or stale approval is refused."""

    def test_a_step_not_in_steps_makes_no_ergo_request(self):
        self.runbook(self.steps + [{"id": "e10", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000}]}}])
        self.approve(steps=("e10",))
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertEqual(self.e.requests, [])

    def test_malformed_or_stale_approvals_are_refused(self):
        def bad(**kw):
            def f(a):
                a.update(kw)
                return a
            return f
        cases = {
            "steps as a string (a substring would match)": bad(steps="e10,e1x,e1"),
            "a route count of true": lambda a: dict(a, routes=dict(a["routes"], **{"GET /info": True})),
            "a negative route count": lambda a: dict(a, routes=dict(a["routes"], **{"GET /info": -1})),
            "a fractional route count": lambda a: dict(a, routes=dict(a["routes"], **{"GET /info": 2.5})),
            "routes as a list": bad(routes=["GET /info"]),
            "an unknown route": lambda a: dict(a, routes=dict(a["routes"], **{"GET /wallet/status": 1})),
            "a short runbook sha": lambda a: dict(a, runbookSha256=a["runbookSha256"][:40]),
            "another run's runId": bad(runId="ff" * 16),
            "another config's sha": bad(configSha256="00" * 32),
            "another builder jar's sha": bad(builderJarSha256="00" * 32),
            "another signer jar's sha": bad(signerJarSha256="00" * 32),
            "a ceiling of true": bad(ceiling=True),
            "another ceiling": bad(ceiling=100000001),
            "another payer": bad(payerAddress=test_address(0, "someone else")[0]),
            "no configSha256": lambda a: {k: v for k, v in a.items() if k != "configSha256"},
            "no runId": lambda a: {k: v for k, v in a.items() if k != "runId"},
        }
        for name, f in cases.items():
            with self.subTest(case=name):
                self.fresh()
                self.runbook(self.steps[1:])
                self.write_approval(f(self.approval()))
                self.assertEqual(self.drive("run", "--upto", "e1"), 2)
                self.assertEqual(self.e.requests, [])
        self.fresh()
        self.runbook(self.steps[1:])
        self.ensure_state()
        self.write_approval(None, raw="{not json")
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertEqual(self.e.requests, [])

    def test_config_or_jar_changed_after_the_approval_stops_the_ergo_chain(self):
        for change in ("config", "jar"):
            with self.subTest(change=change):
                self.fresh()
                self.runbook(self.steps[1:])
                self.approve()
                if change == "config":
                    self.cfg["pollSeconds"] = 0.06
                    self.write_cfg()
                else:
                    with open(self.cfg["signerJar"], "a") as f:
                        f.write("changed")
                self.assertEqual(self.drive("run", "--upto", "e1"), 2)
                self.assertEqual(self.e.requests, [])
                self.assertIn("not the one approved", self.log_text())


class TestSends(Base):
    def test_yolo_and_ergo_steps_settle_and_are_recorded(self):
        self.approve()
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 0)
        st = self.state()
        self.assertEqual(st["steps"]["e1"]["status"], "SETTLED")
        self.assertTrue(st["steps"]["e1"]["booked"])
        self.assertIn("mintA", st["boxes"])
        self.assertIn(st["boxes"]["mintB"], st["reserved"])
        self.assertEqual(st["outflow"]["ergo"], 2000000)
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, "tx", "e1.json")))
        with open(os.path.join(self.run_dir, "record.txt")) as f:
            self.assertEqual(len(f.read().strip().splitlines()), 2)
        self.assertIn("signer got a phrase of 15 words", self.stub_calls())

    def test_refuse_expected_step_goes_to_check_only(self):
        pb = self.e.add_box("pause", 10 ** 9, payer=False)
        self.runbook([{"id": "p1", "chain": "ergo", "action": "pause-set", "expect": "refused", "params": {"role": "pauseE", "until": "$tip+10"}}])
        st = self.ensure_state()
        st["boxes"]["pauseE"] = pb
        self.write_state(st)
        self.approve(steps=("p1",))
        self.e.check_accepts = False
        rc = self.drive("run", "--upto", "p1")
        self.assertEqual(rc, 0)
        st = self.state()
        self.assertEqual(st["steps"]["p1"]["status"], "REFUSED-OK")
        self.assertIn("Script reduced to false", st["steps"]["p1"]["reason"])
        self.assertFalse(any(p == "/transactions" for m, p in self.e.requests))

    def test_a_check_that_accepts_a_refuse_expected_step_stops_the_run(self):
        pb = self.y.add_box("pause", 10 ** 9, payer=False)
        self.runbook([{"id": "p1", "chain": "yolo", "action": "pause-set", "expect": "refused", "params": {"role": "pauseY", "until": "$tip+10"}},
                      {"id": "y2", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 1000000000}]}}])
        st = self.ensure_state()
        st["boxes"]["pauseY"] = pb
        self.write_state(st)
        self.y.check_accepts = True
        rc = self.drive("run", "--upto", "y2")
        self.assertEqual(rc, 2)
        self.assertFalse(any(p == "/transactions" for m, p in self.y.requests))
        self.assertNotIn("y2", self.state()["steps"])
        self.assertIn("THE NODE ACCEPTED A TRANSACTION THAT MUST BE REFUSED", self.log_text())

    def test_the_ceiling_stops_the_run_before_the_send(self):
        self.runbook([{"id": "e1", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000}]}},
                      {"id": "e2", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000}]}}])
        self.cfg["ceiling"] = 3000000
        self.write_cfg()
        self.approve(steps=("e1", "e2"))
        rc = self.drive("run", "--upto", "e2")
        self.assertEqual(rc, 2)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SETTLED")
        self.assertEqual(sum(1 for m, p in self.e.requests if p == "/transactions"), 1)
        self.assertNotIn("txId", self.state()["steps"].get("e2", {}))
        self.assertIn("above the ceiling", self.log_text())

    def test_outflow_unlike_the_plan_stops_the_send(self):
        self.set_ctl(outflowDelta=5000000)
        self.runbook(self.steps[1:])
        self.approve()
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 2)
        self.assertFalse(any(p == "/transactions" for m, p in self.e.requests))
        self.assertIn("is not the planned", self.log_text())

    def test_an_exclusive_process_stops_a_send(self):
        marker = "peg-TEST-exclusive-" + os.urandom(4).hex()
        p = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(60)", marker])
        try:
            self.cfg["exclusiveWith"] = [marker]
            self.write_cfg()
            self.runbook(self.steps[1:])
            self.approve()
            rc = self.drive("run", "--upto", "e1")
        finally:
            p.kill()
            p.wait()
        self.assertEqual(rc, 2)
        self.assertFalse(any(q == "/transactions" for m, q in self.e.requests))
        self.assertIn("another program that uses the paying wallet is running", self.log_text())

    def test_superseded_stops_the_run(self):
        self.e.on_send = "supersede"
        self.approve()
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 2)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SUPERSEDED")
        calls, sends = len(self.stub_calls()), self.posts(self.e)
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)        # never built again
        self.assertEqual(len(self.stub_calls()), calls)
        self.assertEqual(self.posts(self.e), sends)
        self.assertIn("e1 is SUPERSEDED", self.log_text())

    def test_pending_waits_and_never_claims_a_fate(self):
        self.e.on_send = "drop"
        self.approve()
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 3)
        self.assertIn(self.state()["steps"]["e1"]["status"], ("SENT", "SENDING"))

    def test_child_failures_are_named_honestly(self):
        """D16: 'refused' only when the child said REFUSED:; otherwise 'did not complete (exit N)'."""
        for flag, words in (("signerRefuse", "signer for y1: refused: TEST signer refuses"),
                            ("signerCrash", "signer for y1: did not complete (exit 1): Exception in thread main")):
            with self.subTest(flag=flag):
                self.fresh()
                self.runbook(self.steps[:1])
                self.set_ctl(**{flag: True})
                self.assertEqual(self.drive("run", "--upto", "y1"), 2)
                self.assertIn(words, self.log_text())
                self.assertEqual(self.posts(self.y), 0)
        for flag, words in (("builderRefuse", "builder pause-set for p1: refused: TEST builder refuses"),
                            ("builderCrash", "builder pause-set for p1: did not complete (exit 1)")):
            with self.subTest(flag=flag):
                self.fresh()
                self.runbook([{"id": "p1", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+10"}}])
                st = self.ensure_state()
                st["boxes"]["pauseY"] = self.y.add_box("pause", 10 ** 9, payer=False)
                self.write_state(st)
                self.set_ctl(**{flag: True})
                self.assertEqual(self.drive("run", "--upto", "p1"), 2)
                self.assertIn(words, self.log_text())

    def test_a_tip_that_moved_before_signing_or_sending_stops_and_a_later_run_rebuilds(self):
        """D14: the tip is read again before signing and before the send."""
        for at, signed in ((3, 0), (4, 1)):        # /info calls: the chain check, the build tip, before signing, before the send
            with self.subTest(info_call=at):
                self.fresh()
                self.runbook(self.steps[:1])
                calls = {"n": 0}

                def hook(m, at=at):
                    calls["n"] += 1
                    if calls["n"] == at:
                        m.height += 5
                    return None
                self.y.info_hook = hook
                self.assertEqual(self.drive("run", "--upto", "y1"), 2)
                self.assertIn("no longer within", self.log_text())
                self.assertEqual(self.posts(self.y), 0)
                self.assertEqual(self.state()["steps"].get("y1", {"status": "NEW"})["status"], "NEW")
                self.assertFalse(os.path.exists(os.path.join(self.run_dir, "tx", "y1.json")))
                self.assertEqual(sum(1 for c in self.stub_calls() if c == "signer sign"), signed)
                self.y.info_hook = None
                self.assertEqual(self.drive("run", "--upto", "y1"), 0)
                self.assertEqual(self.state()["steps"]["y1"]["status"], "SETTLED")


class TestSignedLedger(Base):
    """T3 and D5: the driver's own look at what the signer printed. Each must stop with no send."""

    def test_ledger_tampering_stops_with_no_send(self):
        flags = {"burn": "never burned", "unbalance": "value in is not value out", "feeMoved": "the change is not last",
                 "feeAltered": "not the configured fee", "changeAltered": "the change is not last", "txIdChanged": "transaction id or first input",
                 "firstInputChanged": "transaction id or first input", "sendTo": "it is never sent",
                 "txIdUpper": "transaction id or first input is not 64 hex"}
        for flag, words in flags.items():
            with self.subTest(flag=flag):
                self.fresh()
                self.runbook(self.steps[1:])
                self.approve()
                self.set_ctl(**{flag: "check-only" if flag == "sendTo" else True})
                self.assertEqual(self.drive("run", "--upto", "e1"), 2)
                self.assertIn(words, self.log_text())
                self.assertEqual(self.posts(self.e), 0)

    def test_a_minted_token_an_input_already_holds_stops_with_no_send(self):
        self.runbook([{"id": "ys", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 2000000000, "as": "mintA"}]}},
                      {"id": "ym", "chain": "yolo", "action": "mint-token", "expect": "mined",
                       "params": {"from": "$boxes.mintA", "name": "T", "decimals": 0, "amount": 5, "as": "tok"}}])
        self.assertEqual(self.drive("run", "--upto", "ys"), 0)
        sends = self.posts(self.y)
        self.set_ctl(mintInInput=True)
        self.assertEqual(self.drive("run", "--upto", "ym"), 2)
        self.assertIn("the minted token is not the first input's id", self.log_text())
        self.assertEqual(self.posts(self.y), sends)

    def test_a_refuse_expected_step_the_signer_marks_send_is_never_sent(self):
        self.runbook([{"id": "p1", "chain": "ergo", "action": "pause-set", "expect": "refused", "params": {"role": "pauseE", "until": "$tip+10"}}])
        st = self.ensure_state()
        st["boxes"]["pauseE"] = self.e.add_box("pause", 10 ** 9, payer=False)
        self.write_state(st)
        self.approve(steps=("p1",))
        self.set_ctl(sendTo="send")
        self.assertEqual(self.drive("run", "--upto", "p1"), 2)
        self.assertIn("did not mark it check-only", self.log_text())
        self.assertEqual(self.posts(self.e), 0)
        self.assertEqual(self.posts(self.e, "/transactions/check"), 0)

    def test_an_unrelated_token_moved_out_of_the_payer_stops(self):
        prize = blake(b"TEST valuable token").hex()
        box = self.e.add_box("prize", 10 ** 12, assets=[{"tokenId": prize, "amount": 7}])
        self.runbook([{"id": "e1", "chain": "ergo", "action": "split", "expect": "mined",
                       "params": {"outputs": [{"value": 30000000}], "allowTokenFunding": True}}])
        self.approve()
        self.set_ctl(unrelatedBox=box, unrelatedToken=prize, unrelatedAmount=7)
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertIn("which this run did not mint on ergo", self.log_text())
        self.assertEqual(self.posts(self.e), 0)

    def test_a_spec_asking_the_funding_for_an_unrelated_token_is_never_signed(self):
        self.runbook([{"id": "yl", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo"}}])
        self.world()
        self.set_ctl(fundTokens=[{"tokenId": blake(b"TEST other token").hex(), "amount": 5}])
        self.assertEqual(self.drive("run", "--upto", "yl"), 2)
        self.assertIn("which this run did not mint on yolo; not signed", self.log_text())
        self.assertNotIn("signer sign", self.stub_calls())

    def test_start_pool_takes_only_the_run_minted_wyolo(self):
        def book(tokens):
            self.fresh()
            self.runbook([{"id": "ep", "chain": "ergo", "action": "start-pool", "expect": "mined",
                           "params": {"wyolo": "$tokens.wyolo", "supply": 777, "emission": 777, "value": 1000000000, "mintFrom": "$boxes.mp"}}])
            st = self.ensure_state()
            st["tokens"] = tokens
            st["boxes"]["mp"] = self.e.add_box("mint pool", 2 * 10 ** 9)
            st["reserved"] = [st["boxes"]["mp"]]
            self.e.add_box("wyolo box", 10 ** 9, assets=[{"tokenId": blake(b"TEST w").hex(), "amount": 777}])
            self.write_state(st)
            self.cfg["ceiling"] = 2 * 10 ** 9
            self.write_cfg()
            self.approve(steps=("ep",))
        w = blake(b"TEST w").hex()
        for name, tokens in (("not minted by the run", {}), ("minted on yolo", {"wyolo": {"id": w, "chain": "yolo", "amount": 777}}),
                             ("amount not the supply", {"wyolo": {"id": w, "chain": "ergo", "amount": 778}})):
            with self.subTest(case=name):
                book(tokens)
                self.assertEqual(self.drive("run", "--upto", "ep"), 2)
                self.assertIn("is not a token this run minted on ergo", self.log_text())
                self.assertEqual(self.stub_calls(), [])
        book({"wyolo": {"id": w, "chain": "ergo", "amount": 777}})
        self.assertEqual(self.drive("run", "--upto", "ep"), 0)
        self.assertIn("signer fundTokens=%s:777" % w, self.stub_calls())
        st = self.state()
        self.assertEqual(st["tokens"]["poolNft"], {"id": st["boxes"]["mp"], "chain": "ergo", "amount": 1})


class TestDry(Base):
    """T4 and D10: dry never sends."""

    def test_dry_with_full_approval_checks_and_sends_nothing(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.assertEqual(self.drive("dry", "e1"), 0)
        self.assertEqual(self.posts(self.e, "/transactions/check"), 1)
        self.assertEqual(self.posts(self.e), 0)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "NEW")
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "tx")))

    def test_dry_on_a_step_in_flight_is_refused_and_sends_nothing(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "e1"), 3)
        n0, r0 = self.posts(self.e), len(self.e.requests)
        self.e.on_send = "mine"
        rc, _, err = self.drive_err("dry", "e1")
        self.assertEqual(rc, 1)
        self.assertIn("in flight; use witness", err)
        self.assertEqual(self.posts(self.e), n0)
        self.assertEqual(len(self.e.requests), r0)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SENT")

    def test_dry_of_a_refuse_expected_step_goes_to_the_check_route_only(self):
        self.runbook([{"id": "p1", "chain": "ergo", "action": "pause-set", "expect": "refused", "params": {"role": "pauseE", "until": "$tip+10"}}])
        st = self.ensure_state()
        st["boxes"]["pauseE"] = self.e.add_box("pause", 10 ** 9, payer=False)
        self.write_state(st)
        self.approve(steps=("p1",))
        self.e.check_accepts = False
        self.assertEqual(self.drive("dry", "p1"), 0)
        self.assertEqual(self.posts(self.e, "/transactions/check"), 1)
        self.assertEqual(self.posts(self.e), 0)
        self.assertEqual(self.state()["steps"]["p1"]["status"], "NEW")


class TestChainSteps(Base):
    """T5: relay-feed, wait-depth, fetch-proof, lock, claim, return and release against the mocks' chains."""

    def feed(self, **params):
        p = {"role": "relayE", "proof": "pv", "depth": 1, "maxUpdates": 10}
        p.update(params)
        self.runbook([{"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined", "params": p},
                      {"id": "ew", "chain": "ergo", "action": "wait-depth", "expect": "checked", "params": {"role": "relayE", "proof": "pv", "depth": p["depth"]}}])
        self.world()
        self.approve(steps=("ef", "ew"))

    def test_relay_feed_by_work_ends_when_deep_enough(self):
        self.feed(depth=3)
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        st = self.state()
        self.assertEqual(st["steps"]["ef"]["status"], "DONE")
        self.assertEqual(len(st["steps"]["ef"]["subs"]), 4)                 # 991 to 994: three blocks of work on top of 991
        self.assertEqual(len(st["relays"]["relayE"]["done"]), 4)
        self.assertTrue(all(st["steps"][x]["booked"] for x in st["steps"]["ef"]["subs"]))
        self.assertIn(st["boxes"]["relayE"], self.e.bytes)
        self.assertEqual(self.drive("run", "--upto", "ew"), 0)
        self.assertEqual(self.state()["steps"]["ew"]["status"], "DONE")

    def test_relay_feed_waits_for_headers_then_resumes(self):
        self.feed(depth=2)
        self.y.height = 993                    # the source has 991 past its lag of 2, no more
        self.assertEqual(self.drive("run", "--upto", "ef"), 3)
        self.assertEqual(len(self.state()["steps"]["ef"]["subs"]), 1)
        self.y.height = 1000
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        self.assertEqual(len(self.state()["steps"]["ef"]["subs"]), 3)
        self.assertEqual(sum(1 for c in self.stub_calls() if c == "builder relay-update"), 3)

    def test_relay_feed_stops_at_max_updates(self):
        self.feed(depth=50, maxUpdates=2)
        self.assertEqual(self.drive("run", "--upto", "ef"), 2)
        self.assertIn("maxUpdates", self.log_text())
        self.assertEqual(len(self.state()["steps"]["ef"]["subs"]), 2)

    def test_relay_feed_stops_at_a_fork_at_its_tip(self):
        self.feed(depth=50, maxUpdates=2)
        self.assertEqual(self.drive("run", "--upto", "ef"), 2)
        self.y.fork_at(992)
        p = dict(self.steps[0]["params"], maxUpdates=5)
        self.runbook([dict(self.steps[0], params=p)])
        st = self.state()
        st["runbookSha256"] = self.sha()
        self.write_state(st)
        self.approve(steps=("ef",))
        self.assertEqual(self.drive("run", "--upto", "ef"), 2)
        self.assertIn("a fork", self.log_text())
        self.assertEqual(len(self.state()["steps"]["ef"]["subs"]), 2)

    def test_relay_feed_resumes_an_update_in_flight_without_rebuilding_it(self):
        self.feed(depth=1)
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "ef"), 3)
        self.e.on_send = "mine"
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        self.assertEqual(sum(1 for c in self.stub_calls() if c == "builder relay-update"), 2)
        self.assertEqual(len(self.state()["steps"]["ef"]["subs"]), 2)

    def test_a_relay_update_that_did_not_settle_stops_the_feed(self):
        self.feed(depth=5)
        self.e.on_send = "supersede"
        self.assertEqual(self.drive("run", "--upto", "ef"), 2)
        self.e.on_send = "mine"
        self.assertEqual(self.drive("run", "--upto", "ef"), 2)
        st = self.state()
        self.assertEqual(st["steps"]["ef"]["subs"], ["ef.1"])
        self.assertEqual(st["steps"]["ef.1"]["status"], "SUPERSEDED")
        self.assertEqual(sum(1 for c in self.stub_calls() if c == "builder relay-update"), 1)

    def test_a_settled_unbooked_relay_update_is_booked_before_the_feed_goes_on(self):
        self.feed(depth=1)
        d = self.driver()

        def boom(run, role, sub):
            raise KeyboardInterrupt("TEST killed after SETTLED was saved")
        d.Run.relay_settled = boom
        with self.assertRaises(KeyboardInterrupt):
            self.drive("run", "--upto", "ef", d=d)
        st = self.state()
        self.assertEqual(st["steps"]["ef.1"]["status"], "SETTLED")
        self.assertFalse(st["steps"]["ef.1"].get("booked"))
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        st = self.state()
        self.assertEqual(len(st["relays"]["relayE"]["done"]), 2)
        self.assertEqual(len(set(st["relays"]["relayE"]["done"])), 2)

    def test_wait_depth_on_a_short_relay_stops_with_no_request(self):
        self.feed(depth=3)
        self.assertEqual(self.drive_err("dry", "ew")[0], 1)      # dry is for a transaction step
        st = self.state()
        st["steps"]["ef"] = {"status": "DONE"}
        self.write_state(st)
        codes = [self.drive("run", "--upto", "ew") for _ in range(3)]
        self.assertEqual(codes, [2, 2, 2])
        self.assertEqual(self.e.requests, [])
        self.assertIn("extend relay-feed", self.log_text())

    def test_wait_depth_on_a_relay_that_holds_the_header_but_is_too_shallow_stops(self):
        self.runbook([{"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayE", "proof": "pv", "depth": 1, "maxUpdates": 10}},
                      {"id": "ew", "chain": "ergo", "action": "wait-depth", "expect": "checked", "params": {"role": "relayE", "proof": "pv", "depth": 5}}])
        self.world()
        self.approve(steps=("ef", "ew"))
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        n = len(self.e.requests)
        self.assertEqual(self.drive("run", "--upto", "ew"), 2)
        self.assertIn("not deep enough (", self.log_text())
        self.assertIn("extend relay-feed", self.log_text())
        self.assertEqual(len(self.e.requests), n)
        self.assertNotEqual(self.state()["steps"].get("ew", {}).get("status"), "DONE")

    def test_the_plan_bound_for_wait_depth_and_relay_feed_holds(self):
        self.feed(depth=3)
        r = load_driver().Run(self.run_dir, writable=False)
        plan = {}
        for s in r.runbook:
            for k, n in r.request_plan(s).get("ergo", {}).items():
                plan[k] = plan.get(k, 0) + n
        self.approve(steps=("ef", "ew"), routes=plan)
        self.assertEqual(self.drive("run", "--upto", "ew"), 0)
        for k, n in self.route_counts(self.e).items():
            self.assertLessEqual(n, plan.get(k, 0), k)

    def fetch(self):
        self.runbook([{"id": "yf", "chain": "yolo", "action": "fetch-proof", "expect": "checked", "params": {"of": "vault", "as": "pv2"}}])
        st = self.world()
        return st["boxes"]["vault"]

    def test_fetch_proof_records_the_proof_at_the_tip(self):
        self.fetch()
        self.assertEqual(self.drive("run", "--upto", "yf"), 0)
        pr = self.state()["proofs"]["pv2"]
        self.assertEqual(pr["header"], self.y.header_at(self.y.height)["id"])
        self.assertEqual(pr["proof"], self.y.proof)

    def test_fetch_proof_tries_again_when_the_tip_moves_and_stops_after_three(self):
        self.fetch()
        calls = {"n": 0}

        def moving(m):
            calls["n"] += 1
            if calls["n"] >= 3 and calls["n"] % 2 == 1:      # every second tip read of an attempt sees a new block
                m.height += 1
            return None
        self.y.info_hook = moving
        self.assertEqual(self.drive("run", "--upto", "yf"), 2)
        self.assertIn("the tip moved during three proof calls", self.log_text())
        self.fresh()
        self.fetch()
        calls["n"] = 0

        def once(m):
            calls["n"] += 1
            if calls["n"] == 3:
                m.height += 1
            return None
        self.y.info_hook = once
        self.assertEqual(self.drive("run", "--upto", "yf"), 0)
        self.assertIn("the tip moved during the proof call", self.log_text())

    def test_fetch_proof_stops_on_wrong_box_or_header_bytes_or_a_failing_check(self):
        box = self.fetch()
        self.y.bytes[box] = "00" + self.y.bytes[box][2:]
        self.assertEqual(self.drive("run", "--upto", "yf"), 2)
        self.assertIn("do not hash to its id", self.log_text())
        self.fresh()
        self.fetch()
        tip = self.y.header_at(self.y.height)
        self.y.by_id[tip["id"]] = dict(tip, timestamp=tip["timestamp"] + 1)
        self.assertEqual(self.drive("run", "--upto", "yf"), 2)
        self.assertIn("does not hash to its id", self.log_text())
        for flag, words in (("proofRefuse", "does not verify against header"), ("proofCrash", "the proof check did not complete (exit 1)")):
            with self.subTest(flag=flag):
                self.fresh()
                self.fetch()
                self.set_ctl(**{flag: True})
                self.assertEqual(self.drive("run", "--upto", "yf"), 2)
                self.assertIn(words, self.log_text())
                self.assertNotIn("pv2", self.state()["proofs"])

    def test_lock_claim_return_release_through_the_stub_signer(self):
        self.runbook([{"id": "yl", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo"}},
                      {"id": "ec", "chain": "ergo", "action": "claim", "expect": "mined", "params": {"n": 0, "proof": "pv", "payTree": "$payer.ergo"}},
                      {"id": "er", "chain": "ergo", "action": "return", "expect": "mined", "params": {"amount": 500000000, "recipientTree": "$payer.yolo"}},
                      {"id": "yr", "chain": "yolo", "action": "release", "expect": "mined", "params": {"n": 0, "proof": "pp", "payTree": "$payer.yolo"}}])
        st0 = self.world()
        self.approve(steps=("ec", "er"))
        self.assertEqual(self.drive("run", "--upto", "yr"), 0)
        st = self.state()
        for sid in ("yl", "ec", "er", "yr"):
            self.assertEqual(st["steps"][sid]["status"], "SETTLED", sid)
            self.assertTrue(st["steps"][sid]["booked"], sid)
        self.assertEqual(st["records"]["vault"]["locks"], [[blake(bytes.fromhex(self.etree)).hex(), 1000000000]])
        self.assertEqual(st["records"]["pool"]["returns"], [[blake(bytes.fromhex(self.ytree)).hex(), 500000000]])
        self.assertEqual(len(st["records"]["pool"]["paid"]), 1)
        self.assertEqual(len(st["records"]["vault"]["paid"]), 1)
        for role, m in (("vault", self.y), ("pool", self.e)):
            self.assertNotEqual(st["boxes"][role], st0["boxes"][role])
            self.assertIn(st["boxes"][role], m.bytes)
        self.assertIn("payment-ec", st["boxes"])
        with open(os.path.join(self.run_dir, "record.txt")) as f:
            self.assertEqual(len(f.read().strip().splitlines()), 4)


class TestWitness(Base):
    """T6 and D3/D4: fates only from the chain, and what settled is booked."""

    def test_settled_needs_its_confirmations(self):
        self.cfg["chains"]["ergo"]["confirmations"] = 2
        self.write_cfg()
        self.runbook(self.steps[1:])
        self.approve()
        self.e.bump_every = 2
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        self.assertIn("1 of 2 confirmations", self.log_text())
        t = self.state()["steps"]["e1"]
        self.assertEqual(t["status"], "SETTLED")
        self.assertEqual(self.e.height - t["block"] + 1, 2)

    def test_superseded_needs_the_other_transaction_confirmed(self):
        self.cfg["chains"]["ergo"]["confirmations"] = 2
        self.write_cfg()
        self.runbook(self.steps[1:])
        self.approve()
        self.e.on_send = "supersede"
        self.e.bump_every = 2
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertIn("1 of 2 confirmations; watching", self.log_text())
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SUPERSEDED")

    def test_a_box_the_indexer_does_not_know_yet_is_no_fate(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.e.on_send = "drop"
        self.e.get_hook = lambda path: (404, {"error": 404, "reason": "not-found", "detail": None}) if path.startswith("/blockchain/box/byId/") else None
        self.assertEqual(self.drive("run", "--upto", "e1"), 3)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SENT")

    def test_an_input_spent_in_the_utxo_set_but_not_yet_indexed_is_not_rebroadcast(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.e.on_send = "drop"
        first = {}

        def lag(path):
            if path.startswith("/utxo/byId/") and first.get("id") and path.endswith(first["id"]):
                return 404, {"error": 404, "reason": "not-found", "detail": None}
            return None

        def post(path, body):
            if path == "/transactions":
                first["id"] = body["inputs"][0]["boxId"]
            return None
        self.e.get_hook, self.e.post_hook = lag, post
        self.assertEqual(self.drive("run", "--upto", "e1"), 3)
        self.assertEqual(self.posts(self.e), 1)                       # the send, and no rebroadcast
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SENT")

    def test_a_spender_not_in_a_block_is_no_fate(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.e.on_send = "supersede-unmined"
        self.assertEqual(self.drive("run", "--upto", "e1"), 3)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SENT")
        self.assertEqual(self.drive("witness", "e1"), 2)

    def test_refused_rebroadcasts_decide_nothing_and_a_late_landing_is_seen(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "e1"), 3)
        self.e.post_hook = lambda path, body: (400, {"error": 400, "reason": "bad.request", "detail": "TEST: mempool full"}) if path == "/transactions" else None
        rc, out, _ = self.drive_err("witness", "e1")
        self.assertEqual(rc, 2)
        t = self.state()["steps"]["e1"]
        self.assertEqual(t["status"], "SENT")
        self.assertGreaterEqual(t["refusals"], 3)
        self.assertIn("e1: PENDING", out)
        self.e.spent[t["firstInput"]] = t["txId"]
        self.e.height += 5
        self.e.included[t["txId"]] = self.e.height - 3
        rc, out, _ = self.drive_err("witness", "e1")
        self.assertEqual(rc, 0)
        self.assertIn("e1: SETTLED", out)
        t = self.state()["steps"]["e1"]
        self.assertEqual(t["status"], "SETTLED")
        self.assertTrue(t["booked"])
        self.assertIn(self.state()["boxes"]["mintB"], self.state()["reserved"])

    def lock_world(self, through=3):
        self.runbook([{"id": "yl", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo"}}])
        self.world()
        self.set_ctl(through=through)

    def test_expired_only_past_the_accepted_height_unspent_and_out_of_the_mempool(self):
        self.lock_world()
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "yl"), 3)
        t = self.state()["steps"]["yl"]
        self.assertEqual(t["acceptedThroughHeight"], self.y.height + 3)
        self.assertEqual(t["freshnessBound"], self.y.height + 80)       # the spec's height plus the Vault's freshness
        # past how far the builder looked, but a node can still accept it: not EXPIRED
        self.y.height = t["acceptedThroughHeight"] + 1
        self.assertEqual(self.drive("witness", "yl"), 2)
        self.assertEqual(self.state()["steps"]["yl"]["status"], "SENT")
        self.y.height = t["freshnessBound"]
        self.assertEqual(self.drive("witness", "yl"), 2)
        self.assertEqual(self.state()["steps"]["yl"]["status"], "SENT")
        self.y.height = t["freshnessBound"] + 1
        self.y.mempool.add(t["txId"])
        self.assertEqual(self.drive("witness", "yl"), 2)
        self.assertEqual(self.state()["steps"]["yl"]["status"], "SENT")
        self.y.mempool.clear()
        self.assertEqual(self.drive("witness", "yl"), 2)
        self.assertEqual(self.state()["steps"]["yl"]["status"], "EXPIRED")
        self.assertEqual(self.drive("run", "--upto", "yl"), 2)
        self.assertIn("yl is EXPIRED", self.log_text())

    def test_a_transaction_of_payer_boxes_only_never_expires(self):
        self.runbook(self.steps[:1])
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "y1"), 3)
        self.y.height += 5000
        self.assertEqual(self.drive("witness", "y1"), 2)
        self.assertEqual(self.state()["steps"]["y1"]["status"], "SENT")

    def mint_world(self):
        self.runbook([{"id": "ys", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 2000000000, "as": "mintA"}]}},
                      {"id": "ym", "chain": "yolo", "action": "mint-token", "expect": "mined",
                       "params": {"from": "$boxes.mintA", "name": "T", "decimals": 0, "amount": 5, "as": "tok"}}])
        self.assertEqual(self.drive("run", "--upto", "ys"), 0)

    def test_settled_but_unbooked_is_booked_on_the_next_run(self):
        for code in (500, 404):
            with self.subTest(code=code):
                self.fresh()
                self.mint_world()
                fail = {"on": False}

                def get(path):
                    if fail["on"] and path.startswith("/utxo/byIdBinary/"):
                        return code, {"error": code, "reason": "TEST node busy"}
                    return None

                def post(path, body):
                    if path == "/transactions":
                        fail["on"] = True
                    return None
                self.y.get_hook, self.y.post_hook = get, post
                self.assertEqual(self.drive("run", "--upto", "ym"), 2)
                st = self.state()
                self.assertEqual(st["steps"]["ym"]["status"], "SETTLED")
                self.assertFalse(st["steps"]["ym"]["booked"])
                self.assertNotIn("tok", st["tokens"])
                fail["on"], self.y.post_hook = False, None
                self.assertEqual(self.drive("run", "--upto", "ym"), 0)
                st = self.state()
                self.assertTrue(st["steps"]["ym"]["booked"])
                self.assertEqual(st["tokens"]["tok"], {"id": st["boxes"]["mintA"], "chain": "yolo", "amount": 5})
                self.assertNotIn(st["boxes"]["mintA"], st["reserved"])
                with open(os.path.join(self.run_dir, "record.txt")) as f:
                    self.assertEqual(sum(1 for l in f if "| ym |" in l), 1)

    def test_a_kill_between_settled_and_the_books_is_repaired_by_run_and_by_witness(self):
        for cmd in (("run", "--upto", "ym"), ("witness", "ym")):
            with self.subTest(cmd=cmd[0]):
                self.fresh()
                self.mint_world()
                d = self.driver()

                def boom(run, s):
                    raise KeyboardInterrupt("TEST kill after SETTLED was saved")
                d.Run.bookkeep = boom
                with self.assertRaises(KeyboardInterrupt):
                    self.drive("run", "--upto", "ym", d=d)
                self.assertFalse(self.state()["steps"]["ym"]["booked"])
                self.assertEqual(self.drive(*cmd), 0)
                self.assertTrue(self.state()["steps"]["ym"]["booked"])
                self.assertIn("tok", self.state()["tokens"])

    def test_a_failed_books_request_leaves_no_half_written_books(self):
        """The books' one request comes before any change: a Ergo return whose output read fails appends no record,
        even though every Ergo request saves the state."""
        self.runbook([{"id": "er", "chain": "ergo", "action": "return", "expect": "mined", "params": {"amount": 500000000, "recipientTree": "$payer.yolo"}}])
        self.world()
        self.approve(steps=("er",))
        fail = {"on": False}
        self.e.get_hook = lambda path: (500, {"error": 500}) if fail["on"] and path.startswith("/utxo/byIdBinary/") else None
        self.e.post_hook = lambda path, body: fail.update(on=True) if path == "/transactions" else None
        self.assertEqual(self.drive("run", "--upto", "er"), 2)
        self.assertEqual(self.state()["records"]["pool"]["returns"], [])
        fail["on"], self.e.post_hook = False, None
        self.assertEqual(self.drive("run", "--upto", "er"), 0)
        self.assertEqual(len(self.state()["records"]["pool"]["returns"]), 1)

    def test_witness_exits_zero_only_for_settled_refused_ok_or_done(self):
        self.runbook(self.steps[:1] + [{"id": "yw", "chain": "yolo", "action": "wait-depth", "expect": "checked", "params": {"role": "relayY", "proof": "p", "depth": 1}}])
        self.assertEqual(self.drive("witness", "y1"), 2)          # NEW
        self.assertEqual(self.drive("witness", "yw"), 2)          # NEW, not a transaction step
        self.assertEqual(self.drive("run", "--upto", "y1"), 0)
        self.assertEqual(self.drive("witness", "y1"), 0)
        st = self.state()
        st["steps"]["y1"]["status"] = "SUPERSEDED"
        self.write_state(st)
        self.assertEqual(self.drive("witness", "y1"), 2)


class TestRobustness(Base):
    """T7: two drivers, a lost state, redirects and proxies, bad answers, candidates, chain identity, the ceiling."""

    def test_two_drivers_on_one_run_directory(self):
        self.runbook(self.steps[1:])
        self.approve()
        d = self.driver()
        orig = d.Run
        inner = {}
        me = self

        class R(orig):
            def __init__(s, *a, **k):
                super().__init__(*a, **k)            # this driver holds the lock and has read the state
                inner["rc"] = me.drive("run", "--upto", "e1")
        d.Run = R
        rc = self.drive("run", "--upto", "e1", d=d)
        self.assertEqual(inner["rc"], 1)
        self.assertEqual(rc, 0)
        self.assertEqual(self.posts(self.e), 1)
        self.assertEqual(self.state()["outflow"]["ergo"], 2000000)

    def test_a_held_lock_stops_before_the_state_is_read(self):
        self.runbook(self.steps[:1])
        lk = open(os.path.join(self.run_dir, "driver.lock"), "a")
        fcntl.flock(lk, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            for cmd in (("run", "--upto", "y1"), ("dry", "y1"), ("witness", "y1")):
                rc, _, err = self.drive_err(*cmd)
                self.assertEqual(rc, 1)
                self.assertIn("another driver holds", err)
        finally:
            lk.close()
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "state.json")))
        self.assertEqual(self.y.requests, [])

    def test_a_lost_state_is_never_started_afresh(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        n = len(self.e.requests)
        os.remove(os.path.join(self.run_dir, "state.json"))
        rc, _, err = self.drive_err("run", "--upto", "e1")
        self.assertEqual(rc, 2)
        self.assertIn("never started afresh", err)
        self.assertEqual(len(self.e.requests), n)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "state.json")))

    def test_an_approval_for_another_run_is_refused(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        n = len(self.e.requests)
        for x in ("state.json", "record.txt", "requests-ergo.log", "requests-yolo.log", "ledger-ergo.log", "run.log"):
            p = os.path.join(self.run_dir, x)
            if os.path.exists(p):
                os.remove(p)
        shutil.rmtree(os.path.join(self.run_dir, "tx"))
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertIn("approved.json is for run", self.log_text())
        self.assertEqual(len(self.e.requests), n)

    def test_the_ledger_restores_counts_and_outflow_a_rolled_back_state_lost(self):
        self.runbook(self.steps[1:])
        self.cfg["ceiling"] = 3000000
        self.write_cfg()
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        counts = dict(self.state()["ergoRequests"])
        st = self.state()
        st["ergoRequests"], st["outflow"]["ergo"], st["steps"] = {}, 0, {}
        self.write_state(st)
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertIn("above the ceiling", self.log_text())
        self.assertIn("raised to the ledger", self.log_text())
        self.assertEqual(self.posts(self.e), 1)
        st = self.state()
        self.assertEqual(st["outflow"]["ergo"], 2000000)
        for k, n in counts.items():
            self.assertGreaterEqual(st["ergoRequests"][k], n)

    def test_a_redirect_is_never_followed(self):
        target = self.e.url
        self.y.raw_hook = lambda method, path: (302, {"Location": target + "/info", "Content-Length": "0"}, b"")
        self.runbook(self.steps[:1])
        self.assertEqual(self.drive("run", "--upto", "y1"), 2)
        self.assertEqual(self.e.requests, [])
        self.assertIn("a redirect", self.log_text())

    def test_a_proxy_in_the_environment_is_never_used(self):
        seen = []

        class P(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen.append(self.path)
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), P)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        saved = {k: os.environ.get(k) for k in ("http_proxy", "HTTP_PROXY", "no_proxy", "NO_PROXY")}
        try:
            for k in ("http_proxy", "HTTP_PROXY"):
                os.environ[k] = "http://127.0.0.1:%d" % srv.server_address[1]
            for k in ("no_proxy", "NO_PROXY"):
                os.environ.pop(k, None)
            self.runbook(self.steps[:1])
            self.assertEqual(self.drive("run", "--upto", "y1"), 0)
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            srv.shutdown()
            srv.server_close()
        self.assertEqual(seen, [])
        self.assertTrue(self.y.requests)

    def test_bad_answers_stop_cleanly(self):
        cases = {
            "a 200 with HTML": lambda m, p: (200, {"Content-Type": "text/html", "Content-Length": "26"}, b"<html>maintenance</html>\n\n") if p == "/info" else None,
            "a short body": lambda m, p: (200, {"Content-Type": "application/json", "Content-Length": "500"}, b'{"fullHeight": 10') if p == "/info" else None,
            "a body not UTF-8": lambda m, p: (200, {"Content-Type": "application/json", "Content-Length": "3"}, b"\xff\xfe\x00") if p == "/info" else None,
            "fullHeight null": lambda m, p: (200, {"Content-Type": "application/json", "Content-Length": "20"}, b'{"fullHeight": null}') if p == "/info" else None,
            "a listing that is an object": lambda m, p: (200, {"Content-Type": "application/json", "Content-Length": "2"}, b"{}") if "unspent" in p else None,
        }
        for name, hook in cases.items():
            with self.subTest(case=name):
                self.fresh()
                self.runbook(self.steps[:1])
                self.y.raw_hook = hook
                rc, out, err = self.drive_err("run", "--upto", "y1")
                self.assertEqual(rc, 2, out + err)
                self.assertIn("STOP |", self.log_text())
                self.assertNotIn("Traceback", out + err)

    def test_a_child_that_never_ends_stops_cleanly(self):
        self.runbook(self.steps[:1])
        d = self.driver()
        d.subprocess = Shim(timeout=True)
        self.assertEqual(self.drive("run", "--upto", "y1", d=d), 2)
        self.assertIn("did not complete within an hour", self.log_text())

    def test_an_unforeseen_error_is_a_crash_line_with_its_type_only(self):
        self.runbook(self.steps[:1])
        d = self.driver()

        def boom(run, *a, **k):
            raise RuntimeError("TEST detail that must not be logged")
        d.Run.candidates = boom
        rc, out, err = self.drive_err("run", "--upto", "y1", d=d)
        self.assertEqual(rc, 4)
        self.assertIn("CRASH | RuntimeError", self.log_text())
        self.assertNotIn("must not be logged", self.log_text() + out + err)

    def test_reserved_and_foreign_boxes_are_never_offered(self):
        self.runbook(self.steps[1:])
        st = self.ensure_state()
        rid = self.e.add_box("reserved", 10 ** 13)
        st["reserved"] = [rid]
        self.write_state(st)
        other = test_address(0, "someone else")[1]
        fid = self.e.add_box("foreign", 10 ** 13, payer=False, tree=other)
        self.e.foreign.append((fid, 10 ** 13, other))
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        with open(os.path.join(self.run_dir, "work", "e1", "funding.txt")) as f:
            offered = {blake(bytes.fromhex(l.strip())).hex() for l in f if l.strip()}
        self.assertTrue(offered)
        self.assertNotIn(rid, offered)
        self.assertNotIn(fid, offered)
        self.assertFalse(any(rid in p or fid in p for m, p in self.e.requests))

    def test_the_chain_identity_is_checked_before_anything_else(self):
        self.runbook(self.steps[1:])
        self.e.genesis = "11" * 32
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertEqual(self.e.requests, [("GET", "/info")])
        self.assertIn("the wrong chain", self.log_text())
        self.fresh()
        self.runbook([{"id": "yp", "chain": "yolo", "action": "start-pause", "expect": "mined",
                       "params": {"role": "pauseY", "SIGNER_1": "a", "SIGNER_2": "b", "SIGNER_3": "c", "value": 1000000000, "mintFrom": "$boxes.m"}}])
        self.y.block_version = 3
        self.assertEqual(self.drive("run", "--upto", "yp"), 2)
        self.assertEqual(self.y.requests, [("GET", "/info")])
        self.assertIn("block version 4", self.log_text())

    def test_chains_cannot_be_confused_in_the_config_or_the_runbook(self):
        self.cfg["chains"]["ergo"]["node"] = self.cfg["chains"]["yolo"]["node"] + "/"
        self.write_cfg()
        self.assertEqual(self.drive_err("run", "--upto", "y1")[0], 1)
        self.fresh()
        del self.cfg["chains"]["ergo"]["genesisId"]
        self.write_cfg()
        self.assertEqual(self.drive_err("run", "--upto", "y1")[0], 1)
        self.fresh()
        self.runbook(self.steps + [{"id": "e1.1", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 1}]}}])
        self.assertEqual(self.drive_err("run", "--upto", "y1")[0], 1)
        self.assertEqual(self.y.requests + self.e.requests, [])

    def ceiling_feed(self):
        self.runbook([{"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined",
                       "params": {"role": "relayE", "proof": "pv", "depth": 1, "maxUpdates": 5, "take": 5000000}}])
        self.world()
        self.approve(steps=("ef",))

    def test_a_negative_outflow_is_credited_only_once_settled(self):
        self.ceiling_feed()
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "ef"), 3)
        self.assertEqual(self.state()["outflow"]["ergo"], 0)
        self.e.on_send = "mine"
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        st = self.state()
        self.assertEqual(st["outflow"]["ergo"], -3000000 * len(st["steps"]["ef"]["subs"]))
        with open(os.path.join(self.run_dir, "ledger-ergo.log")) as f:
            led = f.read()
        self.assertIn("| OUT | ef.1 | 0", led)
        self.assertIn("| CREDIT | ef.1 | -3000000", led)
        credits = [l.split(" | ") for l in led.splitlines() if " | CREDIT | ef.1 | " in l]
        self.assertEqual([x[4] for x in credits], [st["steps"]["ef.1"]["txId"]])


class TestSecrets(Base):
    def test_the_phrase_never_reaches_log_state_or_saved_transactions(self):
        self.set_ctl(echo=True)
        self.approve()
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 0)
        self.assertIn("signer got a phrase of 15 words", self.stub_calls())
        words = TEST_PHRASE.split()
        windows = [" ".join(words[i:i + 3]) for i in range(len(words) - 2)]
        for path, text in self.text_of_run_dir():
            self.assertNotIn(TEST_PHRASE, text, path)
            for w in windows:
                self.assertNotIn(w, text, path)
        self.assertIn("[secret]", self.log_text())

    def test_the_phrase_goes_on_standard_input_never_in_the_argv_or_the_unit(self):
        self.runbook(self.steps[1:])
        self.approve()
        d = self.driver()
        d.subprocess = shim = Shim()
        self.assertEqual(self.drive("run", "--upto", "e1", d=d), 0)
        words = TEST_PHRASE.split()
        signer = [c for c in shim.calls if "sign" in c[0]]
        self.assertTrue(signer)
        for argv, stdin in shim.calls:
            line = "\x00".join(argv)
            for w in words[1:]:
                self.assertNotIn(w, line)
            for i, x in enumerate(argv):
                if x == "-E":
                    self.assertIn(argv[i + 1], ("PATH", "HOME"))
        argv, stdin = signer[0]
        self.assertIn("mnemonicStdin=yes", argv)
        self.assertEqual((stdin or "").strip(), TEST_PHRASE)
        self.assertIn("LimitCORE=0", argv)
        builder_or_proof = [c for c in shim.calls if "sign" not in c[0]]
        for argv, stdin in builder_or_proof:
            self.assertNotIn(TEST_PHRASE, stdin or "")

    def test_the_signer_runs_with_no_core_dump_and_a_private_error_file(self):
        self.runbook(self.steps[:1])
        r = load_driver().Run(self.run_dir)
        cmd = r.program("signer")
        self.assertIn("-XX:-CreateCoredumpOnCrash", cmd)
        self.assertIn("-XX:ErrorFile=" + os.path.join(self.run_dir, "private", "hs_err_%p.log"), cmd)
        self.assertEqual(os.stat(os.path.join(self.run_dir, "private")).st_mode & 0o777, 0o700)
        self.assertNotIn("-XX:-CreateCoredumpOnCrash", r.program("builder"))
        self.assertIn("LimitCORE=0", r.child_argv("signer", []))
        self.assertNotIn("LimitCORE=0", r.child_argv("builder", []))

    def test_a_stubs_key_in_the_config_is_refused(self):
        self.cfg["stubs"] = {"signer": [sys.executable, "-c", "print(1)"]}
        self.write_cfg()
        self.assertEqual(self.drive_err("run", "--upto", "y1")[0], 1)
        self.assertEqual(self.drive_err("plan")[0], 1)
        self.assertEqual(self.y.requests + self.e.requests, [])

    def test_an_env_file_readable_by_others_is_noted_in_the_run_and_the_plan(self):
        os.chmod(self.env_file, 0o644)
        self.runbook(self.steps[1:])
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        self.assertIn("readable or writable by others", self.log_text())
        self.assertIn("readable or writable by others", self.drive_err("plan")[1])


class TestResume(Base):
    def _interrupted(self):
        """A run that sent e1 and died before it witnessed: the state says SENDING and the transaction is saved."""
        self.runbook(self.steps[1:])
        self.approve()
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "e1"), 3)
        st = self.state()
        st["steps"]["e1"]["status"] = "SENDING"
        self.write_state(st)
        open(self.stublog, "w").close()
        self.e.requests.clear()
        return st["steps"]["e1"]

    def test_an_interrupted_step_is_rewitnessed_not_rebuilt(self):
        t = self._interrupted()
        self.e.spent[t["firstInput"]] = t["txId"]
        self.e.included[t["txId"]] = self.e.height
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 0)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SETTLED")
        self.assertEqual(self.stub_calls(), [])
        self.assertFalse(any(p == "/transactions/check" for m, p in self.e.requests))

    def test_a_dropped_transaction_is_rebroadcast_unchanged(self):
        t = self._interrupted()
        self.e.on_send = "mine"
        rc = self.drive("run", "--upto", "e1")
        self.assertEqual(rc, 0)
        with open(t["txFile"]) as f:
            saved = json.load(f)["tx"]
        self.assertEqual(self.e.sent_bodies[-1], saved)
        self.assertEqual(self.stub_calls(), [])

    def test_the_plan_bound_holds_for_a_transaction_that_never_lands(self):
        """D7: an approval sized from the plan's counts lets a whole witness pass run."""
        for mode in ("drop", "mine-unconfirmed"):
            with self.subTest(mode=mode):
                self.fresh()
                self.runbook(self.steps[1:])
                if mode == "mine-unconfirmed":
                    self.cfg["chains"]["ergo"]["confirmations"] = 2
                    self.write_cfg()
                r = load_driver().Run(self.run_dir, writable=False)
                plan = r.request_plan(r.runbook[0])["ergo"]
                self.approve(routes=plan)
                self.e.on_send = "drop" if mode == "drop" else "mine"
                self.assertEqual(self.drive("run", "--upto", "e1"), 3)
                self.assertNotIn("above its approved maximum", self.log_text())
                for k, n in self.route_counts(self.e).items():
                    self.assertLessEqual(n, plan.get(k, 0), k)


@unittest.skipUnless(os.environ.get("PEG_LIVE_JARS") and os.environ.get("PEG_LIVE_ES"),
                     "set PEG_LIVE_JARS (folder with pegbuild.jar and pegsign.jar) and PEG_LIVE_ES (folder with the .es files)")
class TestRealJars(unittest.TestCase):
    """The driver with the real builder and signer jars against two mocks. TEST keys and a TEST phrase only."""

    def jar(self, name, args, stdin=None):
        e = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]}
        for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
            if k in os.environ:
                e[k] = os.environ[k]
        argv = ["systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect", "-p", "MemoryMax=1500M", "-p", "MemorySwapMax=0"]
        r = subprocess.run(argv + ["java", "-Xmx1100M", "-jar", os.path.join(self.jars, name)] + args, capture_output=True, text=True, env=e,
                           timeout=600, input=stdin if stdin is not None else "")
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def setUp(self):
        self.jars, self.es = os.environ["PEG_LIVE_JARS"], os.environ["PEG_LIVE_ES"]
        self.tmp = tempfile.mkdtemp(prefix="peg-live-jars-")
        self.run_dir = os.path.join(self.tmp, "run")
        os.makedirs(self.run_dir)
        ykeys, pkeys = os.path.join(self.tmp, "TEST-yolo.keys"), os.path.join(self.tmp, "TEST-pause.keys")
        y = json.loads(self.jar("pegsign.jar", ["keygen", "keyFile=" + ykeys, "n=1", "prefix=32"]))[0]
        self.pause = json.loads(self.jar("pegsign.jar", ["keygen", "keyFile=" + pkeys, "n=3", "prefix=0"]))
        a = json.loads(self.jar("pegsign.jar", ["addr", "mnemonicStdin=yes", "prefix=0"], stdin=TEST_PHRASE + "\n"))
        self.eaddr = a["eip3_0"]
        self.ytree, self.etree = y["p2pkTree"], DRV.p2pk_tree(self.eaddr, 0)
        self.y, self.e = Mock("yolo", self.ytree), Mock("ergo", self.etree)
        for m in (self.y, self.e):
            m.add_box("big", 50 * 10 ** 9, height=900)
            m.add_box("small", 3 * 10 ** 9, height=900)
        env_file = os.path.join(self.tmp, "TEST.env")
        with open(env_file, "w") as f:
            f.write("PEG_TEST_PHRASE=%s\n" % TEST_PHRASE)
        os.chmod(env_file, 0o600)
        self.cfg = {"chains": {
            "yolo": {"node": self.y.url, "genesisId": self.y.genesis, "prefix": 32, "fee": 1000000, "confirmations": 1, "payerAddress": y["address"], "keyFile": ykeys},
            "ergo": {"node": self.e.url, "genesisId": self.e.genesis, "prefix": 0, "fee": 2000000, "confirmations": 1, "payerAddress": self.eaddr,
                     "envFile": env_file, "envVar": "PEG_TEST_PHRASE"}},
            "ceiling": 2000000000, "pauseKeyFile": pkeys, "pauseUse": "1,3",
            "builderJar": os.path.join(self.jars, "pegbuild.jar"), "signerJar": os.path.join(self.jars, "pegsign.jar"), "esDir": self.es,
            "childMemory": "1500M", "childHeap": "1100M", "memoryHeadroomMB": 3072, "pollSeconds": 0.05, "witnessMinutes": 0.2, "maxCandidates": 3}
        with open(os.path.join(self.run_dir, "config.json"), "w") as f:
            json.dump(self.cfg, f)
        signers = {"SIGNER_%d" % (i + 1): self.pause[i]["publicKey"] for i in range(3)}
        self.steps = [
            {"id": "y-split", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 2000000000, "as": "mintPauseY"}]}},
            {"id": "y-pause", "chain": "yolo", "action": "start-pause", "expect": "mined",
             "params": dict(signers, role="pauseY", value=1000000000, mintFrom="$boxes.mintPauseY")},
            {"id": "y-pause-far", "chain": "yolo", "action": "pause-set", "expect": "refused", "params": {"role": "pauseY", "until": "$tip+30000"}},
            {"id": "y-pause-set", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+100"}},
            {"id": "e-split", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 200000000, "as": "mintPauseE"}]}},
            {"id": "e-pause", "chain": "ergo", "action": "start-pause", "expect": "mined",
             "params": dict(signers, role="pauseE", value=1000000000, confirmLocked=1000000000, mintFrom="$boxes.mintPauseE")}]
        with open(os.path.join(self.run_dir, "runbook.json"), "w") as f:
            json.dump(self.steps, f)

    def approve(self, steps=("e-split", "e-pause"), alts=()):
        def sha(p):
            with open(p, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        routes = {k: 60 for k in ALL_ROUTES}
        for n in alts:
            routes.update({n + " " + k: 60 for k in ALL_ROUTES})
        with open(os.path.join(self.run_dir, "approved.json"), "w") as f:
            json.dump({"runId": self.state()["runId"], "runbookSha256": sha(os.path.join(self.run_dir, "runbook.json")),
                       "configSha256": sha(os.path.join(self.run_dir, "config.json")), "builderJarSha256": sha(self.cfg["builderJar"]),
                       "signerJarSha256": sha(self.cfg["signerJar"]), "steps": list(steps), "routes": routes,
                       "ceiling": 2000000000, "payerAddress": self.eaddr}, f)

    def tearDown(self):
        self.y.close()
        self.e.close()
        if os.environ.get("PEG_LIVE_KEEP"):
            print("kept " + self.tmp)
        else:
            shutil.rmtree(self.tmp, ignore_errors=True)

    def drive(self, *args):
        return load_driver().main(["--run-dir", self.run_dir] + list(args))

    def state(self):
        with open(os.path.join(self.run_dir, "state.json")) as f:
            return json.load(f)

    def test_real_jars_round(self):
        self.assertEqual(self.drive("plan"), 0)
        self.assertEqual(self.drive("run", "--upto", "y-pause"), 0)
        st = self.state()
        pause_box = st["boxes"]["pauseY"]
        self.assertEqual(st["tokens"]["pauseYNft"], {"id": st["boxes"]["mintPauseY"], "chain": "yolo", "amount": 1})
        self.assertIn(pause_box, self.y.bytes)
        self.assertNotIn(st["boxes"]["mintPauseY"], st["reserved"])
        # The far pause set: the mock's check refuses whatever spends the pause box, as the node must.
        self.y.policy = lambda tx: tx["inputs"][0]["boxId"] != pause_box
        self.assertEqual(self.drive("run", "--upto", "y-pause-far"), 0)
        self.assertEqual(self.state()["steps"]["y-pause-far"]["status"], "REFUSED-OK")
        sent = len(self.y.sent_bodies)
        self.y.policy = lambda tx: True
        self.assertEqual(self.drive("run", "--upto", "y-pause-set"), 0)
        self.assertEqual(len(self.y.sent_bodies), sent + 1)
        tx = self.y.sent_bodies[-1]
        self.assertEqual(tx["inputs"][0]["boxId"], pause_box)
        self.assertTrue(len(tx["inputs"][0]["spendingProof"]["proofBytes"]) > 0)
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e-pause"), 0)
        st = self.state()
        self.assertEqual(st["steps"]["e-pause"]["status"], "SETTLED")
        self.assertEqual(st["outflow"]["ergo"], 2000000 + 1000000000 + 2000000)
        for r, _, fs in os.walk(self.run_dir):
            for n in fs:
                with open(os.path.join(r, n), errors="replace") as f:
                    self.assertNotIn("gadget orbit lumber", f.read(), n)
        with open(os.path.join(self.run_dir, "record.txt")) as f:
            self.assertEqual(len(f.read().strip().splitlines()), 6)

    # ---- the new fork paths with the real jars: real Ergo headers with a real fork, served by the ergo mock
    @staticmethod
    def fork_headers():
        """harness/ergo-headers-fork.txt as {(height, tag): header JSON as a node serves it}, each checked to give back
        its own bytes and id through the driver's serialiser."""
        out = {}
        with open(os.path.join(os.path.dirname(LIVE), "ergo-headers-fork.txt")) as f:
            for ln in f:
                x = ln.split()
                if not x:
                    continue
                bs = bytes.fromhex(x[2])
                ts, i = DRV.read_vlq(bs, 130)
                ext, nb = bs[i:i + 32].hex(), int.from_bytes(bs[i + 32:i + 36], "big")
                h, i = DRV.read_vlq(bs, i + 36)
                votes, i = bs[i:i + 3].hex(), i + 3
                if bs[0] > 1:
                    assert bs[i] == 0, "unparsed bytes in a fixture header"
                    i += 1
                hj = {"version": bs[0], "parentId": bs[1:33].hex(), "adProofsRoot": bs[33:65].hex(), "transactionsRoot": bs[65:97].hex(),
                      "stateRoot": bs[97:130].hex(), "timestamp": ts, "extensionHash": ext, "nBits": nb, "height": h, "votes": votes,
                      "unparsedBytes": "", "powSolutions": {"pk": bs[i:i + 33].hex(), "n": bs[i + 33:i + 41].hex()}, "id": x[1]}
                assert i + 41 == len(bs) and DRV.header_bytes(hj) == bs and blake(bs).hex() == x[1] and h == int(x[0])
                out[(h, x[3])] = hj
        return out

    def serve(self, branch):
        """The ergo mock's best chain is the fixture's main headers, with the orphan at 1924818 in place of the main one
        and the chain ending there (branch "orphan"), or the main headers through 1924821 (branch "main"). Every
        fixture header stays known by id."""
        hs = self.fork_headers()
        top = 1924818 if branch == "orphan" else 1924821
        self.e.hdr = {h: j for (h, tag), j in hs.items() if tag == "main" and h <= top}
        if branch == "orphan":
            self.e.hdr[1924818] = hs[(1924818, "orphan")]
        self.e.by_id = {j["id"]: j for j in hs.values()}
        self.e.height = top
        return hs

    def begin(self, steps, approved, tokens=None, alts=None, **cfg):
        """A new runbook and config, the state written as the driver writes it on a run's first command (plus TEST
        tokens), and the approval for the steps that ask the ergo node (or an alt node) anything."""
        self.cfg.update(cfg)
        if alts:
            self.cfg["chains"]["yolo"]["altNodes"] = {n: m.url for n, m in alts.items()}
        with open(os.path.join(self.run_dir, "config.json"), "w") as f:
            json.dump(self.cfg, f)
        self.steps = steps
        with open(os.path.join(self.run_dir, "runbook.json"), "w") as f:
            json.dump(steps, f)
        with open(os.path.join(self.run_dir, "runbook.json"), "rb") as f:
            st = DRV.new_state(hashlib.sha256(f.read()).hexdigest())
        st["tokens"].update(tokens or {})
        with open(os.path.join(self.run_dir, "state.json"), "w") as f:
            json.dump(st, f)
        self.approve(steps=approved, alts=list(alts or {}))
        self.assertEqual(self.drive("plan"), 0)

    def spec_notes(self, sub):
        with open(os.path.join(self.run_dir, "work", sub, "spec.json")) as f:
            return json.load(f).get("notes") or []

    def log_text(self):
        with open(os.path.join(self.run_dir, "run.log")) as f:
            return f.read()

    def test_real_jars_saved_feeds_through_a_real_fork(self):
        hs = self.serve("orphan")
        hid = {k: j["id"] for k, j in hs.items()}
        o18, m18, m19, m20, m21 = hid[(1924818, "orphan")], hid[(1924818, "main")], hid[(1924819, "main")], hid[(1924820, "main")], hid[(1924821, "main")]
        m17 = hid[(1924817, "main")]
        feed = lambda sid, **p: {"id": sid, "chain": "yolo", "action": "relay-feed", "expect": "mined", "params": dict({"role": "relayY"}, **p)}
        steps = [
            {"id": "y-split", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 2000000000, "as": "mintRelayY"}]}},
            {"id": "y-relay", "chain": "yolo", "action": "start-relay", "expect": "mined",
             "params": {"role": "relayY", "file": "relay_y_v0.es", "startHeight": 1924816, "value": 1000000000, "mintFrom": "$boxes.mintRelayY"}},
            {"id": "e-save-a", "chain": "ergo", "action": "save-headers", "expect": "checked", "params": {"from": 1924817, "to": 1924818, "as": "orphanSide"}},
            feed("y-feed-a", saved="orphanSide", maxUpdates=2, expectTip="moves"),
            {"id": "e-save-b", "chain": "ergo", "action": "save-headers", "expect": "checked", "params": {"from": 1924818, "to": 1924820, "as": "mainSide"}},
            feed("y-feed-b", saved="mainSide", count=1, maxUpdates=1, expectTip="stays"),
            feed("y-feed-c", saved="mainSide", first=1, maxUpdates=2, expectTip="moves"),
            feed("y-feed-d", height=1924821, maxUpdates=1)]
        self.begin(steps, ["y-relay", "e-save-a", "e-save-b", "y-feed-d"], sourceLag=0)
        # The orphan branch: 1924817 then the orphan 1924818, each moving the tip.
        self.assertEqual(self.drive("run", "--upto", "y-feed-a"), 0)
        st = self.state()
        self.assertEqual(st["relays"]["relayY"]["start"], hid[(1924816, "main")])
        self.assertEqual(st["relays"]["relayY"]["done"], [m17, o18])
        self.assertIn("y-feed-a: 2 saved header(s) of orphanSide recorded by relayY; its tip is %s at 1924818 (expectTip moves holds)" % o18[:16], self.log_text())
        # The node goes over to the main branch; the other side is saved from it.
        self.serve("main")
        self.assertEqual(self.drive("run", "--upto", "e-save-b"), 0)
        self.assertEqual([x[1] for x in self.state()["saved"]["mainSide"]["headers"]], [m18, m19, m20])
        # A wrong expectTip (moves, for a header of equal work) stops before the builder, the signer or a send.
        wrong = os.path.join(self.tmp, "runbook-wrong.json")
        with open(wrong, "w") as f:
            json.dump([dict(s, params=dict(s["params"], expectTip="moves")) if s["id"] == "y-feed-b" else s for s in steps], f)
        posts = len(self.y.sent_bodies)
        self.assertEqual(self.drive("--runbook", wrong, "run", "--upto", "y-feed-b"), 2)
        self.assertIn("y-feed-b: expectTip moves cannot hold: after the slice the relay's tip would be %s, not %s; nothing sent" % (o18, m18), self.log_text())
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "work", "y-feed-b.1")))
        self.assertEqual(len(self.y.sent_bodies), posts)
        # The other side: its first header (equal work) keeps the tip, the rest move it; then a normal feed goes on.
        self.assertEqual(self.drive("run", "--upto", "y-feed-d"), 0)
        st = self.state()
        self.assertEqual(st["relays"]["relayY"]["done"], [m17, o18, m18, m19, m20, m21])
        self.assertIn("y-feed-b: 1 saved header(s) of mainSide recorded by relayY; its tip is %s at 1924818 (expectTip stays holds)" % o18[:16], self.log_text())
        self.assertIn("y-feed-c: 2 saved header(s) of mainSide recorded by relayY; its tip is %s at 1924820 (expectTip moves holds)" % m20[:16], self.log_text())
        self.assertEqual(st["steps"]["y-feed-d"]["status"], "DONE")
        # The notes the driver matched are the real builder's own, word for word.
        want = {"y-feed-a.1": (1924817, "the tip moves to %s.. at 1924817" % m17[:16], 2), "y-feed-a.2": (1924818, "the tip moves to %s.. at 1924818" % o18[:16], 3),
                "y-feed-b.1": (1924818, "the tip stays at 1924818", 4), "y-feed-c.1": (1924819, "the tip moves to %s.. at 1924819" % m19[:16], 5),
                "y-feed-c.2": (1924820, "the tip moves to %s.. at 1924820" % m20[:16], 6), "y-feed-d.1": (1924821, "the tip moves to %s.. at 1924821" % m21[:16], 7)}
        for sub, (h, tip, n) in want.items():
            self.assertEqual(st["steps"][sub]["status"], "SETTLED", sub)
            self.assertEqual(self.spec_notes(sub)[0], "1 header(s), heights %d to %d; %s; the relay then holds %d headers" % (h, h, tip, n), sub)
        self.assertIn(st["boxes"]["relayY"], self.y.bytes)
        self.assertNotIn(st["boxes"]["relayY"], self.y.spent)
        self.assertEqual(len(self.y.sent_bodies), posts + 4)

    def test_real_jars_held_lock_send_held_and_reorg_settle(self):
        self.serve("main")
        alt = Mock("yolo-alt", self.ytree)
        alt.genesis = self.y.genesis
        self.addCleanup(alt.close)
        alt.info_hook = ReorgBase.info_with(self, peersCount=0, isMining=True)
        signers = {"SIGNER_%d" % (i + 1): self.pause[i]["publicKey"] for i in range(3)}
        lock = lambda sid, amount, **p: {"id": sid, "chain": "yolo", "action": "lock", "expect": "mined",
                                         "params": dict({"amount": amount, "recipientTree": "$payer.ergo"}, **p)}
        steps = [
            {"id": "y-split", "chain": "yolo", "action": "split", "expect": "mined",
             "params": {"outputs": [{"value": 2000000000, "as": "mintPauseY"}, {"value": 2000000000, "as": "mintRelayY"}, {"value": 2000000000, "as": "mintVault"}]}},
            {"id": "y-pause", "chain": "yolo", "action": "start-pause", "expect": "mined",
             "params": dict(signers, role="pauseY", value=1000000000, mintFrom="$boxes.mintPauseY")},
            {"id": "y-relay", "chain": "yolo", "action": "start-relay", "expect": "mined",
             "params": {"role": "relayY", "file": "relay_y_v0.es", "startHeight": 1924816, "value": 1000000000, "mintFrom": "$boxes.mintRelayY"}},
            {"id": "y-vault", "chain": "yolo", "action": "start-vault", "expect": "mined",
             "params": {"RELAY_NFT": "$tokens.relayYNft", "POOL_NFT": "$tokens.poolNft", "PAUSE_NFT": "$tokens.pauseYNft", "value": 1000000000,
                        "mintFrom": "$boxes.mintVault"}},
            lock("yh", 1000000000, hold=True),
            lock("yd", 2000000000),
            {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1", "requirePeers": 0, "requireMining": True}},
            {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh"], "dead": ["yd"]}},
            lock("yl2", 1500000000)]
        # The Pool is never started here: its NFT is a TEST id, which the Vault is compiled with and every lock names.
        pool_nft = {"poolNft": {"id": blake(b"TEST token poolNft").hex(), "chain": "ergo", "amount": 1}}
        self.begin(steps, ["y-relay", "sh"], tokens=pool_nft, alts={"alt1": alt})
        self.assertEqual(self.drive("run", "--upto", "yh"), 0)
        st = self.state()
        v0, yh = st["boxes"]["vault"], st["steps"]["yh"]
        self.assertEqual(yh["status"], "HELD")
        self.assertEqual((yh["firstInput"], yh["snapshot"]["vaultBox"], st["records"]["vault"]["locks"]), (v0, v0, []))
        self.assertGreater(yh["acceptedThroughHeight"], yh["heldAt"])
        held = ReorgBase.body(self, "yh")
        self.assertNotIn(held["id"], [b["id"] for b in self.y.sent_bodies])
        self.assertEqual(held["inputs"][0]["boxId"], v0)
        self.assertTrue(all(i["spendingProof"]["proofBytes"] for i in held["inputs"] if i["boxId"] in yh["reservedByHold"]))   # the payer signed
        # The normal lock spends the same Vault box, with none of the held lock's payer boxes.
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        yd_body = ReorgBase.body(self, "yd")
        self.assertEqual(yd_body["inputs"][0]["boxId"], v0)
        self.assertFalse(set(yh["reservedByHold"]) & {i["boxId"] for i in yd_body["inputs"]})
        before = self.state()
        # The held bytes go to the alt node only, after its guard, and change no books.
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        st = self.state()
        self.assertEqual(st["steps"]["sh"]["status"], "DONE")
        self.assertEqual(alt.sent_bodies, [held])
        self.assertNotIn(held["id"], [b["id"] for b in self.y.sent_bodies])
        for k in ("boxes", "records", "outflow", "reserved"):
            self.assertEqual(st[k], before[k], k)
        # The rejoin: the main node drops the normal lock and takes the held one.
        ReorgBase.drop_tx(self, self.y, yd_body)
        self.y.apply(held)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        yd = before["steps"]["yd"]
        rec = blake(bytes.fromhex(self.etree)).hex()
        self.assertEqual(st["steps"]["rs"]["status"], "DONE")
        self.assertEqual((st["steps"]["yh"]["status"], st["steps"]["yd"]["status"]), ("SETTLED", "ROLLED-BACK"))
        self.assertEqual(st["steps"]["yd"]["rolledBackBy"], yh["txId"])
        self.assertEqual(st["boxes"]["vault"], yh["outputIds"][0])
        self.assertIn(st["boxes"]["vault"], self.y.bytes)
        self.assertEqual(st["records"]["vault"]["locks"], [[rec, 1000000000]])
        self.assertEqual(st["outflow"]["yolo"], before["outflow"]["yolo"] - yd["outflow"] + yh["outflow"])
        for b in yh["reservedByHold"]:
            self.assertNotIn(b, st["reserved"])
        lines = ReorgBase.record_lines(self)
        self.assertTrue(any("| yd | reorg-settle rs: ROLLED-BACK" in l for l in lines))
        self.assertTrue(any("| yh | reorg-settle rs: live" in l for l in lines))
        # The real builder takes the books as put right: the next lock spends the held lock's Vault box as lock number 1.
        self.assertEqual(self.drive("run", "--upto", "yl2"), 0)
        st = self.state()
        self.assertEqual(ReorgBase.body(self, "yl2")["inputs"][0]["boxId"], yh["outputIds"][0])
        self.assertEqual(st["records"]["vault"]["locks"], [[rec, 1000000000], [rec, 1500000000]])
        self.assertTrue(any(n.startswith("lock number 1: 1500000000 to recipient hash " + rec) for n in self.spec_notes("yl2")))


class TestRelayTestFloor(Base):
    """TEST ONLY: a Relay E started with FLOOR. The builder is told so (dir and relayFloor, or relayEFloor for
    pair-check) on every step that reads that relay, also from a state written before the floor was kept."""

    FL = "10000000L"

    def arg_log(self):
        self.args_path = os.path.join(self.tmp, "builder-args.jsonl")
        self.set_ctl(argLog=self.args_path)

    def builder_calls(self):
        if not os.path.exists(self.args_path):
            return []
        with open(self.args_path) as f:
            return [json.loads(l) for l in f if l.strip()]

    def later_steps(self, start_params):
        """A started world, the runbook's start-relay step for relayE (already settled and booked), then the steps that
        read that relay, and a lock and a release that read the YOLO relay."""
        es = {"id": "es", "chain": "ergo", "action": "start-relay", "expect": "mined",
              "params": dict({"role": "relayE", "file": "relay_e_batch_v0.es", "startHeight": 990, "value": 20000000, "mintFrom": "$boxes.m"}, **start_params)}
        self.runbook([es,
                      {"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayE", "height": 992, "maxUpdates": 5}},
                      {"id": "yl", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo"}},
                      {"id": "er", "chain": "ergo", "action": "return", "expect": "mined", "params": {"amount": 500000000, "recipientTree": "$payer.yolo"}},
                      {"id": "ec", "chain": "ergo", "action": "claim", "expect": "mined", "params": {"n": 0, "proof": "pv", "payTree": "$payer.ergo"}},
                      {"id": "yr", "chain": "yolo", "action": "release", "expect": "mined", "params": {"n": 0, "proof": "pp", "payTree": "$payer.yolo"}},
                      {"id": "pc", "chain": "ergo", "action": "pair-check", "expect": "checked",
                       "params": {"SIGNER_1": "02" + "11" * 32, "SIGNER_2": "02" + "22" * 32, "SIGNER_3": "02" + "33" * 32}}])
        st = self.world()
        st["steps"]["es"] = {"status": "SETTLED", "booked": True}
        self.write_state(st)
        self.arg_log()
        self.approve(steps=("ef", "er", "ec", "pc"))
        return st

    def run_all(self):
        rc, out, _ = self.drive_err("plan")
        self.assertEqual(rc, 0)
        self.assertEqual(self.drive("run", "--upto", "pc"), 0)
        return out, self.builder_calls()

    def test_start_relay_keeps_the_floor_and_the_feed_passes_it(self):
        self.runbook([{"id": "es", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000, "as": "mintR"}]}},
                      {"id": "er", "chain": "ergo", "action": "start-relay", "expect": "mined",
                       "params": {"role": "relayE", "file": "relay_e_batch_v0.es", "FLOOR": self.FL, "startHeight": 990, "value": 20000000, "mintFrom": "$boxes.mintR"}},
                      {"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayE", "height": 992, "maxUpdates": 5}}])
        self.arg_log()
        self.approve(steps=("es", "er", "ef"))
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        st = self.state()
        self.assertEqual(st["relays"]["relayE"]["floor"], self.FL)
        calls = self.builder_calls()
        starts = [a for c, a in calls if c == "start-relay"]
        self.assertEqual(len(starts), 1)
        self.assertEqual(starts[0]["FLOOR"], self.FL)
        ups = [a for c, a in calls if c == "relay-update"]
        self.assertTrue(ups)
        for a in ups:
            self.assertEqual(a.get("relayFloor"), self.FL)
            self.assertEqual(a.get("dir"), self.cfg["esDir"])

    def test_a_relay_started_without_floor_keeps_none_and_the_feed_passes_nothing(self):
        self.runbook([{"id": "es", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000, "as": "mintR"}]}},
                      {"id": "er", "chain": "ergo", "action": "start-relay", "expect": "mined",
                       "params": {"role": "relayE", "file": "relay_e_batch_v0.es", "startHeight": 990, "value": 20000000, "mintFrom": "$boxes.mintR"}},
                      {"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayE", "height": 992, "maxUpdates": 5}}])
        self.arg_log()
        self.approve(steps=("es", "er", "ef"))
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        self.assertIsNone(self.state()["relays"]["relayE"]["floor"])
        ups = [a for c, a in self.builder_calls() if c == "relay-update"]
        self.assertTrue(ups)
        for a in ups:
            self.assertNotIn("relayFloor", a)
            self.assertNotIn("dir", a)

    def test_a_state_without_floor_takes_it_from_the_runbook(self):
        st = self.later_steps({"FLOOR": self.FL})
        self.assertNotIn("floor", st["relays"]["relayE"])
        out, calls = self.run_all()
        by = {}
        for c, a in calls:
            by.setdefault(c, []).append(a)
        for c in ("relay-update", "return", "claim"):
            self.assertTrue(by.get(c), c)
            for a in by[c]:
                self.assertEqual(a.get("relayFloor"), self.FL, c)
                self.assertEqual(a.get("dir"), self.cfg["esDir"], c)
                self.assertNotIn("relayEFloor", a, c)
        self.assertEqual(len(by["pair-check"]), 1)
        self.assertEqual(by["pair-check"][0].get("relayEFloor"), self.FL)
        self.assertEqual(by["pair-check"][0].get("dir"), self.cfg["esDir"])
        self.assertNotIn("relayFloor", by["pair-check"][0])
        for c in ("lock", "release"):
            self.assertTrue(by.get(c), c)
            for a in by[c]:
                self.assertNotIn("relayFloor", a, c)
                self.assertNotIn("dir", a, c)
        marked = [l.split()[0] for l in out.splitlines() if "Relay E under a test floor" in l]
        self.assertEqual(len(marked), 4)
        flagged = [s["id"] for s in self.steps if load_driver().Run(self.run_dir, writable=False).floor_args(s)]
        self.assertEqual(flagged, ["ef", "er", "ec", "pc"])

    def test_no_floor_passes_nothing(self):
        self.later_steps({})
        out, calls = self.run_all()
        self.assertNotIn("test floor", out)
        self.assertTrue(calls)
        for c, a in calls:
            self.assertNotIn("relayFloor", a, c)
            self.assertNotIn("relayEFloor", a, c)
            if c != "pair-check":
                self.assertNotIn("dir", a, c)

    def test_the_floor_in_the_state_wins_over_the_runbook(self):
        st = self.later_steps({"FLOOR": self.FL})
        st = self.state()
        st["relays"]["relayE"]["floor"] = None          # kept by start-relay: started without a floor
        self.write_state(st)
        self.approve(steps=("ef", "er", "ec", "pc"))
        _, calls = self.run_all()
        for c, a in calls:
            self.assertNotIn("relayFloor", a, c)
            self.assertNotIn("relayEFloor", a, c)

    def test_two_start_steps_with_different_floors_stop(self):
        self.later_steps({"FLOOR": self.FL})
        steps = self.steps + [dict(self.steps[0], id="es2", params=dict(self.steps[0]["params"], FLOOR="20000000L"))]
        self.runbook(steps)
        st = self.state()
        del st["steps"]["es"]
        st["runbookSha256"] = self.sha()
        self.write_state(st)
        r = load_driver().Run(self.run_dir, writable=False)
        with self.assertRaises(Exception) as cm:
            r.relay_floor("relayE")
        self.assertIn("different FLOORs", str(cm.exception))
        st["steps"]["es"] = {"status": "SETTLED", "booked": True}       # the one that ran decides
        self.write_state(st)
        self.assertEqual(load_driver().Run(self.run_dir, writable=False).relay_floor("relayE"), self.FL)


class TestReleasePlan(Base):
    """A release pays record n's amount out of the Vault to payTree. Paid to the payer's own YOLO tree, the payer's net
    outflow is the fee less that amount; the plan says so once the proof is in the state, and the send still stops on
    any other figure (beyond the fee)."""

    AMOUNT = 10 ** 9      # world(): proof pp, record 0
    FEE = 1000000         # the yolo fee in Base

    def release(self, pay="$payer.yolo", n=0, proof="pp"):
        self.runbook([{"id": "yr", "chain": "yolo", "action": "release", "expect": "mined", "params": {"n": n, "proof": proof, "payTree": pay}}])
        self.world()

    def plan_of(self, step=None):
        return load_driver().Run(self.run_dir, writable=False).planned(step or self.steps[0])

    def sends(self):
        return sum(1 for m, p in self.y.requests if m == "POST" and p == "/transactions")

    def test_a_release_to_the_payer_plans_the_fee_less_the_amount_and_is_sent(self):
        self.release()
        self.assertEqual(self.plan_of(), (0, self.FEE, self.AMOUNT, self.FEE - self.AMOUNT))
        lit = dict(self.steps[0], params=dict(self.steps[0]["params"], payTree=self.ytree))     # the payer's tree written out
        self.assertEqual(self.plan_of(lit), (0, self.FEE, self.AMOUNT, self.FEE - self.AMOUNT))
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "yr"), 3)
        self.assertEqual(self.state()["outflow"]["yolo"], 0)          # nothing credited before it settles
        self.y.on_send = "mine"
        self.assertEqual(self.drive("run", "--upto", "yr"), 0)
        st = self.state()
        self.assertEqual(st["steps"]["yr"]["status"], "SETTLED")
        self.assertEqual(st["steps"]["yr"]["outflow"], self.FEE - self.AMOUNT)
        self.assertEqual(st["steps"]["yr"]["credited"], self.FEE - self.AMOUNT)
        self.assertEqual(st["outflow"]["yolo"], self.FEE - self.AMOUNT)
        self.assertEqual(len(st["records"]["vault"]["paid"]), 1)
        self.assertNotIn("is not the planned", self.log_text())

    def test_a_release_to_the_payer_with_another_outflow_is_stopped(self):
        # the amount did not come back (just the fee); the amount went out instead (fee - 2 * amount)
        for delta in (self.AMOUNT, -self.AMOUNT):
            with self.subTest(delta=delta):
                self.fresh()
                self.set_ctl(outflowDelta=delta)
                self.release()
                self.assertEqual(self.drive("run", "--upto", "yr"), 2)
                self.assertEqual(self.sends(), 0)
                self.assertIn("yr: the payer's net outflow %d is not the planned %d (within the fee %d)"
                              % (self.FEE - self.AMOUNT + delta, self.FEE - self.AMOUNT, self.FEE), self.log_text())
                self.assertNotIn("txId", self.state()["steps"].get("yr", {}))

    def test_a_release_to_another_tree_still_plans_the_fee(self):
        other = test_address(32, "someone else")[1]
        for pay in (other, "$payer.ergo"):
            with self.subTest(pay=pay):
                self.fresh()
                self.release(pay=pay)
                self.assertEqual(self.plan_of(), (0, self.FEE, 0, self.FEE))
        self.fresh()
        self.release(pay=other)
        self.assertEqual(self.drive("run", "--upto", "yr"), 0)        # the signer reports the fee: sent
        self.assertEqual(self.state()["steps"]["yr"]["outflow"], self.FEE)
        self.fresh()
        self.set_ctl(outflowDelta=-self.AMOUNT)                        # as if the amount had come back to the payer
        self.release(pay=other)
        self.assertEqual(self.drive("run", "--upto", "yr"), 2)
        self.assertEqual(self.sends(), 0)
        self.assertIn("yr: the payer's net outflow %d is not the planned %d" % (self.FEE - self.AMOUNT, self.FEE), self.log_text())

    def test_a_release_before_its_proof_is_in_the_state_plans_the_fee(self):
        self.runbook([{"id": "yr", "chain": "yolo", "action": "release", "expect": "mined", "params": {"n": 0, "proof": "pp", "payTree": "$payer.yolo"}}])
        self.assertEqual(self.plan_of(), (0, self.FEE, 0, self.FEE))   # no state.json at all
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, "state.json")))
        self.fresh()
        self.release(proof="not-yet")
        self.assertEqual(self.plan_of(), (0, self.FEE, 0, self.FEE))
        for n in (1, -1):                                               # a record the proof does not have
            self.assertEqual(self.plan_of(dict(self.steps[0], params={"n": n, "proof": "pp", "payTree": "$payer.yolo"})), (0, self.FEE, 0, self.FEE))
        refused = dict(self.steps[0], expect="refused", params={"n": 0, "proof": "pp", "payTree": "$payer.yolo"})
        self.assertEqual(self.plan_of(refused), (0, 0, 0, 0))

    def test_the_plan_shows_the_amount_returned(self):
        self.release()
        rc, out, _ = self.drive_err("plan")
        self.assertEqual(rc, 0)
        row = [l.split() for l in out.splitlines() if l.startswith("yr ")]
        self.assertEqual(len(row), 1)
        self.assertEqual(row[0][4:8], ["0", str(self.FEE), str(self.AMOUNT), str(self.FEE - self.AMOUNT)])
        self.assertIn("TOTAL yolo  locked 0, fees %d, returned to payer %d, payer net outflow %d" % (self.FEE, self.AMOUNT, self.FEE - self.AMOUNT), out)
        self.assertIn("ERGO payer worst-case outflow 0 against", out)

    def test_every_other_action_plans_as_before(self):
        self.world()
        E, Y = 2000000, self.FEE
        cases = [
            ({"chain": "ergo", "action": "split", "params": {}}, (0, E, 0, E)),
            ({"chain": "yolo", "action": "mint-token", "params": {}}, (0, Y, 0, Y)),
            ({"chain": "yolo", "action": "start-vault", "params": {"value": 500000000}}, (500000000, Y, 0, 500000000 + Y)),
            ({"chain": "yolo", "action": "lock", "params": {"amount": 700000000}}, (700000000, Y, 0, 700000000 + Y)),
            ({"chain": "ergo", "action": "pause-set", "params": {"add": 3000000}}, (3000000, E, 0, 3000000 + E)),
            ({"chain": "yolo", "action": "pause-refresh", "params": {}}, (0, Y, 0, Y)),
            ({"chain": "ergo", "action": "return", "params": {"amount": 55}}, (0, E, 0, E)),
            ({"chain": "ergo", "action": "claim", "params": {"n": 0, "proof": "pv", "payTree": "$payer.ergo"}}, (0, E, 1000000, E)),
            ({"chain": "ergo", "action": "claim", "params": {"n": 0, "proof": "pv", "payTree": self.etree, "payValue": 4000000}}, (0, E, 4000000, E)),
            ({"chain": "ergo", "action": "claim", "params": {"n": 0, "proof": "pv", "payTree": "$payer.yolo"}}, (1000000, E, 0, 1000000 + E)),
            ({"chain": "ergo", "action": "relay-feed", "params": {"maxUpdates": 5, "take": 5000000}}, (0, 5 * E, 25000000, 5 * (E - 5000000))),
            ({"chain": "yolo", "action": "relay-feed", "params": {"maxUpdates": 2, "add": 7}}, (14, 2 * Y, 0, 2 * (Y + 7))),
            ({"chain": "ergo", "action": "fetch-proof", "params": {}}, (0, 0, 0, 0)),
            ({"chain": "ergo", "action": "wait-depth", "params": {}}, (0, 0, 0, 0)),
            ({"chain": "ergo", "action": "pair-check", "params": {}}, (0, 0, 0, 0)),
        ]
        r = load_driver().Run(self.run_dir, writable=False)
        for step, want in cases:
            for expect in ("mined", "refused"):
                s = dict(step, id="x", expect=expect)
                with self.subTest(action=step["action"], params=step["params"], expect=expect):
                    self.assertEqual(r.planned(s), want if expect == "mined" else (0, 0, 0, 0))


class ReorgBase(Base):
    """A YOLO chain reorganised on purpose: a second YOLO node (the alt node, a third mock with the yolo genesis), a
    held lock, the main node's branch that loses, and the rejoin, done by hand on the mocks."""

    def setUp(self):
        super().setUp()
        self.a = Mock("yolo-alt", self.ytree)
        self.a.genesis = self.y.genesis
        self.cfg["chains"]["yolo"]["altNodes"] = {"alt1": self.a.url}
        self.write_cfg()

    def tearDown(self):
        self.a.close()
        super().tearDown()

    def routes(self):
        r = {k: 100 for k in ALL_ROUTES}
        r.update({"alt1 " + k: 100 for k in ALL_ROUTES})
        return r

    def body(self, sid):
        with open(os.path.join(self.run_dir, "tx", sid + ".json")) as f:
            return json.load(f)["tx"]

    def drop_tx(self, m, body):
        """A transaction rolled back on a mock: out of the chain, its inputs unspent again, its outputs gone."""
        txid = body["id"]
        m.included.pop(txid, None)
        for i in body["inputs"]:
            if m.spent.get(i["boxId"]) == txid:
                del m.spent[i["boxId"]]
        for k, o in enumerate(body["outputs"]):
            bid = blake(box_bytes(o["value"], o["ergoTree"], o["creationHeight"], o["assets"], o["additionalRegisters"], txid, k)).hex()
            m.bytes.pop(bid, None)
            m.payer = [x for x in m.payer if x[0] != bid]

    def record_lines(self):
        p = os.path.join(self.run_dir, "record.txt")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return [l.strip() for l in f if l.strip()]

    def info_with(self, **extra):
        def hook(m):
            j = {"fullHeight": m.height, "bestFullHeaderId": m.header_at(m.height)["id"], "genesisBlockId": m.genesis,
                 "parameters": {"blockVersion": m.block_version}}
            j.update(extra)
            return 200, j
        return hook


class TestHoldAndReorg(ReorgBase):
    LOCK = {"amount": 1000000000, "recipientTree": "$payer.ergo"}

    def book(self, rs_params=None, sh_params=None, extra=()):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK, hold=True)},
                      {"id": "yd", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 2000000000, "recipientTree": "$payer.ergo"}},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": dict({"step": "yh", "node": "alt1"}, **(sh_params or {}))},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": rs_params or {"live": ["yh"], "dead": ["yd"]}}]
                     + list(extra))
        self.world()
        self.approve(steps=("sh",), routes=self.routes())

    def to_rejoin(self, adopt=True):
        """Held, the losing lock settled on the main node, the held one through the alt node, then the main node rolls
        back the losing lock and (adopt) takes the held one."""
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.drop_tx(self.y, self.body("yd"))
        if adopt:
            self.y.apply(self.body("yh"))

    def test_a_held_lock_is_kept_reserved_and_never_sent(self):
        self.book()
        v0 = self.state()["boxes"]["vault"]
        self.assertEqual(self.drive("run", "--upto", "yh"), 0)
        st = self.state()
        t = st["steps"]["yh"]
        self.assertEqual(t["status"], "HELD")
        self.assertEqual(self.posts(self.y), 0)
        self.assertEqual(self.posts(self.y, "/transactions/check"), 1)
        self.assertTrue(os.path.exists(t["txFile"]))
        self.assertEqual(t["firstInput"], v0)
        self.assertEqual(st["boxes"]["vault"], v0)                    # not advanced
        self.assertEqual(st["records"]["vault"]["locks"], [])
        self.assertTrue(t["reservedByHold"])
        for b in t["reservedByHold"]:
            self.assertIn(b, st["reserved"])
        self.assertEqual(t["snapshot"]["vaultBox"], v0)
        calls = len(self.stub_calls())
        self.assertEqual(self.drive("run", "--upto", "yh"), 0)        # never built, signed or sent again
        self.assertEqual(len(self.stub_calls()), calls)
        self.assertEqual(self.posts(self.y), 0)
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)        # the next lock spends the same Vault box
        st = self.state()
        yd = self.body("yd")
        self.assertEqual(yd["inputs"][0]["boxId"], v0)
        self.assertFalse(set(t["reservedByHold"]) & {i["boxId"] for i in yd["inputs"]})
        self.assertEqual(self.posts(self.y), 1)
        rc, out, _ = self.drive_err("status")
        self.assertEqual(rc, 0)
        self.assertIn("HELD", out)

    def test_send_held_posts_to_the_alt_node_only_and_changes_no_books(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        before = self.state()
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        st = self.state()
        t = st["steps"]["sh"]
        self.assertEqual(t["status"], "DONE")
        self.assertEqual(t["txId"], st["steps"]["yh"]["txId"])
        self.assertEqual(t["altBlock"], self.a.included[t["txId"]])
        self.assertEqual(self.a.sent_bodies, [self.body("yh")])
        self.assertEqual(self.posts(self.y), 1)                       # yd only
        for k in ("boxes", "records", "outflow", "reserved"):
            self.assertEqual(st[k], before[k], k)
        self.assertEqual(st["steps"]["yh"]["status"], "HELD")
        self.assertIn("alt1 POST /transactions", st["ergoRequests"])
        self.assertEqual(self.e.requests, [])

    def test_send_held_needs_an_approval_and_stops_past_the_accepted_height(self):
        self.book()
        os.remove(os.path.join(self.run_dir, "approved.json"))
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertEqual(self.a.requests, [])
        self.assertIn("no request of any kind is made to an alt node", self.log_text())
        self.approve(steps=("sh",), routes=self.routes())
        self.a.height = self.state()["steps"]["yh"]["acceptedThroughHeight"]
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertIn("is past the builder's acceptedThroughHeight", self.log_text())
        self.assertEqual(self.posts(self.a), 0)

    def test_send_held_guards_on_peers_and_mining(self):
        for name, info, ok in (("fields missing", {}, False), ("peers 1", {"peersCount": 1, "isMining": True}, False),
                               ("not mining", {"peersCount": 0, "isMining": False}, False), ("peers as text", {"peersCount": "0", "isMining": True}, False),
                               ("both hold", {"peersCount": 0, "isMining": True}, True)):
            with self.subTest(case=name):
                self.fresh()
                self.book(sh_params={"requirePeers": 0, "requireMining": True})
                self.assertEqual(self.drive("run", "--upto", "yd"), 0)
                self.a.info_hook = self.info_with(**info)
                self.assertEqual(self.drive("run", "--upto", "sh"), 0 if ok else 2)
                self.assertEqual(self.posts(self.a), 1 if ok else 0)
                if not ok:
                    self.assertIn("sh: the alt node alt1 reports", self.log_text())
                    self.assertEqual(self.state()["steps"]["sh"]["status"], "NEW")

    def test_reorg_settle_puts_the_yolo_side_right(self):
        self.book(extra=[{"id": "yl2", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 300000000, "recipientTree": "$payer.ergo"}}])
        self.to_rejoin()
        st0 = self.state()
        yh, yd = st0["steps"]["yh"], st0["steps"]["yd"]
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        rec = blake(bytes.fromhex(self.etree)).hex()
        self.assertEqual(st["steps"]["rs"]["status"], "DONE")
        self.assertEqual(st["steps"]["yd"]["status"], "ROLLED-BACK")
        self.assertEqual(st["steps"]["yd"]["rolledBackBy"], yh["txId"])
        self.assertEqual(st["steps"]["yh"]["status"], "SETTLED")
        self.assertTrue(st["steps"]["yh"]["booked"])
        self.assertEqual(st["boxes"]["vault"], yh["outputIds"][0])
        self.assertEqual(st["records"]["vault"]["locks"], [[rec, 1000000000]])
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] - yd["outflow"] + yh["outflow"])
        for b in yh["reservedByHold"]:
            self.assertNotIn(b, st["reserved"])
        self.assertEqual(st["proofs"], st0["proofs"])                  # a proof fetched before is kept untouched
        lines = self.record_lines()
        self.assertTrue(any("| yd | reorg-settle rs: ROLLED-BACK" in l for l in lines))
        self.assertTrue(any("| yh | reorg-settle rs: live" in l for l in lines))
        self.assertEqual(self.drive("run", "--upto", "yl2"), 0)       # the run goes on over the rolled-back step
        st = self.state()
        self.assertEqual(self.body("yl2")["inputs"][0]["boxId"], yh["outputIds"][0])
        self.assertEqual(len(st["records"]["vault"]["locks"]), 2)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)        # DONE stays DONE: no more requests to decide
        rc, out, _ = self.drive_err("status")
        self.assertIn("ROLLED-BACK", out)

    def test_dry_send_held_and_dry_reorg_settle_change_nothing(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.assertEqual(self.drive("dry", "sh"), 0)
        self.assertEqual((self.posts(self.a, "/transactions/check"), self.posts(self.a)), (1, 0))
        self.assertEqual(self.state()["steps"].get("sh", {}).get("status", "NEW"), "NEW")
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.drop_tx(self.y, self.body("yd"))
        self.y.apply(self.body("yh"))
        st0 = self.state()
        self.assertEqual(self.drive("dry", "rs"), 0)
        self.assertIn("dry rs: decided", self.log_text())
        st = self.state()
        for k in ("boxes", "records", "outflow", "reserved"):
            self.assertEqual(st[k], st0[k], k)
        self.assertEqual(st["steps"]["yd"]["status"], "SETTLED")
        self.assertEqual(self.drive("witness", "sh"), 0)

    def test_a_dead_step_still_in_the_pool_waits_with_boxes_kept(self):
        self.book()
        self.to_rejoin()
        yd = self.state()["steps"]["yd"]["txId"]
        self.y.mempool.add(yd)
        st0 = self.state()
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        st = self.state()
        self.assertIn("still in the main node's pool", self.log_text())
        for k in ("boxes", "records", "outflow", "reserved"):
            self.assertEqual(st[k], st0[k], k)
        self.assertEqual(st["steps"]["yd"]["status"], "SETTLED")
        self.assertEqual(st["steps"]["yh"]["status"], "HELD")
        self.y.mempool.clear()
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.assertEqual(self.state()["steps"]["yd"]["status"], "ROLLED-BACK")

    def test_unknown_answers_decide_nothing(self):
        cases = {"a 404 for the box": lambda path: (404, {"error": 404}) if path.startswith("/blockchain/box/byId/") else None,
                 "a 500 for the spender": lambda path: (500, {"error": 500}) if path.startswith("/blockchain/transaction/byId/") else None,
                 "a 404 for the Vault box": lambda path: (404, {"error": 404}) if path.startswith("/utxo/byIdBinary/") else None}
        for name, hook in list(cases.items()) + [("garbage for the box", None)]:
            with self.subTest(case=name):
                self.fresh()
                self.book()
                self.to_rejoin()
                st0 = self.state()
                if hook:
                    self.y.get_hook = hook
                else:
                    self.y.raw_hook = lambda m, p: (200, {"Content-Type": "application/json", "Content-Length": "3"}, b"[1,") if p.startswith("/blockchain/box/byId/") else None
                self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                st = self.state()
                for k in ("boxes", "records", "outflow", "reserved"):
                    self.assertEqual(st[k], st0[k], k)
                self.assertEqual(st["steps"]["yd"]["status"], "SETTLED")
                self.assertNotIn("STOP |", self.log_text())
                self.y.get_hook = self.y.raw_hook = None
                self.assertEqual(self.drive("run", "--upto", "rs"), 0)

    def test_wrong_fates_stop(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)        # no reorganisation on the main node
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: dead step yd: its first input", self.log_text())
        self.assertIn("did not lose", self.log_text())
        self.assertEqual(self.state()["steps"]["yd"]["status"], "SETTLED")
        self.fresh()
        self.book()
        self.to_rejoin(adopt=False)                                   # a third transaction spent the Vault box
        v0 = self.state()["steps"]["yh"]["firstInput"]
        self.y.height += 1
        self.y.spent[v0] = "ee" * 32
        self.y.included["ee" * 32] = self.y.height
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: live step yh: its first input %s was spent by another transaction" % v0, self.log_text())
        self.assertEqual(self.state()["steps"]["yh"]["status"], "HELD")

    def test_live_not_yet_in_the_chain_waits(self):
        self.book()
        self.to_rejoin(adopt=False)                                   # rolled back, the held one not yet mined
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertIn("not yet in the chain", self.log_text())
        self.y.apply(self.body("yh"))
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)

    def test_a_vault_step_since_the_hold_that_is_not_named_stops(self):
        self.book(rs_params={"live": ["yh"]})
        self.to_rejoin()
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("not the held snapshot plus the dead steps", self.log_text())

    def test_without_if_held_a_live_step_never_posted_stops(self):
        self.book()
        self.runbook([s for s in self.steps if s["id"] != "sh"])
        st = self.state()
        st["runbookSha256"] = self.sha()
        self.write_state(st)
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.drop_tx(self.y, self.body("yd"))
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: live step(s) yh were never posted through send-held", self.log_text())
        self.assertEqual(self.state()["steps"]["yh"]["status"], "HELD")

    def test_if_held_drops_the_held_lock_and_mines_the_dead_one_again(self):
        self.book(rs_params={"live": ["yh"], "dead": ["yd"], "ifHeld": "again"}, sh_params={"requirePeers": 0, "requireMining": True},
                  extra=[{"id": "y9", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 1000000000}]}}])
        sha = self.state()["runbookSha256"]
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        held = self.state()["steps"]["yh"]
        yd = self.body("yd")
        self.drop_tx(self.y, yd)                                      # the alt branch won without either lock
        self.assertEqual(self.drive("leave", "sh"), 0)                # the cut never held: the send-held is given up, never posted
        self.assertEqual(self.state()["steps"]["sh"]["status"], "LEFT")
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # sh passed over; dropped; yd posted again (the same bytes)
        st = self.state()
        self.assertEqual(st["steps"]["yh"]["status"], "DROPPED")
        self.assertEqual(self.y.sent_bodies[-1], yd)
        for b in held["reservedByHold"]:
            self.assertIn(b, st["reserved"])                          # not before the tip is past its accepted height
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        self.assertEqual(st["steps"]["rs"]["status"], "DONE")
        self.assertEqual(st["steps"]["yd"]["status"], "SETTLED")
        self.assertEqual(st["boxes"]["vault"], st["steps"]["yd"]["outputIds"][0])
        self.assertTrue(any("| yh | lock DROPPED" in l for l in self.record_lines()))
        self.assertTrue(any("| yd | reorg-settle rs: settled again" in l for l in self.record_lines()))
        r = self.driver().Run(self.run_dir)
        r.release_dropped("yolo", held["freshnessBound"])             # past acceptedThroughHeight, a node could still accept it
        self.assertGreater(held["freshnessBound"], held["acceptedThroughHeight"])
        for b in held["reservedByHold"]:
            self.assertIn(b, r.state["reserved"])
        self.y.height = held["freshnessBound"] + 1
        self.assertEqual(self.drive("run", "--upto", "y9"), 0)
        for b in held["reservedByHold"]:
            self.assertNotIn(b, self.state()["reserved"])
        self.assertTrue(any("| sh | send-held LEFT (was NEW): the held bytes of yh were never posted" in l for l in self.record_lines()))
        self.assertEqual(self.a.requests, [])                         # the dropped lock was never sent; the alt node never asked
        self.assertEqual(self.state()["runbookSha256"], sha)


class TestAgain(ReorgBase):
    """reorg-settle's again steps: posted again while far from their last accepted height, built afresh at a higher fee
    near it, and settled by whichever attempt lands."""

    def book(self, margin=10, factor=None):
        rs = {"live": ["yh"], "again": ["yp"], "rebuildMargin": margin}
        if factor:
            rs["rebuildFeeFactor"] = factor
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                      {"id": "yp", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+10"}},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1"}},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": rs}])
        self.world()
        self.approve(steps=("sh",), routes=self.routes())
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.old = self.body("yp")
        self.drop_tx(self.y, self.old)                                # rolled back with the losing branch
        self.y.apply(self.body("yh"))
        return self.state()

    def test_below_the_margin_the_same_bytes_are_posted_again(self):
        st0 = self.book()
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.y.sent_bodies[-1], self.old)
        self.assertIn("the same signed transaction %s posted again" % self.old["id"], self.log_text())
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        t = st["steps"]["yp"]
        self.assertEqual(t["txId"], self.old["id"])
        self.assertEqual(t["blockBefore"], st0["steps"]["yp"]["block"])
        self.assertEqual(t["block"], self.y.included[self.old["id"]])
        self.assertEqual(st["boxes"]["pauseY"], st0["boxes"]["pauseY"])
        self.assertTrue(any("| yp | reorg-settle rs: settled again in block %d" % t["block"] in l for l in self.record_lines()))

    def test_a_refused_post_again_is_logged_and_decides_nothing(self):
        self.book()
        self.y.post_hook = lambda path, body: (400, {"error": 400, "detail": "TEST refused"}) if path == "/transactions" else None
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertIn("posting %s again was refused" % self.old["id"], self.log_text())
        self.assertEqual(self.state()["steps"]["yp"]["status"], "SETTLED")
        self.assertEqual(self.state()["steps"].get("rs", {}).get("status", "NEW"), "NEW")

    def test_in_the_pool_waits_and_spent_by_another_stops(self):
        self.book()
        self.y.mempool.add(self.old["id"])
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertIn("is in the main node's pool; waiting", self.log_text())
        self.y.mempool.clear()
        first = self.old["inputs"][0]["boxId"]
        self.y.height += 1
        self.y.spent[first] = "ee" * 32
        self.y.included["ee" * 32] = self.y.height
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: again step yp: its first input %s was spent by another transaction" % first, self.log_text())

    def test_at_the_margin_it_is_built_afresh_at_twice_the_fee_and_the_new_one_lands(self):
        st0 = self.book(margin=10)
        self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.y.on_send = "drop"
        rc = self.drive("run", "--upto", "rs")
        self.assertEqual(rc, 3)
        st = self.state()
        t = st["steps"]["yp"]
        self.assertEqual(t["status"], "NEW")
        self.assertEqual([x["txId"] for x in t["attempts"]], [self.old["id"]])
        self.assertEqual(t["rebuildFee"], 2 * 1000000)
        self.assertEqual(st["boxes"]["pauseY"], self.old["inputs"][0]["boxId"])       # un-booked
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] - st0["steps"]["yp"]["outflow"])
        r = load_driver().Run(self.run_dir, writable=False)
        self.assertEqual(r.planned(self.steps[1])[1], 2 * 1000000)                    # the plan's fee for this attempt
        self.y.on_send = "mine"
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)          # built afresh, sent, settled, booked; then rs decides
        st = self.state()
        t = st["steps"]["yp"]
        new = self.y.sent_bodies[-1]
        self.assertNotEqual(new["id"], self.old["id"])
        self.assertEqual(new["inputs"][0]["boxId"], self.old["inputs"][0]["boxId"])
        self.assertEqual(new["outputs"][-2], dict(new["outputs"][-2], ergoTree=FEE_TREE, value=2000000))
        self.assertEqual((t["status"], t["txId"], t["landed"], t["notMined"], t["fee"]), ("SETTLED", new["id"], new["id"], [self.old["id"]], 2000000))
        self.assertEqual(t["outflow"], 2000000)
        held = st0["steps"]["yh"]["outflow"]                            # reorg-settle books the live lock too
        lines = [l for l in self.record_lines() if l.startswith("RECORD | yp | pause-set |") or "| yp | pause-set |" in l]
        self.assertTrue(any("landed %s; not mined: %s" % (new["id"], self.old["id"]) in l and "fee 2000000" in l for l in lines), lines)
        st = self.state()
        self.assertEqual(st["steps"]["rs"]["status"], "DONE")
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] - st0["steps"]["yp"]["outflow"] + t["outflow"] + held)
        self.assertEqual(st["steps"]["yp"]["blockBefore"], st0["steps"]["yp"]["block"])
        self.assertEqual(st["boxes"]["pauseY"], t["outputIds"][0])

    def test_the_old_attempt_landing_after_the_rebuild_settles_it_booked_once(self):
        st0 = self.book(margin=10)
        self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)          # put back
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)          # the new attempt is posted, not mined
        st = self.state()
        new_id = st["steps"]["yp"]["txId"]
        self.assertEqual(st["steps"]["yp"]["status"], "SENT")
        self.y.apply(self.old)                                          # the old one lands instead
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        t = st["steps"]["yp"]
        self.assertEqual((t["status"], t["txId"], t["landed"], t["notMined"]), ("SETTLED", self.old["id"], self.old["id"], [new_id]))
        self.assertEqual(t["fee"], 1000000)                             # the landed one's fee
        self.assertEqual(t["outputIds"], st0["steps"]["yp"]["outputIds"])
        self.assertEqual(st["boxes"]["pauseY"], st0["steps"]["yp"]["outputIds"][0])
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] + st0["steps"]["yh"]["outflow"])   # the old one's, and the live lock's
        self.assertEqual(st["steps"]["rs"]["status"], "DONE")
        landed = [l for l in self.record_lines() if "| yp | pause-set |" in l and "landed" in l]
        self.assertEqual(len(landed), 1)
        self.assertIn("landed %s; not mined: %s" % (self.old["id"], new_id), landed[0])

    def test_the_old_attempt_landing_before_the_rebuild_is_sent_settles_it(self):
        st0 = self.book(margin=10)
        self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)          # put back, nothing built yet
        self.assertEqual(self.state()["steps"]["yp"]["status"], "NEW")
        self.y.apply(self.old)
        calls = len(self.stub_calls())
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.assertEqual(len(self.stub_calls()), calls)                 # never built again
        st = self.state()
        self.assertEqual((st["steps"]["yp"]["status"], st["steps"]["yp"]["landed"]), ("SETTLED", self.old["id"]))
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] + st0["steps"]["yh"]["outflow"])
        self.assertEqual(st["boxes"]["pauseY"], st0["steps"]["yp"]["outputIds"][0])

    def test_the_rebuild_fee_factor_sets_the_new_attempts_fee(self):
        st0 = self.book(margin=10, factor=3)
        self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.state()["steps"]["yp"]["rebuildFee"], 3000000)
        r = load_driver().Run(self.run_dir, writable=False)
        self.assertEqual(r.planned(self.steps[1]), (0, 3000000, 0, 3000000))
        self.assertEqual(r.fee_of("yolo", "yh"), 1000000)              # nothing else takes another fee
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        new = self.y.sent_bodies[-1]
        self.assertEqual(new["outputs"][-2]["value"], 3000000)
        self.assertEqual(self.state()["steps"]["yp"]["fee"], 3000000)

    def test_unknown_answer_for_an_again_step_waits(self):
        self.book()
        self.y.get_hook = lambda path: (404, {"error": 404}) if path.startswith("/blockchain/box/byId/" + self.old["inputs"][0]["boxId"]) else None
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.posts(self.y), 1)                         # yp's first send and nothing more (yh only went to the alt node)
        self.assertEqual(self.state()["steps"]["yp"]["status"], "SETTLED")

    def test_a_step_with_no_earlier_attempt_keeps_its_fate_rules(self):
        """A plain step whose first input is spent by another transaction is SUPERSEDED as before."""
        self.runbook(self.steps[1:])
        self.e.on_send = "supersede"
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 2)
        self.assertEqual(self.state()["steps"]["e1"]["status"], "SUPERSEDED")


class TestSavedHeaders(Base):
    """save-headers on the YOLO node, both branches fed to the Ergo relay from the state, and the claim that must be
    refused because its header is off the relay's best chain."""

    def book(self, feeds, claim=None):
        steps = [{"id": "ys1", "chain": "yolo", "action": "save-headers", "expect": "checked", "params": {"from": 991, "to": 995, "as": "lose"}},
                 {"id": "ys2", "chain": "yolo", "action": "save-headers", "expect": "checked", "params": {"from": 991, "to": 997, "as": "win"}}]
        for i, (name, extra) in enumerate(feeds):
            steps.append({"id": "ef%d" % (i + 1), "chain": "ergo", "action": "relay-feed", "expect": "mined",
                          "params": dict({"role": "relayE", "saved": name, "maxUpdates": 5, "batch": 2}, **extra)})
        if claim is not None:
            steps.append({"id": "ec", "chain": "ergo", "action": "claim", "expect": "refused", "params": dict({"n": 0, "proof": "pd", "payTree": "$payer.ergo", "offChain": True}, **claim)})
        self.runbook(steps)
        st = self.world()
        st["relays"]["relayE"]["kind"] = "batch"
        self.write_state(st)
        self.approve(steps=tuple(s["id"] for s in steps if s["chain"] == "ergo"))
        self.assertEqual(self.drive("run", "--upto", "ys1"), 0)
        self.y.fork_at(991)
        self.assertEqual(self.drive("run", "--upto", "ys2"), 0)

    def relay(self):
        return load_driver().Run(self.run_dir, writable=False).relay_view("relayE")

    def test_save_headers_keeps_each_branch(self):
        self.book([])
        st = self.state()
        lose, win = st["saved"]["lose"], st["saved"]["win"]
        self.assertEqual([x[0] for x in lose["headers"]], list(range(991, 996)))
        self.assertEqual(win["headers"][-1][1], self.y.header_at(997)["id"])
        self.assertNotEqual(lose["headers"][0][1], win["headers"][0][1])
        self.assertEqual(lose["parent"], win["parent"])
        self.assertEqual(lose["parent"], self.y.header_at(990)["id"])
        for a, b in zip(lose["headers"], lose["headers"][1:]):
            self.assertEqual(DRV.parse_header(bytes.fromhex(b[2]))[0], a[1])
        rc, out, _ = self.drive_err("status")
        self.assertIn("saved lose: 5 yolo headers, heights 991 to 995", out)

    def test_save_headers_under_a_name_with_other_content_stops(self):
        self.book([])
        steps = self.steps + [{"id": "ys3", "chain": "yolo", "action": "save-headers", "expect": "checked", "params": {"from": 991, "to": 995, "as": "lose"}},
                              {"id": "ys4", "chain": "yolo", "action": "save-headers", "expect": "checked", "params": {"from": 991, "to": 997, "as": "win"}}]
        self.runbook(steps)
        st = self.state()
        st["runbookSha256"] = self.sha()
        self.write_state(st)
        self.assertEqual(self.drive("run", "--upto", "ys3"), 2)
        self.assertIn("ys3: saved headers lose already exist with other content", self.log_text())
        st = self.state()
        st["steps"]["ys3"] = {"status": "DONE"}
        self.write_state(st)
        self.assertEqual(self.drive("run", "--upto", "ys4"), 0)          # the same content again: fine

    def test_save_headers_stops_when_the_chain_changes_while_read(self):
        self.runbook([{"id": "ys1", "chain": "yolo", "action": "save-headers", "expect": "checked", "params": {"from": 991, "to": 995, "as": "lose"}}])
        old = self.y.header_at(993)["id"]
        self.y.fork_at(993)
        self.y.header_at(995)
        self.y.get_hook = lambda path: (200, [old]) if path == "/blocks/at/993" else None
        self.assertEqual(self.drive("run", "--upto", "ys1"), 2)
        self.assertIn("is not the child of %s" % old, self.log_text())
        self.assertNotIn("saved", self.state())

    def test_a_saved_feed_whose_tip_moves_then_one_whose_tip_moves_again(self):
        self.book([("lose", {"expectTip": "moves"}), ("win", {"expectTip": "moves", "batch": 4})])
        n = len(self.y.requests)
        self.assertEqual(self.drive("run", "--upto", "ef2"), 0)
        self.assertEqual(len(self.y.requests), n)                         # nothing read from the source node
        st = self.state()
        self.assertEqual(len(st["steps"]["ef1"]["subs"]), 3)
        self.assertEqual(len(st["steps"]["ef2"]["subs"]), 2)
        lose, win = [x[1] for x in st["saved"]["lose"]["headers"]], [x[1] for x in st["saved"]["win"]["headers"]]
        self.assertEqual(st["relays"]["relayE"]["done"], lose + win)
        hm, cum, tip = self.relay()
        self.assertEqual(tip, win[-1])
        with open(st["relays"]["relayE"]["headerFile"]) as f:
            ids = {l.split()[1] for l in f if l.strip()}
        self.assertTrue(set(lose + win) <= ids)

    def test_a_saved_feed_whose_tip_stays(self):
        self.book([("win", {"expectTip": "moves"}), ("lose", {"expectTip": "stays"})])
        self.assertEqual(self.drive("run", "--upto", "ef2"), 0)
        st = self.state()
        win = [x[1] for x in st["saved"]["win"]["headers"]]
        self.assertEqual(self.relay()[2], win[-1])
        self.assertEqual(st["steps"]["ef2"]["status"], "DONE")

    def test_an_expected_tip_that_cannot_hold_stops_before_any_send(self):
        self.book([("win", {"expectTip": "moves"}), ("lose", {"expectTip": "moves"})])
        self.assertEqual(self.drive("run", "--upto", "ef1"), 0)
        sends = self.posts(self.e)
        self.assertEqual(self.drive("run", "--upto", "ef2"), 2)
        self.assertIn("ef2: expectTip moves cannot hold", self.log_text())
        self.assertEqual(self.posts(self.e), sends)
        self.assertEqual(self.state()["steps"].get("ef2", {}).get("subs", []), [])

    def test_a_first_header_whose_parent_is_not_recorded_stops(self):
        self.book([("lose", {"first": 2})])
        self.assertEqual(self.drive("run", "--upto", "ef1"), 2)
        self.assertIn("is not recorded by the relay relayE; nothing sent", self.log_text())
        self.assertEqual(self.posts(self.e), 0)

    def test_a_builder_note_unlike_the_drivers_records_stops(self):
        self.book([("lose", {"expectTip": "moves"})])
        self.set_ctl(wrongTipNote=True)
        self.assertEqual(self.drive("run", "--upto", "ef1"), 2)
        self.assertIn("ef1.1: the builder's spec does not say 'the tip moves to", self.log_text())
        self.assertEqual(self.posts(self.e), 0)

    def test_a_normal_feed_after_saved_feeds_has_no_fork(self):
        self.book([("lose", {}), ("win", {})])
        steps = self.steps + [{"id": "ef3", "chain": "ergo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayE", "height": 998, "maxUpdates": 2}}]
        self.runbook(steps)
        st = self.state()
        st["runbookSha256"] = self.sha()
        self.write_state(st)
        self.approve(steps=("ef1", "ef2", "ef3"))
        self.assertEqual(self.drive("run", "--upto", "ef3"), 0)
        self.assertEqual(self.relay()[2], self.y.header_at(998)["id"])

    def claim_world(self, header_of, **claim):
        self.book([("lose", {}), ("win", {})], claim=claim)
        self.assertEqual(self.drive("run", "--upto", "ef2"), 0)
        st = self.state()
        hid = header_of(st)
        st["proofs"]["pd"] = {"of": "vault", "boxId": st["boxes"]["vault"], "boxBytes": self.y.bytes[st["boxes"]["vault"]], "header": hid,
                              "height": 993, "headerBytes": "", "proof": "ab", "records": [[blake(bytes.fromhex(self.etree)).hex(), 10 ** 9]]}
        self.write_state(st)
        pool = st["boxes"]["pool"]
        self.e.policy = lambda tx: tx["inputs"][0]["boxId"] != pool
        return st

    def test_an_off_chain_claim_with_enough_work_is_refused_for_that_reason(self):
        self.claim_world(lambda st: st["saved"]["lose"]["headers"][2][1], requireBuried=True, depth=4)
        sends = self.posts(self.e)
        self.assertEqual(self.drive("run", "--upto", "ec"), 0)
        t = self.state()["steps"]["ec"]
        self.assertEqual(t["status"], "REFUSED-OK")
        self.assertTrue(t["offChain"])
        self.assertEqual(self.posts(self.e), sends)
        self.assertIn("buried", self.log_text())

    def test_an_off_chain_claim_without_enough_work_waits(self):
        self.claim_world(lambda st: st["saved"]["lose"]["headers"][2][1], requireBuried=True, depth=5)
        calls = len(self.stub_calls())
        checks = self.posts(self.e, "/transactions/check")
        self.assertEqual(self.drive("run", "--upto", "ec"), 3)
        self.assertIn("DEPTH 5 needs", self.log_text())
        self.assertEqual(len(self.stub_calls()), calls)
        self.assertEqual(self.posts(self.e, "/transactions/check"), checks)

    def test_an_off_chain_claim_stops_when_the_header_is_on_the_best_chain_unrecorded_or_unnoted(self):
        cases = (("on the best chain", lambda st: st["saved"]["win"]["headers"][2][1], {}, "is on the relay's best chain"),
                 ("not recorded", lambda st: self.y.header_at(999)["id"], {}, "is not recorded by the relay relayE"),
                 ("no note", lambda st: st["saved"]["lose"]["headers"][2][1], {"noOffNote": True}, "the builder's spec does not say"))
        for name, of, ctl, words in cases:
            with self.subTest(case=name):
                self.fresh()
                self.claim_world(of)
                if ctl:
                    self.set_ctl(**ctl)
                checks = self.posts(self.e, "/transactions/check")
                self.assertEqual(self.drive("run", "--upto", "ec"), 2)
                self.assertIn("ec: ", self.log_text())
                self.assertIn(words, self.log_text())
                self.assertEqual(self.posts(self.e, "/transactions/check"), checks)


class TestReorgRunbookAndPlan(ReorgBase):
    def full(self):
        return [{"id": "ys", "chain": "yolo", "action": "save-headers", "expect": "checked", "params": {"from": 991, "to": "tip", "max": 20, "as": "lose"}},
                {"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayE", "saved": "lose", "maxUpdates": 3, "expectTip": "moves"}},
                {"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                {"id": "yd", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo"}},
                {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1", "requirePeers": 0, "requireMining": True}},
                {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh"], "dead": ["yd"], "rebuildMargin": 5, "rebuildFeeFactor": 3}},
                {"id": "ec", "chain": "ergo", "action": "claim", "expect": "refused", "params": {"n": 0, "proof": "pv", "payTree": "$payer.ergo", "offChain": True, "requireBuried": True, "depth": 3}}]

    def test_the_plan_takes_every_new_action(self):
        self.runbook(self.full())
        self.world()
        rc, out, _ = self.drive_err("plan")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.y.requests + self.e.requests + self.a.requests, [])
        self.assertIn("requests to the yolo alt nodes", out)
        self.assertIn("alt1 POST /transactions", out)
        self.assertIn("alt1 GET /info", out)
        r = load_driver().Run(self.run_dir, writable=False)
        by = {s["id"]: r.request_plan(s) for s in r.runbook}
        self.assertEqual(by["ys"]["yolo"]["GET /blocks/at/{height}"], 21)
        self.assertNotIn("yolo", {k for k in by["ef"] if k != "ergo"})        # a saved feed reads nothing from the source
        self.assertEqual(by["sh"]["alt"]["alt1 GET /info"], 3 + 2 * r.witness_rounds())     # chain check, tip, guards; per poll the tip and the guards before a rebroadcast
        self.assertNotIn("POST /transactions", by["yh"]["yolo"])
        self.assertIn("POST /transactions/check", by["yh"]["yolo"])
        self.assertEqual(by["rs"]["yolo"]["GET /blockchain/box/byId/{id}"], 2)
        for sid in ("ys", "sh", "rs"):
            self.assertEqual(r.planned(r.step(sid)), (0, 0, 0, 0))
        self.assertEqual(self.drive_err("status")[0], 0)

    def test_an_approval_with_alt_keys_needs_the_alt_node_in_the_config(self):
        self.runbook(self.full())
        self.world()
        self.approve(steps=("sh",), routes=self.routes())
        r = self.driver().Run(self.run_dir)
        self.assertIn("alt1 GET /info", r.load_approval()["routes"])
        del self.cfg["chains"]["yolo"]["altNodes"]
        self.write_cfg()
        self.runbook([s for s in self.full() if s["id"] not in ("sh",)])
        self.approve(steps=("ef",), routes=self.routes())
        r = self.driver().Run(self.run_dir)
        with self.assertRaises(Exception) as cm:
            r.load_approval()
        self.assertIn("is not a known route", str(cm.exception))

    def test_the_runbook_check_refuses_bad_new_params(self):
        def with_(sid, **p):
            steps = [dict(s) for s in self.full()]
            for s in steps:
                if s["id"] == sid:
                    s["params"] = dict(s["params"], **p)
                    for k in [k for k, v in p.items() if v is None]:
                        del s["params"][k]
            return steps
        cases = {"save-headers from 1": with_("ys", **{"from": 1}),
                 "save-headers to below from": with_("ys", to=990),
                 "save-headers as with a space": with_("ys", **{"as": "a b"}),
                 "a saved feed of an unknown name": with_("ef", saved="nope"),
                 "a saved feed with a height target too": with_("ef", height=999),
                 "a saved feed without maxUpdates": with_("ef", maxUpdates=None),
                 "expectTip sideways": with_("ef", expectTip="sideways"),
                 "hold false": with_("yh", hold=False),
                 "send-held of an unheld lock": with_("sh", step="yd"),
                 "send-held to an unknown node": with_("sh", node="alt9"),
                 "requirePeers negative": with_("sh", requirePeers=-1),
                 "requireMining false": with_("sh", requireMining=False),
                 "dead without live": with_("rs", live=[]),
                 "a step named twice": with_("rs", again=["yd"]),
                 "a live step that is not held": with_("rs", live=["yd"], dead=[]),
                 "rebuildFeeFactor 1": with_("rs", rebuildFeeFactor=1),
                 "ifHeld other": with_("rs", ifHeld="drop"),
                 "an unknown reorg-settle key": with_("rs", later=1),
                 "offChain on a mined claim": [dict(s, expect="mined") if s["id"] == "ec" else s for s in self.full()],
                 "requireBuried without depth": with_("ec", depth=None)}
        cases["send-held on ergo"] = [dict(s, chain="ergo") if s["id"] == "sh" else s for s in self.full()]
        for name, steps in cases.items():
            with self.subTest(case=name):
                self.runbook(steps)
                rc, _, err = self.drive_err("plan")
                self.assertEqual(rc, 1, name)
                self.assertIn("USAGE: runbook", err)
        self.runbook(self.full())
        self.assertEqual(self.drive_err("plan")[0], 0)

    def test_bad_alt_nodes_in_the_config_are_refused(self):
        for name, alts in (("a list", ["x"]), ("named GET", {"GET": self.a.url}), ("the yolo node again", {"b": self.y.url + "/"}),
                           ("not http", {"b": "ftp://127.0.0.1:1"})):
            with self.subTest(case=name):
                self.cfg["chains"]["yolo"]["altNodes"] = alts
                self.write_cfg()
                self.assertEqual(self.drive_err("plan")[0], 1)
        self.assertEqual(self.y.requests + self.a.requests, [])


class TestPacing(ReorgBase):
    """chains.<chain>.minGapSeconds: the starts of two requests to one node are at least that far apart, on a monotonic
    clock; the clock and the sleep are replaced here, so nothing really sleeps."""

    def paced(self, gap):
        if gap is not None:
            self.cfg["chains"]["yolo"]["minGapSeconds"] = gap
            self.write_cfg()
        d = self.driver()
        now, naps = [100.0], []
        d.Run.clock = lambda run: now[0]

        def nap(run, seconds):
            naps.append(seconds)
            now[0] += seconds
        d.Run.nap = nap
        return d, now, naps

    def test_two_requests_in_a_row_to_one_node_wait_the_gap(self):
        d, now, naps = self.paced(5)
        r = d.Run(self.run_dir)
        r.identified.add("yolo")
        r.request("yolo", "GET", "/info", sid="t")                    # the first request of a process waits one gap
        self.assertEqual(naps, [5])
        now[0] += 2
        r.request("yolo", "GET", "/info", sid="t")
        self.assertEqual(naps, [5, 3])
        now[0] += 6
        r.request("yolo", "GET", "/info", sid="t")                    # the gap has passed: no wait
        self.assertEqual(naps, [5, 3])
        self.assertEqual(len(self.y.requests), 3)

    def test_the_main_node_and_an_alt_node_do_not_wait_on_each_other(self):
        d, now, naps = self.paced(5)
        self.approve(steps=("t",), routes=self.routes())
        r = d.Run(self.run_dir)
        r.identified |= {"yolo", "alt alt1"}
        r.request("yolo", "GET", "/info", sid="t")
        r.request("yolo", "GET", "/info", sid="t", node="alt1")
        self.assertEqual(naps, [5, 5])                                # each node's first request waits its own one gap
        r.request("yolo", "GET", "/info", sid="t", node="alt1")
        r.request("yolo", "GET", "/info", sid="t")
        self.assertEqual(naps, [5, 5, 5])                             # the alt node waited; the main node's gap had passed meanwhile
        self.assertEqual((len(self.y.requests), len(self.a.requests)), (2, 2))

    def test_the_witness_and_a_whole_run_are_paced(self):
        d, now, naps = self.paced(1)
        self.runbook(self.steps[:1])
        self.assertEqual(self.drive("run", "--upto", "y1", d=d), 0)
        self.assertTrue(naps)
        self.assertEqual(len(naps), len(self.y.requests))             # every request started a gap after the one before (the first, a gap after the process began)

    def test_no_gap_in_the_config_makes_no_sleep_call(self):
        d, now, naps = self.paced(None)
        self.runbook(self.steps[:1])
        self.assertEqual(self.drive("run", "--upto", "y1", d=d), 0)
        self.assertEqual(naps, [])

    def test_a_bad_gap_is_refused(self):
        for g in (-1, "5", True):
            with self.subTest(gap=g):
                self.cfg["chains"]["yolo"]["minGapSeconds"] = g
                self.write_cfg()
                self.assertEqual(self.drive_err("plan")[0], 1)

    def test_each_process_waits_one_gap_before_its_first_request_to_a_node(self):
        d, now, naps = self.paced(5)
        for _ in range(2):                                            # two processes, one right after the other
            r = d.Run(self.run_dir)
            r.identified.add("yolo")
            r.request("yolo", "GET", "/info", sid="t")
        self.assertEqual(naps, [5, 5])


# ---------------------------------------------------------------- the reorganisation steps: fates, leave, amend

def stale_tx(m, txid, height=None):
    """A get hook: the node's index still shows txid in a block that is not the node's block at that height."""
    def hook(path):
        if path.split("?")[0] == "/blockchain/transaction/byId/" + txid:
            return 200, {"id": txid, "inclusionHeight": height if height is not None else m.included.get(txid, m.height), "blockId": "ab" * 32}
        return None
    return hook


class HoldBase(ReorgBase):
    LOCK = TestHoldAndReorg.LOCK
    book = TestHoldAndReorg.book
    to_rejoin = TestHoldAndReorg.to_rejoin


class AgainBase(ReorgBase):
    book = TestAgain.book


class HeldBase(ReorgBase):
    """yh held, yd sent on the main node (the branch that loses), sh posting yh through the alt node with both guards,
    rs taking them with ifHeld "again"."""

    def book(self, rs=None, sh=None, extra=()):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                      {"id": "yd", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 2000000000, "recipientTree": "$payer.ergo"}},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined",
                       "params": dict({"step": "yh", "node": "alt1", "requirePeers": 0, "requireMining": True}, **(sh or {}))},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": rs or {"live": ["yh"], "dead": ["yd"], "ifHeld": "again"}}]
                     + list(extra))
        self.world()
        self.approve(steps=("sh",), routes=self.routes())
        self.a.info_hook = self.info_with(peersCount=0, isMining=True)


class TestDryIfHeld(HeldBase):
    def test_a_dry_reorg_settle_with_if_held_changes_nothing_and_send_held_still_works(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        st0, rec0 = self.state(), self.record_lines()
        self.assertEqual(self.drive("dry", "rs"), 0)                  # a preview before send-held: yh is not posted yet
        self.assertIn("dry rs: yh was never posted: it would be DROPPED", self.log_text())
        st = self.state()
        self.assertEqual(st["steps"], st0["steps"])
        self.assertEqual(st["reserved"], st0["reserved"])
        self.assertEqual(self.record_lines(), rec0)
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.assertEqual((self.posts(self.a), self.state()["steps"]["sh"]["status"]), (1, "DONE"))

    def test_a_dry_step_releases_no_reserved_box(self):
        self.book(extra=[{"id": "y9", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 1000000000}]}}])
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        held = self.state()["steps"]["yh"]
        self.drop_tx(self.y, self.body("yd"))
        self.assertEqual(self.drive("leave", "sh"), 0)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.y.height = held["acceptedThroughHeight"] + 1
        st0 = self.state()
        self.assertEqual(self.drive("dry", "y9"), 0)                  # past the accepted height, but a dry run frees nothing
        self.assertEqual(self.state()["reserved"], st0["reserved"])
        self.assertNotIn("released", self.state()["steps"]["yh"])


class TestBestChainFates(HoldBase):
    """A spend counts only when the spending transaction's block is the node's block at that height."""

    def test_a_stale_index_decides_nothing_for_live_or_dead(self):
        for case in ("live", "dead"):
            with self.subTest(case=case):
                self.fresh()
                self.book()
                self.to_rejoin()
                st0 = self.state()
                yh, yd = st0["steps"]["yh"], st0["steps"]["yd"]
                if case == "live":
                    self.y.get_hook = stale_tx(self.y, yh["txId"])
                else:                                                 # the dead lock's own spend still shown, in its old block
                    def hook(path, v0=yd["firstInput"], yd=yd):
                        p = path.split("?")[0]
                        if p == "/blockchain/box/byId/" + v0:
                            return 200, {"boxId": v0, "spentTransactionId": yd["txId"]}
                        return stale_tx(self.y, yd["txId"], yd["block"])(path)
                    self.y.get_hook = hook
                self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                self.assertIn("which is not the yolo node's best chain there; taken as unknown", self.log_text())
                self.assertNotIn("STOP |", self.log_text())
                st = self.state()
                for k in ("boxes", "records", "outflow", "reserved"):
                    self.assertEqual(st[k], st0[k], k)
                self.assertEqual((st["steps"]["yh"]["status"], st["steps"]["yd"]["status"]), ("HELD", "SETTLED"))
                self.y.get_hook = None
                self.assertEqual(self.drive("run", "--upto", "rs"), 0)
                self.assertEqual(self.state()["steps"]["yd"]["status"], "ROLLED-BACK")

    def test_another_spender_not_yet_in_a_block_is_unknown_and_stops_only_once_it_is(self):
        self.book()
        self.to_rejoin(adopt=False)
        v0 = self.state()["steps"]["yh"]["firstInput"]
        self.y.spent[v0] = "ee" * 32                                  # spent by a third transaction the index has no block for yet
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertIn("rs: live step yh: first input %s spent by %s, not yet seen in a block; no decision" % (v0, "ee" * 32), self.log_text())
        self.assertNotIn("STOP |", self.log_text())
        self.y.height += 1
        self.y.included["ee" * 32] = self.y.height
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: live step yh: its first input %s was spent by another transaction" % v0, self.log_text())

    def test_the_plan_counts_the_block_lookup_of_reorg_settle(self):
        self.book()
        r = load_driver().Run(self.run_dir, writable=False)
        self.assertEqual(r.request_plan(r.step("rs"))["yolo"]["GET /blocks/at/{height}"], 2)


class TestBestChainAgain(AgainBase):
    def test_a_stale_index_decides_nothing_for_an_again_step(self):
        st0 = self.book()
        first, old = self.old["inputs"][0]["boxId"], self.old["id"]

        def hook(path):
            if path.split("?")[0] == "/blockchain/box/byId/" + first:
                return 200, {"boxId": first, "spentTransactionId": old}
            return stale_tx(self.y, old, st0["steps"]["yp"]["block"])(path)
        self.y.get_hook = hook
        n = len(self.y.sent_bodies)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(len(self.y.sent_bodies), n)                  # no decision at all: not settled again, not posted again
        self.assertIn("taken as unknown", self.log_text())
        self.assertEqual(self.state()["steps"].get("rs", {}).get("status", "NEW"), "NEW")
        self.y.get_hook = None
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # the index agrees: unspent, posted again
        self.assertEqual(self.y.sent_bodies[-1], self.old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)

    def test_a_stale_index_decides_nothing_for_an_earlier_attempt(self):
        for sent in (False, True):
            with self.subTest(rebuild_sent=sent):
                self.fresh()
                st0 = self.book(margin=10)
                self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
                self.assertEqual(self.drive("run", "--upto", "rs"), 3)    # put back
                if sent:
                    self.y.on_send = "drop"
                    self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                self.y.apply(self.old)
                self.y.get_hook = stale_tx(self.y, self.old["id"])
                calls, status = len(self.stub_calls()), self.state()["steps"]["yp"]["status"]
                self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                self.assertEqual(len(self.stub_calls()), calls)
                self.assertEqual(self.state()["steps"]["yp"]["status"], status)
                self.assertIn("which is not the node's best chain there; no decision", self.log_text())
                self.y.get_hook = None
                self.assertEqual(self.drive("run", "--upto", "rs"), 0)
                t = self.state()["steps"]["yp"]
                self.assertEqual((t["status"], t["landed"]), ("SETTLED", self.old["id"]))


class TestAgainWithoutHold(ReorgBase):
    """reorg-settle with no held lock (again only, forkAfter): a release settled again, and the steps above the fork."""
    REL = {"n": 0, "proof": "pp", "payTree": "$payer.yolo"}

    def book(self, rs, before=()):
        self.runbook(list(before) + [{"id": "yx", "chain": "yolo", "action": "release", "expect": "mined", "params": dict(self.REL)},
                                     {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": rs},
                                     {"id": "yx2", "chain": "yolo", "action": "release", "expect": "refused", "params": dict(self.REL)}])
        self.world()

    def test_an_unnamed_pause_set_settled_above_fork_after_stops(self):
        self.book({"again": ["yx"], "forkAfter": 1000},
                  before=[{"id": "yp", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+10"}}])
        self.assertEqual(self.drive("run", "--upto", "yx"), 0)
        self.drop_tx(self.y, self.body("yx"))
        self.drop_tx(self.y, self.body("yp"))
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: yp settled on the main node in block 1001, after the last common block 1000, and is not named in dead or again", self.log_text())
        self.assertEqual(self.state()["steps"].get("rs", {}).get("status", "NEW"), "NEW")

    def test_an_unnamed_yolo_relay_update_settled_above_fork_after_stops(self):
        self.book({"again": ["yx"], "forkAfter": 1000},
                  before=[{"id": "f", "chain": "yolo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayY", "height": 991, "maxUpdates": 2}}])
        self.approve(steps=("f",))
        self.assertEqual(self.drive("run", "--upto", "yx"), 0)
        self.assertEqual(self.state()["steps"]["f"]["subs"], ["f.1"])
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: f.1 settled on the main node in block 1001, after the last common block 1000", self.log_text())

    def test_a_release_named_again_is_mined_again_with_the_same_bytes(self):
        self.book({"again": ["yx"], "forkAfter": 1000})
        pre = self.state()["outflow"]["yolo"]
        self.assertEqual(self.drive("run", "--upto", "yx"), 0)
        st0 = self.state()
        t0, old = st0["steps"]["yx"], self.body("yx")
        self.assertLess(t0["outflow"], 0)                             # paid back to the payer: the fee less the amount
        self.drop_tx(self.y, old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.y.sent_bodies[-1], old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        t = st["steps"]["yx"]
        self.assertEqual((t["status"], t["txId"], t["blockBefore"]), ("SETTLED", t0["txId"], t0["block"]))
        self.assertEqual(st["records"]["vault"]["paid"], st0["records"]["vault"]["paid"])
        self.assertEqual(len(st["records"]["vault"]["paid"]), 1)
        self.assertEqual(st["boxes"]["vault"], t0["outputIds"][0])
        self.assertEqual(st["outflow"]["yolo"], pre + t0["outflow"])
        self.assertEqual(st["steps"]["rs"]["status"], "DONE")
        self.y.check_accepts = False
        self.assertEqual(self.drive("run", "--upto", "yx2"), 0)      # the second release of the record: refused
        self.assertEqual(self.state()["steps"]["yx2"]["status"], "REFUSED-OK")

    def test_a_release_named_again_is_rebuilt_at_the_margin_and_booked_once(self):
        self.book({"again": ["yx"], "forkAfter": 1000, "rebuildMargin": 10})
        pre = self.state()["outflow"]["yolo"]
        self.assertEqual(self.drive("run", "--upto", "yx"), 0)
        st0 = self.state()
        t0 = st0["steps"]["yx"]
        self.drop_tx(self.y, self.body("yx"))
        self.y.height = t0["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # put back: un-booked
        st1 = self.state()
        self.assertEqual(st1["steps"]["yx"]["status"], "NEW")
        self.assertEqual(st1["records"]["vault"]["paid"], [])
        self.assertEqual(st1["boxes"]["vault"], t0["firstInput"])
        self.assertNotIn("payment-yx", st1["boxes"])
        self.assertEqual(st1["outflow"]["yolo"], pre)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)        # rebuilt at twice the fee, sent, settled, booked; rs decides
        st = self.state()
        t = st["steps"]["yx"]
        self.assertEqual((t["status"], t["fee"], t["landed"], t["notMined"]), ("SETTLED", 2000000, t["txId"], [t0["txId"]]))
        self.assertNotEqual(t["txId"], t0["txId"])
        self.assertEqual(t["outflow"], t0["outflow"] + 1000000)
        self.assertEqual(st["outflow"]["yolo"], pre + t["outflow"])
        self.assertEqual(len(st["records"]["vault"]["paid"]), 1)
        self.assertEqual((st["boxes"]["vault"], st["boxes"]["payment-yx"]), (t["outputIds"][0], t["outputIds"][1]))
        self.assertEqual(st["steps"]["rs"]["status"], "DONE")
        self.y.check_accepts = False
        self.assertEqual(self.drive("run", "--upto", "yx2"), 0)

    def test_a_release_named_again_settled_by_its_old_attempt_is_booked_once(self):
        self.book({"again": ["yx"], "forkAfter": 1000, "rebuildMargin": 10})
        pre = self.state()["outflow"]["yolo"]
        self.assertEqual(self.drive("run", "--upto", "yx"), 0)
        st0 = self.state()
        t0, old = st0["steps"]["yx"], self.body("yx")
        self.drop_tx(self.y, old)
        self.y.height = t0["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # put back
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # the new attempt posted, not mined
        new_id = self.state()["steps"]["yx"]["txId"]
        self.y.apply(old)                                             # the old one lands instead
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        t = st["steps"]["yx"]
        self.assertEqual((t["status"], t["txId"], t["landed"], t["notMined"]), ("SETTLED", old["id"], old["id"], [new_id]))
        self.assertEqual((t["fee"], t["rebuildFee"], t["outputIds"]), (1000000, 1000000, t0["outputIds"]))
        self.assertEqual(st["outflow"]["yolo"], pre + t0["outflow"])
        self.assertEqual(len(st["records"]["vault"]["paid"]), 1)
        self.assertEqual(st["boxes"]["vault"], t0["outputIds"][0])
        with open(t["txFile"]) as f:
            self.assertEqual(json.load(f)["txId"], old["id"])


class TestLeave(HeldBase):
    def test_leave_before_posting_gives_the_send_held_up_with_no_request(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.assertEqual(self.drive("leave", "sh"), 0)
        self.assertEqual(self.state()["steps"]["sh"]["status"], "LEFT")
        self.assertTrue(any("| sh | send-held LEFT (was NEW): the held bytes of yh were never posted" in l for l in self.record_lines()))
        rc, out, _ = self.drive_err("witness", "sh")
        self.assertEqual(rc, 2)
        self.assertIn("LEFT", out)
        self.assertIn("LEFT", self.drive_err("status")[1])
        self.assertEqual(self.drive("leave", "sh"), 0)                # again: nothing changes
        self.assertEqual(len([l for l in self.record_lines() if "| sh | send-held LEFT" in l]), 1)
        self.assertEqual(self.a.requests, [])

    def test_leave_after_posting_and_the_held_lock_landing_later_on_the_main_node(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.a.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "sh"), 3)        # posted, never mined on the alt node
        self.assertEqual(self.state()["steps"]["sh"]["status"], "SENT")
        self.assertEqual(self.drive("leave", "sh"), 0)
        self.assertTrue(any("| sh | send-held LEFT (was SENT): the held bytes of yh were posted to the alt node alt1 (sentThrough)" in l
                            for l in self.record_lines()))
        n = len(self.a.requests)
        self.drop_tx(self.y, self.body("yd"))
        self.y.apply(self.body("yh"))                                 # the held lock lands on the main node after the rejoin
        st0 = self.state()
        yh, yd = st0["steps"]["yh"], st0["steps"]["yd"]
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.assertEqual(len(self.a.requests), n)                     # a run after LEFT asks the alt node nothing
        st = self.state()
        self.assertEqual((st["steps"]["yh"]["status"], st["steps"]["yd"]["status"]), ("SETTLED", "ROLLED-BACK"))
        self.assertEqual(st["boxes"]["vault"], yh["outputIds"][0])
        self.assertEqual(st["records"]["vault"]["locks"], [[blake(bytes.fromhex(self.etree)).hex(), 1000000000]])
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] - yd["outflow"] + yh["outflow"])
        for b in yh["reservedByHold"]:
            self.assertNotIn(b, st["reserved"])

    def test_leave_after_posting_and_the_dead_lock_landing_instead(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.a.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "sh"), 3)
        self.assertEqual(self.drive("leave", "sh"), 0)
        n = len(self.a.requests)
        yd, held = self.body("yd"), self.state()["steps"]["yh"]
        self.drop_tx(self.y, yd)                                      # rejoined; neither lock in the final chain yet
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # no decision; the dead lock is posted again meanwhile
        self.assertIn("rs: held lock yh: its first input %s is unspent on the main node; no decision; the dead step yd is taken by the again rules meanwhile"
                      % held["firstInput"], self.log_text())
        self.assertEqual(self.y.sent_bodies[-1], yd)
        self.assertEqual(self.state()["steps"]["yh"]["status"], "HELD")
        st0 = self.state()
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)        # yd is in the chain: the held lock lost to it
        st = self.state()
        yh = st["steps"]["yh"]
        self.assertEqual((yh["status"], yh["lostTo"], yh["lostToTx"]), ("DROPPED", "yd", yd["id"]))
        for b in held["reservedByHold"]:
            self.assertNotIn(b, st["reserved"])                      # freed at once: its first input is spent for good
        self.assertEqual((st["steps"]["yd"]["status"], st["steps"]["yd"]["settledAgainIn"]), ("SETTLED", "rs"))
        self.assertEqual(st["boxes"]["vault"], st["steps"]["yd"]["outputIds"][0])
        self.assertEqual(st["records"]["vault"], st0["records"]["vault"])
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"])
        self.assertEqual(st["steps"]["rs"]["dropped"], ["yh"])
        lines = self.record_lines()
        self.assertTrue(any("| yh | lock DROPPED: lost to yd" in l for l in lines))
        self.assertTrue(any("| yd | reorg-settle rs: settled again" in l for l in lines))
        self.assertEqual(len(self.a.requests), n)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)        # DONE stays DONE

    def test_leave_is_refused_without_a_later_if_held_reorg_settle_or_once_done(self):
        self.book(rs={"live": ["yh"], "dead": ["yd"]})
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        rc, _, err = self.drive_err("leave", "sh")
        self.assertEqual(rc, 1)
        self.assertIn("no reorg-settle after sh names yh live with ifHeld", err)
        self.assertNotIn("sh", self.state()["steps"])
        self.fresh()
        self.book()
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        rc, _, err = self.drive_err("leave", "sh")
        self.assertEqual(rc, 1)
        self.assertIn("is DONE", err)
        self.assertEqual(self.state()["steps"]["sh"]["status"], "DONE")

    def test_a_send_held_past_its_accepted_height_is_left_and_the_run_goes_on(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.a.height = self.state()["steps"]["yh"]["acceptedThroughHeight"]
        # yd is still in its block from before the reorganisation on the main node: no decision until it is not
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        st = self.state()
        self.assertEqual((st["steps"]["sh"]["status"], st["steps"]["yh"]["status"], st["steps"]["rs"]["status"]), ("LEFT", "DROPPED", "NEW"))
        self.assertIn("rs: yd: still in its block from before the reorganisation: the main node has not reorganised past it", self.log_text())
        self.drop_tx(self.y, self.body("yd"))                         # the main node reorganises; yd is posted again
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        self.assertEqual((st["steps"]["sh"]["status"], st["steps"]["yh"]["status"], st["steps"]["rs"]["status"]), ("LEFT", "DROPPED", "DONE"))
        self.assertEqual((self.posts(self.a), self.posts(self.a, "/transactions/check")), (0, 0))
        self.assertTrue(any("| sh | send-held LEFT: yh is past the builder's acceptedThroughHeight" in l for l in self.record_lines()))

    def test_a_failed_guard_stops_and_leave_is_the_way_out(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.a.info_hook = self.info_with(peersCount=3, isMining=True)  # the cut did not hold
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertEqual(self.posts(self.a), 0)
        self.assertEqual(self.state()["steps"]["sh"]["status"], "NEW")
        self.drop_tx(self.y, self.body("yd"))
        self.assertEqual(self.drive("leave", "sh"), 0)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # dropped; yd posted again
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.assertEqual(self.state()["steps"]["yh"]["status"], "DROPPED")
        self.assertEqual(self.posts(self.a), 0)


class TestGuardEveryPost(ReorgBase):
    """requirePeers / requireMining read from the alt node right before every post of the held bytes."""

    def book(self, routes=None):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1", "requirePeers": 0, "requireMining": True}}])
        self.world()
        self.approve(steps=("sh",), routes=routes or self.routes())
        self.assertEqual(self.drive("run", "--upto", "yh"), 0)
        self.peers = {"n": 0}

        def info(m):
            return 200, {"fullHeight": m.height, "bestFullHeaderId": m.header_at(m.height)["id"], "genesisBlockId": m.genesis,
                         "parameters": {"blockVersion": 4}, "peersCount": self.peers["n"], "isMining": True}
        self.a.info_hook = info

    def test_a_rebroadcast_reads_the_guards_again(self):
        self.book()
        self.a.on_send = "drop"                                       # accepted, then gone from the alt node's pool
        orig = self.a.post

        def post(path, body):
            r = orig(path, body)
            if path == "/transactions":
                self.peers["n"] = 5                                   # the node is now connected to the network
            return r
        self.a.post = post
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertEqual(len(self.a.sent_bodies), 1)
        self.assertIn("sh: the alt node alt1 reports peersCount 5, not the required 0; not sent", self.log_text())

    def test_witness_reads_the_guards_before_a_rebroadcast(self):
        self.book()
        self.a.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "sh"), 3)
        n = len(self.a.sent_bodies)
        self.peers["n"] = 5
        self.assertEqual(self.drive("witness", "sh"), 2)
        self.assertEqual(len(self.a.sent_bodies), n)

    def test_a_post_resumed_after_a_crash_reads_the_guards_again(self):
        self.book()
        self.a.raw_hook = lambda m, p: (500, {"Content-Type": "application/json", "Content-Length": "13"}, b'{"error":500}') if (m, p) == ("POST", "/transactions") else None
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)        # saved as SENDING, the post did not complete
        self.assertEqual(self.state()["steps"]["sh"]["status"], "SENDING")
        self.a.raw_hook = None
        self.peers["n"] = 5
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertEqual(self.a.sent_bodies, [])
        self.assertIn("reports peersCount 5", self.log_text())

    def test_the_guard_info_is_read_fresh_right_before_the_post(self):
        self.book()
        calls = {"n": 0}

        def info(m):
            calls["n"] += 1                                           # the chain check, the tip, then the guards
            return 200, {"fullHeight": m.height, "bestFullHeaderId": m.header_at(m.height)["id"], "genesisBlockId": m.genesis,
                         "parameters": {"blockVersion": 4}, "peersCount": 0 if calls["n"] < 3 else 1, "isMining": True}
        self.a.info_hook = info
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertEqual((calls["n"], self.posts(self.a)), (3, 0))

    def test_a_missing_peers_count_stops(self):
        self.book()
        self.a.info_hook = self.info_with(isMining=True)
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertEqual(self.posts(self.a), 0)
        self.assertIn("reports peersCount None", self.log_text())

    def test_the_approval_peek_counts_the_guard_info(self):
        r = self.routes()
        r["alt1 GET /info"] = 3                                       # the chain check, the tip and the guards: none left for the witness
        self.book(routes=r)
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertIn("no approved request left on alt1 GET /info; not sent", self.log_text())
        self.assertEqual((self.posts(self.a), self.state()["steps"].get("sh", {}).get("status", "NEW")), (0, "NEW"))


class TestAttempts(AgainBase):
    """A step put back and built afresh: its earlier attempts keep their bytes, their payer boxes and their claim to
    settle it."""

    def put_back(self, margin=10):
        st0 = self.book(margin=margin)
        self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - margin
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        return st0

    def test_an_expired_rebuild_settles_when_its_old_attempt_lands(self):
        st0 = self.put_back()
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.y.height = self.state()["steps"]["yp"]["freshnessBound"] + 1
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertEqual(self.state()["steps"]["yp"]["status"], "EXPIRED")
        self.y.apply(self.old)                                        # the earlier attempt lands after all
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        t = st["steps"]["yp"]
        self.assertEqual((t["status"], t["landed"], t["booked"]), ("SETTLED", self.old["id"], True))
        self.assertEqual(st["boxes"]["pauseY"], st0["steps"]["yp"]["outputIds"][0])
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] + st0["steps"]["yh"]["outflow"])
        self.assertEqual(self.drive("witness", "yp"), 0)

    def test_expired_only_past_the_last_accepted_height_of_every_attempt(self):
        self.put_back()
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        st = self.state()
        new_bound = st["steps"]["yp"]["freshnessBound"]
        old_bound = new_bound + 10                                    # an earlier attempt a node can accept for longer
        st["steps"]["yp"]["attempts"][0]["freshnessBound"] = old_bound
        self.write_state(st)
        self.y.height = new_bound + 1                                 # past the new attempt's height, not the old one's
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.state()["steps"]["yp"]["status"], "SENT")
        self.y.height = old_bound + 1
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertEqual(self.state()["steps"]["yp"]["status"], "EXPIRED")

    def test_a_rebuild_keeps_the_old_signed_bytes_under_their_own_name(self):
        self.put_back()
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        t = self.state()["steps"]["yp"]
        att = t["attempts"][0]
        self.assertNotEqual(att["txFile"], t["txFile"])
        with open(att["txFile"]) as f:
            self.assertEqual(json.load(f)["txId"], self.old["id"])
        with open(t["txFile"]) as f:
            self.assertEqual(json.load(f)["txId"], t["txId"])
        self.y.apply(self.old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        t = self.state()["steps"]["yp"]
        self.assertEqual(t["txId"], self.old["id"])
        with open(t["txFile"]) as f:
            self.assertEqual(json.load(f)["txId"], t["txId"])        # the landed attempt's own bytes

    def test_a_second_reorganisation_posts_the_landed_attempts_own_bytes(self):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                      {"id": "yp", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+10"}},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1"}},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh"], "again": ["yp"], "rebuildMargin": 10}},
                      {"id": "rs2", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"again": ["yp"], "rebuildMargin": 0, "forkAfter": 1010}}])
        self.world()
        self.approve(steps=("sh",), routes=self.routes())
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.old = self.body("yp")
        self.drop_tx(self.y, self.old)
        self.y.apply(self.body("yh"))
        self.y.height = self.state()["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.y.height, 1010)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.y.apply(self.old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.drop_tx(self.y, self.old)                                # a second reorganisation rolls the landed attempt back
        n = len(self.y.sent_bodies)
        self.assertEqual(self.drive("run", "--upto", "rs2"), 3)
        st = self.state()
        self.assertEqual([b["id"] for b in self.y.sent_bodies[n:]], [st["steps"]["yp"]["txId"]])
        self.assertEqual(st["steps"]["yp"]["txId"], self.old["id"])

    def test_saved_bytes_that_are_not_the_steps_transaction_are_never_posted_again(self):
        self.book()
        with open(os.path.join(self.run_dir, "tx", "yh.json")) as f:
            other = f.read()
        with open(os.path.join(self.run_dir, "tx", "yp.json"), "w") as f:
            f.write(other)
        n = len(self.y.sent_bodies)
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("yp: the saved signed bytes are not its transaction %s; not posted again" % self.old["id"], self.log_text())
        self.assertEqual(len(self.y.sent_bodies), n)

    def test_put_back_waits_for_the_first_input_in_the_utxo_set_but_not_for_the_pool(self):
        st0 = self.book(margin=10)
        first = self.old["inputs"][0]["boxId"]
        self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.y.get_hook = lambda path: (404, {"error": 404}) if path.split("?")[0] == "/utxo/byId/" + first else None
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        t = self.state()["steps"]["yp"]
        self.assertEqual((t["status"], t.get("attempts")), ("SETTLED", None))
        self.assertIn("is not in the main node's UTXO set; no decision", self.log_text())
        self.y.get_hook = None
        self.y.mempool.add(self.old["id"])                            # the old one still in the pool: the new one is meant to replace it
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        t = self.state()["steps"]["yp"]
        self.assertEqual((t["status"], [x["txId"] for x in t["attempts"]]), ("NEW", [self.old["id"]]))

    def test_an_old_attempts_payer_boxes_stay_reserved_until_the_step_settles(self):
        self.put_back()
        att = self.state()["steps"]["yp"]["attempts"][0]
        payer_ins = [i["boxId"] for i in self.old["inputs"][1:]]
        self.assertTrue(payer_ins)
        self.assertEqual(att["reservedByAttempt"], payer_ins)
        for b in payer_ins:
            self.assertIn(b, self.state()["reserved"])
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        new = self.y.sent_bodies[-1]
        self.assertNotEqual(new["id"], self.old["id"])
        self.assertFalse(set(payer_ins) & {i["boxId"] for i in new["inputs"]})
        for b in payer_ins:
            self.assertNotIn(b, self.state()["reserved"])            # the step settled: freed

    def test_settled_by_its_old_attempt_the_plan_shows_the_old_fee(self):
        self.put_back()
        self.assertEqual(load_driver().Run(self.run_dir, writable=False).planned(self.steps[1])[1], 2000000)
        self.y.apply(self.old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        t = self.state()["steps"]["yp"]
        self.assertEqual((t["fee"], t["rebuildFee"]), (1000000, 1000000))
        self.assertEqual(load_driver().Run(self.run_dir, writable=False).planned(self.steps[1])[1], 1000000)

    def test_a_second_put_back_keeps_both_earlier_attempts(self):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                      {"id": "yp", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+10"}},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1"}},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh"], "again": ["yp"], "rebuildMargin": 10}},
                      {"id": "rs2", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"again": ["yp"], "rebuildMargin": 10, "forkAfter": 1010}}])
        self.world()
        for k in range(3):
            self.y.add_box("more %d" % k, 10 ** 10)
        self.approve(steps=("sh",), routes=self.routes())
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.old = self.body("yp")
        self.drop_tx(self.y, self.old)
        self.y.apply(self.body("yh"))
        self.y.height = self.state()["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # put back once
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)        # the second attempt lands
        second = self.state()["steps"]["yp"]
        self.drop_tx(self.y, self.body("yp"))                         # and is rolled back in turn
        self.y.height = second["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs2"), 3)       # put back again
        t = self.state()["steps"]["yp"]
        self.assertEqual([x["txId"] for x in t["attempts"]], [self.old["id"], second["txId"]])
        self.assertEqual(t["rebuildFee"], 4000000)                    # the landed attempt's fee times the factor
        for x in t["attempts"]:
            with open(x["txFile"]) as f:
                self.assertEqual(json.load(f)["txId"], x["txId"])

    def test_settle_by_attempt_and_put_back_stop_off_yolo(self):
        self.book()
        d = self.driver()
        r = d.Run(self.run_dir)
        r.state["steps"]["yp"]["chain"] = "ergo"
        led = os.path.join(self.run_dir, "ledger-ergo.log")
        before = open(led).read() if os.path.exists(led) else None
        with self.assertRaises(d.Stop):
            r.put_back("rs", "yp", 2)
        with self.assertRaises(d.Stop):
            r.settle_by_attempt("ergo", "yp", dict(r.state["steps"]["yp"], outflow=-5), {"inclusionHeight": 1001, "blockId": "ab" * 32}, 0)
        self.assertEqual(open(led).read() if os.path.exists(led) else None, before)
        self.assertEqual(self.state()["steps"]["yp"]["chain"], "yolo")


class TestReorgChecks(ReorgBase):
    """The runbook check of the reorganisation steps."""

    def base(self):
        return [{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                {"id": "yd", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo"}},
                {"id": "yd2", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 7, "recipientTree": "$payer.ergo"}},
                {"id": "yx", "chain": "yolo", "action": "release", "expect": "mined", "params": {"n": 0, "proof": "pp", "payTree": "$payer.yolo"}},
                {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1", "requirePeers": 0, "requireMining": True}}]

    def rs(self, **p):
        return {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": p}

    def test_bad_reorg_runbooks_are_refused_and_good_ones_pass(self):
        unguarded = [dict(s, params={"step": "yh", "node": "alt1"}) if s["id"] == "sh" else s for s in self.base()]
        no_mining = [dict(s, params={"step": "yh", "node": "alt1", "requirePeers": 0}) if s["id"] == "sh" else s for s in self.base()]
        bad = {"an unguarded send-held of a lock taken with ifHeld": unguarded + [self.rs(live=["yh"], dead=["yd"], ifHeld="again")],
               "a send-held without requireMining, with ifHeld": no_mining + [self.rs(live=["yh"], dead=["yd"], ifHeld="again")],
               "a send-held after its ifHeld reorg-settle": [s for s in self.base() if s["id"] != "sh"] + [self.rs(live=["yh"], dead=["yd"], ifHeld="again")]
               + [s for s in self.base() if s["id"] == "sh"],
               "two dead steps": self.base() + [self.rs(live=["yh"], dead=["yd", "yd2"])],
               "rebuildFeeFactor 11": self.base() + [self.rs(live=["yh"], again=["yd"], rebuildFeeFactor=11)],
               "no live and no forkAfter": self.base() + [self.rs(again=["yx"])],
               "forkAfter as text": self.base() + [self.rs(again=["yx"], forkAfter="1000")],
               "forkAfter negative": self.base() + [self.rs(again=["yx"], forkAfter=-1)],
               "a held lock named again": self.base() + [self.rs(again=["yh"], forkAfter=1000)],
               # a lock or release in again beside a live lock could only stop at the snapshot check
               "a lock named again with live": self.base() + [self.rs(live=["yh"], again=["yd"], rebuildFeeFactor=10)],
               "a release named again with live": self.base() + [self.rs(live=["yh"], again=["yx"])]}
        for name, steps in bad.items():
            with self.subTest(case=name):
                self.runbook(steps)
                rc, _, err = self.drive_err("plan")
                self.assertEqual(rc, 1, name)
                self.assertIn("USAGE: runbook", err)
        good = {"a release named again with forkAfter": self.base() + [self.rs(again=["yx"], forkAfter=1000)],
                "a lock named again": self.base() + [self.rs(again=["yd"], forkAfter=1000, rebuildFeeFactor=10)],
                "ifHeld with a guarded send-held before it": self.base() + [self.rs(live=["yh"], dead=["yd"], ifHeld="again", forkAfter=999)],
                "an unguarded send-held without ifHeld": unguarded + [self.rs(live=["yh"], dead=["yd"])]}
        self.world()
        for name, steps in good.items():
            with self.subTest(case=name):
                self.runbook(steps)
                rc, out, err = self.drive_err("plan")
                self.assertEqual(rc, 0, err)


class TestTipNoteTerminator(Base):
    book = TestSavedHeaders.book

    def test_a_builder_note_that_only_starts_like_the_drivers_stops(self):
        for expect in ("stays", "moves"):
            with self.subTest(expectTip=expect):
                self.fresh()
                self.book([("win", {"expectTip": "moves"}), ("lose", {"expectTip": "stays"})] if expect == "stays" else [("lose", {"expectTip": "moves"})])
                last = "ef2" if expect == "stays" else "ef1"
                if expect == "stays":
                    self.assertEqual(self.drive("run", "--upto", "ef1"), 0)
                self.set_ctl(tipNoteSuffix="0")                       # "... at 9950; ..." where the driver says "... at 995;"
                sends = self.posts(self.e)
                self.assertEqual(self.drive("run", "--upto", last), 2)
                self.assertIn("the builder's spec does not say 'the tip %s" % expect, self.log_text())
                self.assertEqual(self.posts(self.e), sends)


class TestAmend(Base):
    """amend --from <the old runbook>: steps appended to a run's runbook, the Ergo chain going on under the new one."""

    def setup_run(self, upto="e1"):
        self.approve(steps=("e1",))
        self.assertEqual(self.drive("run", "--upto", upto), 0)
        self.old_path = os.path.join(self.tmp, "old-runbook.json")
        shutil.copy(os.path.join(self.run_dir, "runbook.json"), self.old_path)
        self.old_sha = self.sha()
        self.more = [{"id": "y2", "chain": "yolo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 1000000000}]}},
                     {"id": "e2", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 20000000}]}}]

    def amend(self, steps, approve=True):
        self.runbook(steps)
        if approve:
            self.approve(steps=("e1", "e2"))
        return self.drive_err("amend", "--from", self.old_path)

    def test_an_amend_lets_the_ergo_chain_go_on_and_without_it_the_stop_stays(self):
        self.setup_run()
        self.runbook(self.steps + self.more)
        self.approve(steps=("e1", "e2"))
        self.assertEqual(self.drive("run", "--upto", "e2"), 2)        # without amend: the existing stop
        self.assertIn("the runbook changed since the run began", self.log_text())
        rc, _, err = self.drive_err("amend", "--from", self.old_path)
        self.assertEqual(rc, 0, err)
        st = self.state()
        self.assertEqual((st["runbookSha256"], st["runbookHistory"]), (self.sha(), [self.old_sha]))
        self.assertTrue(any(l.startswith("RECORD | amend | runbook sha256 %s -> %s" % (self.old_sha, self.sha())) for l in open(os.path.join(self.run_dir, "record.txt"))))
        self.assertEqual(self.drive("run", "--upto", "e2"), 0)
        self.assertEqual(self.state()["steps"]["e2"]["status"], "SETTLED")
        self.assertIn("runbook amended", self.drive_err("status")[1])

    def test_an_amend_is_refused_unless_the_old_steps_lead_unchanged_and_finished(self):
        cases = {"an old step changed": lambda old: [dict(old[0], params={"outputs": [{"value": 1, "as": "mintA"}]})] + old[1:] + self.more,
                 "an old step missing": lambda old: old[:1] + self.more,
                 "old steps reordered": lambda old: old[::-1] + self.more}
        for name, make in cases.items():
            with self.subTest(case=name):
                self.fresh()
                self.setup_run()
                rc, _, err = self.amend(make(self.steps))
                self.assertEqual(rc, 1, name)
                self.assertIn("does not start with the old runbook's steps", err)
                self.assertEqual(self.state()["runbookSha256"], self.old_sha)
        self.fresh()
        self.setup_run(upto="y1")                                     # e1 not run: not finished
        rc, _, err = self.amend(self.steps + self.more)
        self.assertEqual(rc, 1)
        self.assertIn("step e1 of the old runbook is NEW", err)
        self.assertEqual(self.state()["runbookSha256"], self.old_sha)

    def test_an_amend_is_refused_with_the_old_approval_or_another_old_file(self):
        self.setup_run()
        old_approval = self.approval(steps=("e1", "e2"))
        rc, _, err = self.amend(self.steps + self.more, approve=False)    # approved.json still names the old runbook
        self.assertEqual(rc, 1)
        self.assertIn("approved.json must carry", err)
        self.assertEqual(old_approval["runbookSha256"], self.old_sha)
        self.approve(steps=("e1", "e2"))
        with open(self.old_path, "a") as f:
            f.write(" ")
        rc, _, err = self.drive_err("amend", "--from", self.old_path)
        self.assertEqual(rc, 1)
        self.assertIn("the run began with", err)
        st = self.state()
        self.assertEqual(st["runbookSha256"], self.old_sha)
        self.assertNotIn("runbookHistory", st)


class TestConfirmations(ReorgBase):
    """yolo confirmations 2: a spender in the tip block decides nothing; one more block decides."""
    LOCK = TestHoldAndReorg.LOCK
    book_hold = TestHoldAndReorg.book
    to_rejoin = TestHoldAndReorg.to_rejoin
    book_again = TestAgain.book

    def conf2(self):
        self.cfg["chains"]["yolo"]["confirmations"] = 2
        self.write_cfg()
        self.approve(steps=("sh",), routes=self.routes())

    def test_live_and_dead_wait_for_their_confirmations(self):
        self.book_hold()
        self.to_rejoin()
        self.conf2()
        st0 = self.state()
        yh, yd = st0["steps"]["yh"], st0["steps"]["yd"]
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertIn("rs: dead step yd: first input %s spent by %s, 1 of 2 confirmations; no decision" % (yd["firstInput"], yh["txId"]), self.log_text())
        self.assertIn("rs: live step yh: in the main node's chain, 1 of 2 confirmations; no decision", self.log_text())
        st = self.state()
        for k in ("boxes", "records", "outflow", "reserved"):
            self.assertEqual(st[k], st0[k], k)
        self.y.height += 1
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)

    def test_an_again_step_waits_for_its_confirmations(self):
        self.book_again()
        self.conf2()
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # posted again, mined in the tip block
        st0 = self.state()
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertIn("rs: again step yp: in the main node's chain, 1 of 2 confirmations; no decision", self.log_text())
        st = self.state()
        self.assertEqual((st["steps"]["yp"], st["outflow"], st["boxes"]), (st0["steps"]["yp"], st0["outflow"], st0["boxes"]))
        self.y.height += 1
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)

    def test_an_earlier_attempt_waits_for_its_confirmations(self):
        for sent in (False, True):
            with self.subTest(rebuild_sent=sent):
                self.fresh()
                st0 = self.book_again(margin=10)
                self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
                self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                if sent:
                    self.y.on_send = "drop"
                    self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                self.conf2()
                self.y.apply(self.old)
                before = self.state()["steps"]["yp"]
                self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                self.assertEqual(self.state()["steps"]["yp"], before)
                self.assertIn("first input spent by its earlier attempt %s, 1 of 2 confirmations; watching" % self.old["id"] if sent
                              else "yp: its earlier attempt %s is in block" % self.old["id"], self.log_text())
                self.y.height += 1
                self.assertEqual(self.drive("run", "--upto", "rs"), 0)
                self.assertEqual(self.state()["steps"]["yp"]["landed"], self.old["id"])


class TestReorgEdges(ReorgBase):
    LOCK = TestHoldAndReorg.LOCK
    book_hold = TestHoldAndReorg.book

    def test_a_pause_set_settled_after_the_hold_and_not_named_stops(self):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK, hold=True)},
                      {"id": "yp", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+10"}},
                      {"id": "yd", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK)},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1"}},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh"], "dead": ["yd"]}}])
        self.world()
        self.approve(steps=("sh",), routes=self.routes())
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.drop_tx(self.y, self.body("yd"))
        self.y.apply(self.body("yh"))
        st = self.state()
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: yp settled on the main node in block %d, after the hold at %d, and is not named in dead or again"
                      % (st["steps"]["yp"]["block"], st["steps"]["yh"]["heldAt"]), self.log_text())

    def test_an_alt_node_on_another_chain_is_never_posted_to(self):
        self.book_hold()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.a.genesis = blake(b"TEST another chain").hex()
        self.assertEqual(self.drive("run", "--upto", "sh"), 2)
        self.assertIn("the wrong chain", self.log_text())
        self.assertEqual((self.posts(self.a), self.posts(self.a, "/transactions/check")), (0, 0))

    def test_a_hold_built_against_another_box_than_the_vault_is_not_held(self):
        self.book_hold()
        d = self.driver()
        orig = d.Run.builder_args
        stale = self.y.add_box("stale vault", 5 * 10 ** 9, payer=False)

        def builder_args(run, s, tip):
            cmd, args, boxes = orig(run, s, tip)
            if s["id"] == "yh":
                args["self"] = self.y.bytes[stale]
                boxes = [args["self"]]
            return cmd, args, boxes
        d.Run.builder_args = builder_args
        st0 = self.state()
        self.assertEqual(self.drive("run", "--upto", "yh", d=d), 2)
        self.assertIn("yh: the held lock's first input %s is not the Vault box" % stale, self.log_text())
        st = self.state()
        self.assertEqual(st["steps"].get("yh", {}).get("status", "NEW"), "NEW")
        self.assertEqual(st["reserved"], st0["reserved"])

    def test_two_live_holds_out_of_order_stop(self):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK, hold=True)},
                      {"id": "yh2", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK, hold=True, amount=5)},
                      {"id": "yd", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK)},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1"}},
                      {"id": "sh2", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh2", "node": "alt1"}},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh2", "yh"], "dead": ["yd"]}}])
        self.world()
        self.approve(steps=("sh", "sh2"), routes=self.routes())
        self.assertEqual(self.drive("run", "--upto", "sh2"), 0)
        self.drop_tx(self.y, self.body("yd"))
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("rs: live step yh spends", self.log_text())
        self.assertEqual(self.state()["steps"]["yd"]["status"], "SETTLED")

    def test_again_on_a_relay_update_another_update_followed_stops(self):
        self.runbook([{"id": "f", "chain": "yolo", "action": "relay-feed", "expect": "mined", "params": {"role": "relayY", "height": 992, "maxUpdates": 2}},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked",
                       "params": {"again": ["f.1", "f.2"], "forkAfter": 1000, "rebuildMargin": 10}}])
        self.world()
        self.approve(steps=("f",))
        self.assertEqual(self.drive("run", "--upto", "f"), 0)
        st0 = self.state()
        self.assertEqual(st0["steps"]["f"]["subs"], ["f.1", "f.2"])
        f2 = json.load(open(st0["steps"]["f.2"]["txFile"]))["tx"]
        f1 = json.load(open(st0["steps"]["f.1"]["txFile"]))["tx"]
        self.drop_tx(self.y, f2)
        self.drop_tx(self.y, f1)
        self.y.height = st0["steps"]["f.1"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.assertIn("f.1: it is not the last update the relay relayY recorded", self.log_text())
        st = self.state()
        self.assertEqual((st["relays"], st["boxes"], st["steps"]["f.1"]), (st0["relays"], st0["boxes"], st0["steps"]["f.1"]))

    def test_a_dead_step_still_in_flight_stops(self):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK, hold=True)},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1"}},
                      {"id": "yd", "chain": "yolo", "action": "lock", "expect": "mined", "params": dict(self.LOCK)},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh"], "dead": ["yd"]}}])
        self.world()
        self.approve(steps=("sh",), routes=self.routes())
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "yd"), 3)
        self.assertEqual(self.drive("dry", "rs"), 2)
        self.assertIn("rs: dead step yd is SENT; only a SETTLED, booked step can be rolled back", self.log_text())


class TestSavedEdges(Base):
    book = TestSavedHeaders.book
    claim_world = TestSavedHeaders.claim_world
    relay = TestSavedHeaders.relay

    def test_equal_work_does_not_move_the_tip(self):
        self.book([("lose", {}), ("win", {"count": 5, "expectTip": "stays", "batch": 1})])
        self.assertEqual(self.drive("run", "--upto", "ef2"), 0)
        st = self.state()
        self.assertEqual(st["steps"]["ef2"]["status"], "DONE")
        self.assertEqual(len(st["steps"]["ef2"]["subs"]), 5)          # one update per header, every builder note as the driver's
        self.assertEqual(self.relay()[2], st["saved"]["lose"]["headers"][-1][1])

    def test_require_buried_at_exactly_the_work_needed_and_a_min_diff_above(self):
        d4 = 4 * DRV.decode_compact(0x1d00ffff)                       # the work over lose's third header once win is fed
        for name, mind, want in (("exactly enough", d4, 0), ("one short", d4 + 1, 3)):
            with self.subTest(case=name):
                self.fresh()
                self.claim_world(lambda st: st["saved"]["lose"]["headers"][2][1], requireBuried=True, depth=1, minDiff=mind)
                self.assertEqual(self.drive("run", "--upto", "ec"), want)
                self.assertEqual(self.state()["steps"].get("ec", {}).get("status", "NEW"), "REFUSED-OK" if want == 0 else "NEW")

    def test_a_saved_set_tampered_in_the_state_stops_with_nothing_sent(self):
        self.book([("lose", {})])
        st = self.state()
        hs = st["saved"]["lose"]["headers"]
        hs[1], hs[2] = hs[2], hs[1]
        self.write_state(st)
        self.assertEqual(self.drive("run", "--upto", "ef1"), 2)
        self.assertIn("is not the child of the one before it in lose", self.log_text())
        self.assertEqual(self.posts(self.e) + self.posts(self.e, "/transactions/check"), 0)

    def test_more_updates_than_max_updates_stop_before_anything_is_sent(self):
        self.book([("lose", {"maxUpdates": 2})])
        self.assertEqual(self.drive("run", "--upto", "ef1"), 2)
        self.assertIn("5 headers in updates of 2 take 3 updates, above maxUpdates 2; nothing sent", self.log_text())
        self.assertEqual(self.posts(self.e) + self.posts(self.e, "/transactions/check"), 0)


def without_rs(st):
    """The state's steps with the reorg-settle step left out (it keeps blocksBefore from its first pass)."""
    return {k: v for k, v in st["steps"].items() if k not in ("rs", "rs2")}


class TestBeforeTheRejoin(HeldBase):
    """reorg-settle run while the main node still shows the chain from before the reorganisation: a step's own spend in
    the very block it had settled in before decides nothing."""
    YL2 = {"id": "yl2", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 300000000, "recipientTree": "$payer.ergo"}}

    def test_the_held_lock_that_won_is_not_dropped_before_the_rejoin(self):
        self.book(extra=[self.YL2])
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)        # yh held, yd mined on the main node, sh DONE on the alt node
        st0, rec0 = self.state(), self.record_lines()
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # before the main node reorganised
        self.assertIn("rs: yd: still in its block from before the reorganisation: the main node has not reorganised past it", self.log_text())
        st = self.state()
        self.assertEqual(without_rs(st), without_rs(st0))
        for k in ("boxes", "records", "outflow", "reserved"):
            self.assertEqual(st[k], st0[k], k)
        self.assertEqual(st["steps"]["rs"], {"status": "NEW", "blocksBefore": {"yh": None, "yd": st0["steps"]["yd"]["blockId"]}})
        self.assertEqual(self.record_lines(), rec0)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # still nothing
        self.assertEqual(without_rs(self.state()), without_rs(st0))
        self.drop_tx(self.y, self.body("yd"))                         # the rejoin really happens: the branch with yh wins
        self.y.apply(self.body("yh"))
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        self.assertEqual((st["steps"]["yh"]["status"], st["steps"]["yd"]["status"], st["steps"]["rs"]["status"]), ("SETTLED", "ROLLED-BACK", "DONE"))
        self.assertEqual(st["boxes"]["vault"], st0["steps"]["yh"]["outputIds"][0])
        self.assertEqual(self.drive("run", "--upto", "yl2"), 0)       # the next Vault lock follows the live one

    def test_the_dead_lock_mined_again_in_a_new_block_still_wins(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        st0 = self.state()
        yd = self.body("yd")
        self.drop_tx(self.y, yd)                                      # rolled back, then mined again in a new block; yh never lands
        self.y.apply(yd)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st = self.state()
        t = st["steps"]["yd"]
        self.assertEqual((st["steps"]["yh"]["status"], st["steps"]["yh"]["lostTo"]), ("DROPPED", "yd"))
        self.assertEqual((t["status"], t["settledAgainIn"], st["steps"]["rs"]["status"]), ("SETTLED", "rs", "DONE"))
        self.assertNotEqual(t["blockId"], st0["steps"]["yd"]["blockId"])
        self.assertEqual(t["blockIdBefore"], st0["steps"]["yd"]["blockId"])
        self.assertEqual(st["steps"]["rs"]["blocksBefore"]["yd"], st0["steps"]["yd"]["blockId"])


class TestBeforeTheRejoinAgain(ReorgBase):
    REL = TestAgainWithoutHold.REL
    book = TestAgainWithoutHold.book

    def test_an_again_step_in_its_old_block_waits_until_it_is_mined_again(self):
        self.book({"again": ["yx"], "forkAfter": 1000})
        self.assertEqual(self.drive("run", "--upto", "yx"), 0)
        st0 = self.state()
        t0 = st0["steps"]["yx"]
        n = len(self.y.sent_bodies)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # no reorganisation yet
        self.assertIn("rs: yx: still in its block from before the reorganisation: the main node has not reorganised past it", self.log_text())
        st = self.state()
        self.assertEqual(without_rs(st), without_rs(st0))
        for k in ("boxes", "records", "outflow", "reserved"):
            self.assertEqual(st[k], st0[k], k)
        self.assertEqual(st["steps"]["rs"], {"status": "NEW", "blocksBefore": {"yx": t0["blockId"]}})
        self.assertEqual(len(self.y.sent_bodies), n)
        old = self.body("yx")
        self.drop_tx(self.y, old)                                     # now it is rolled back and mined again in a new block
        self.y.apply(old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        t = self.state()["steps"]["yx"]
        self.assertEqual((t["status"], t["block"], t["blockIdBefore"]), ("SETTLED", self.y.included[old["id"]], t0["blockId"]))
        self.assertNotEqual(t["blockId"], t0["blockId"])
        self.assertEqual(self.state()["steps"]["rs"]["status"], "DONE")

    def test_a_step_at_the_fork_point_is_not_looked_at(self):
        self.book({"again": ["yx"], "forkAfter": 1001})
        self.assertEqual(self.drive("run", "--upto", "yx"), 0)
        self.assertEqual(self.state()["steps"]["yx"]["block"], 1001)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.assertNotIn("still in its block from before", self.log_text())


class TestDeadStepWhileHeldCanLand(HeldBase):
    """ifHeld, the held lock posted then LEFT, neither lock in the final chain yet: the dead step is not built afresh
    while the held lock can still be accepted; and if the held lock lands after a put-back, it is live and the dead
    step ROLLED-BACK."""

    def left(self, gap=0):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yh"), 0)
        self.y.height += gap                                          # yd built later than the hold: a later accepted height
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)
        self.a.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "sh"), 3)
        self.assertEqual(self.drive("leave", "sh"), 0)
        self.drop_tx(self.y, self.body("yd"))
        return self.state()

    def check_normal(self, st0, st):
        yh = st0["steps"]["yh"]
        self.assertEqual((st["steps"]["yh"]["status"], st["steps"]["yd"]["status"], st["steps"]["rs"]["status"]), ("SETTLED", "ROLLED-BACK", "DONE"))
        self.assertEqual(st["steps"]["yd"]["rolledBackBy"], yh["txId"])
        self.assertEqual(st["boxes"]["vault"], yh["outputIds"][0])
        self.assertEqual(st["records"]["vault"]["locks"], [[blake(bytes.fromhex(self.etree)).hex(), 1000000000]])
        self.assertEqual(st["outflow"]["yolo"], st0["outflow"]["yolo"] - st0["steps"]["yd"]["outflow"] + yh["outflow"])
        for b in yh["reservedByHold"]:
            self.assertNotIn(b, st["reserved"])

    def test_dead_end(self):
        st0 = self.left()
        yd = self.body("yd")
        self.y.height = st0["steps"]["yd"]["acceptedThroughHeight"] - 10
        self.assertLessEqual(self.y.height, st0["steps"]["yh"]["acceptedThroughHeight"])
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        t = self.state()["steps"]["yd"]
        self.assertEqual((t["status"], t.get("attempts")), ("SETTLED", None))       # not put back
        self.assertIn("but the held lock can still be accepted through %d: not built afresh" % st0["steps"]["yh"]["freshnessBound"], self.log_text())
        self.assertEqual(self.y.sent_bodies[-1], yd)                  # its same bytes posted again
        self.y.apply(self.body("yh"))                                 # the held lock lands on the main node
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.check_normal(st0, self.state())

    def test_dead_end_after_the_rebuild_was_sent(self):
        st0 = self.left()
        self.y.height = st0["steps"]["yd"]["acceptedThroughHeight"] - 10
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # posted again, not mined; still not built afresh
        self.assertEqual(self.state()["steps"]["yd"]["status"], "SETTLED")
        self.assertEqual({b["id"] for b in self.y.sent_bodies}, {st0["steps"]["yd"]["txId"]})
        self.y.apply(self.body("yh"))
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        self.check_normal(st0, self.state())

    def test_past_the_held_locks_height_it_is_put_back_and_the_held_lock_landing_still_settles(self):
        for sent in (False, True):
            with self.subTest(rebuild_sent=sent):
                self.fresh()
                st0 = self.left(gap=5)
                old = st0["steps"]["yd"]
                self.assertGreater(old["acceptedThroughHeight"], st0["steps"]["yh"]["acceptedThroughHeight"])
                self.y.height = st0["steps"]["yh"]["freshnessBound"] + 1            # the held lock can no longer be accepted
                self.assertGreaterEqual(self.y.height, old["acceptedThroughHeight"] - 10)
                self.assertEqual(self.drive("run", "--upto", "rs"), 3)
                t = self.state()["steps"]["yd"]
                self.assertEqual((t["status"], [x["txId"] for x in t["attempts"]], t["putBackIn"]), ("NEW", [old["txId"]], "rs"))
                ids = [old["txId"]]
                if sent:
                    self.y.on_send = "drop"
                    self.assertEqual(self.drive("run", "--upto", "rs"), 3)            # rebuilt, posted, not mined
                    t = self.state()["steps"]["yd"]
                    self.assertEqual(t["status"], "SENT")
                    ids.append(t["txId"])
                self.y.apply(self.body("yh"))                                         # the alt branch, with yh, wins after all
                calls = len(self.stub_calls())
                self.assertEqual(self.drive("run", "--upto", "rs"), 0)                # the held lock landed after all
                self.assertEqual(len(self.stub_calls()), calls)                       # nothing built
                st = self.state()
                self.check_normal(st0, st)
                t = st["steps"]["yd"]
                self.assertEqual(t["notMined"], sorted(ids))
                self.assertNotEqual(t["status"], "SUPERSEDED")
                for att in t["attempts"]:
                    for b in att["reservedByAttempt"]:
                        self.assertNotIn(b, st["reserved"])
                self.assertTrue(any("| yd | reorg-settle rs: ROLLED-BACK" in l and "not mined: %s" % ", ".join(sorted(ids)) in l for l in self.record_lines()))


class TestNotMinedAndSecondRollback(AgainBase):
    put_back = TestAttempts.put_back

    def test_an_expired_newest_attempt_is_listed_not_mined(self):
        self.put_back()
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)
        new_id = self.state()["steps"]["yp"]["txId"]
        self.y.height = self.state()["steps"]["yp"]["freshnessBound"] + 1
        self.assertEqual(self.drive("run", "--upto", "rs"), 2)
        self.y.apply(self.old)
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        t = self.state()["steps"]["yp"]
        lines = [l for l in self.record_lines() if "| yp | pause-set |" in l and "landed" in l]
        self.assertEqual(t["notMined"], [new_id])
        self.assertIn("landed %s; not mined: %s" % (self.old["id"], new_id), lines[-1])

    def test_the_newer_attempt_landing_after_a_second_rollback_settles_it_booked_once(self):
        self.runbook([{"id": "yh", "chain": "yolo", "action": "lock", "expect": "mined", "params": {"amount": 1000000000, "recipientTree": "$payer.ergo", "hold": True}},
                      {"id": "yp", "chain": "yolo", "action": "pause-set", "expect": "mined", "params": {"role": "pauseY", "until": "$tip+10"}},
                      {"id": "sh", "chain": "yolo", "action": "send-held", "expect": "mined", "params": {"step": "yh", "node": "alt1"}},
                      {"id": "rs", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"live": ["yh"], "again": ["yp"], "rebuildMargin": 10}},
                      {"id": "rs2", "chain": "yolo", "action": "reorg-settle", "expect": "checked", "params": {"again": ["yp"], "rebuildMargin": 10, "forkAfter": 1010}}])
        self.world()
        self.approve(steps=("sh",), routes=self.routes())
        self.assertEqual(self.drive("run", "--upto", "sh"), 0)
        old = self.body("yp")
        self.drop_tx(self.y, old)
        self.y.apply(self.body("yh"))
        self.y.height = self.state()["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.y.height, 1010)
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # put back
        self.y.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # the newer attempt posted, not mined
        t = self.state()["steps"]["yp"]
        new_id = t["txId"]
        with open(t["txFile"]) as f:
            new = json.load(f)["tx"]
        self.y.apply(old)                                             # the old one lands instead
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)
        st1 = self.state()
        t = st1["steps"]["yp"]
        self.assertEqual((t["landed"], t["notMined"], [x["txId"] for x in t["attempts"]]), (old["id"], [new_id], [old["id"], new_id]))
        with open(t["attempts"][1]["txFile"]) as f:
            self.assertEqual(json.load(f)["txId"], new_id)
        self.drop_tx(self.y, old)                                     # a second reorganisation rolls the old one back
        self.assertEqual(self.drive("run", "--upto", "rs2"), 3)       # put back again
        t = self.state()["steps"]["yp"]
        self.assertEqual((t["status"], [x["txId"] for x in t["attempts"]]), ("NEW", [old["id"], new_id]))
        for b in [i["boxId"] for i in new["inputs"][1:]]:
            self.assertIn(b, self.state()["reserved"])               # the newer attempt can still land: its payer boxes kept
        self.y.apply(new)                                             # and it does
        self.assertEqual(self.drive("run", "--upto", "rs2"), 0)
        st = self.state()
        t = st["steps"]["yp"]
        self.assertEqual((t["status"], t["txId"], t["landed"], t["notMined"], t["booked"]), ("SETTLED", new_id, new_id, [old["id"]], True))
        self.assertEqual(st["steps"]["rs2"]["status"], "DONE")
        self.assertEqual(st["boxes"]["pauseY"], t["outputIds"][0])
        self.assertEqual(st["outflow"]["yolo"], st1["outflow"]["yolo"] - st1["steps"]["yp"]["outflow"] + t["outflow"])
        self.assertEqual(len([l for l in self.record_lines() if "| yp | pause-set |" in l and "landed %s" % new_id in l]), 1)


class TestLostInOneSave(HeldBase):
    def test_every_live_lock_lost_is_dropped_in_one_save(self):
        self.book()
        self.assertEqual(self.drive("run", "--upto", "yd"), 0)        # yd spent the held locks' first input on the main node
        d = self.driver()
        r = d.Run(self.run_dir)
        extra = self.y.add_box("held two", 10 ** 9)
        r.state["steps"]["yh2"] = dict(json.loads(json.dumps(r.state["steps"]["yh"])), txId="cd" * 32, reservedByHold=[extra])
        r.state["reserved"].append(extra)
        held = r.state["steps"]["yh"]["reservedByHold"]
        saves, orig = [], r.save

        def save():
            saves.append((r.state["steps"]["yh"]["status"], r.state["steps"]["yh2"]["status"]))
            orig()
        r.save = save
        self.assertEqual(r.held_fate("rs", "yolo", ["yh", "yh2"], ["yd"], 1, 10, 2, self.y.height, False), "lost")
        self.assertEqual(saves, [("DROPPED", "DROPPED")])            # no save holds one DROPPED and one HELD
        st = self.state()
        self.assertEqual([(st["steps"][x]["status"], st["steps"][x]["lostTo"]) for x in ("yh", "yh2")], [("DROPPED", "yd")] * 2)
        for b in held + [extra]:
            self.assertNotIn(b, st["reserved"])
        self.assertEqual(len([l for l in self.record_lines() if "lock DROPPED: lost to yd" in l]), 2)


class TestPlanBoundRebuilt(AgainBase):
    def test_the_plan_bound_holds_for_a_rebuilt_step_and_its_reorg_settle(self):
        st0 = self.book(margin=10)
        self.y.height = st0["steps"]["yp"]["acceptedThroughHeight"] - 10
        self.assertEqual(self.drive("run", "--upto", "rs"), 3)        # put back
        r = load_driver().Run(self.run_dir, writable=False)
        plan = {}
        for s in r.runbook:
            for k, n in r.request_plan(s).get("yolo", {}).items():
                plan[k] = plan.get(k, 0) + n
        self.y.requests = []
        self.assertEqual(self.drive("run", "--upto", "rs"), 0)        # rebuilt, sent, settled, booked; rs decides
        seen = self.route_counts(self.y)
        self.assertIn("GET /blocks/at/{height}", seen)
        for k, n in seen.items():
            self.assertLessEqual(n, plan.get(k, 0), k)


class TestReviewWave(Base):
    """A transaction expires only past the last height a node could accept it; the relay's start is the header the
    start-relay transaction carries; a ledger line with a transaction id counts once; write_atomic writes every byte."""

    def test_a_relay_update_past_the_builders_span_but_not_its_freshness_is_not_expired_and_settles(self):
        self.runbook([{"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined",
                       "params": {"role": "relayE", "proof": "pv", "depth": 1, "maxUpdates": 10}}])
        self.world()
        self.approve(steps=("ef",), routes={k: 1000 for k in ALL_ROUTES})
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "ef"), 3)
        t = self.state()["steps"]["ef.1"]
        self.assertEqual(t["freshnessBound"] - t["acceptedThroughHeight"], 60)     # relay: 80, the builder's span: 20
        # the feed restarted more than 20 blocks later, the update still unmined
        self.e.height = t["acceptedThroughHeight"] + 5
        self.assertEqual(self.drive("run", "--upto", "ef"), 3)
        self.assertEqual(self.state()["steps"]["ef.1"]["status"], "SENT")
        self.assertNotIn("EXPIRED", self.log_text())
        # then it is mined
        self.e.apply(next(b for b in self.e.sent_bodies if b["id"] == t["txId"]))
        self.e.on_send = "mine"
        self.assertEqual(self.drive("run", "--upto", "ef"), 0)
        st = self.state()
        self.assertEqual(st["steps"]["ef.1"]["status"], "SETTLED")
        self.assertEqual(st["steps"]["ef.1"]["txId"], t["txId"])
        self.assertEqual(st["steps"]["ef"]["status"], "DONE")

    def test_a_relay_update_past_its_freshness_unspent_and_out_of_the_mempool_is_expired(self):
        self.runbook([{"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined",
                       "params": {"role": "relayE", "proof": "pv", "depth": 1, "maxUpdates": 10}}])
        self.world()
        self.approve(steps=("ef",), routes={k: 1000 for k in ALL_ROUTES})
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "ef"), 3)
        t = self.state()["steps"]["ef.1"]
        self.e.height = t["freshnessBound"] + 1
        self.assertEqual(self.drive("witness", "ef"), 2)
        self.assertEqual(self.state()["steps"]["ef.1"]["status"], "EXPIRED")
        self.assertIn("EXPIRED ef.1: the tip %d is past %d" % (t["freshnessBound"] + 1, t["freshnessBound"]), self.log_text())

    def test_an_update_is_expired_only_its_confirmations_past_its_freshness(self):
        self.cfg["chains"]["ergo"]["confirmations"] = 2
        self.write_cfg()
        self.runbook([{"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined",
                       "params": {"role": "relayE", "proof": "pv", "depth": 1, "maxUpdates": 10}}])
        self.world()
        self.approve(steps=("ef",), routes={k: 1000 for k in ALL_ROUTES})
        self.e.on_send = "drop"
        self.assertEqual(self.drive("run", "--upto", "ef"), 3)
        t = self.state()["steps"]["ef.1"]
        self.e.height = t["freshnessBound"] + 1                         # bound + need - 1: not yet
        self.assertEqual(self.drive("witness", "ef"), 2)
        self.assertEqual(self.state()["steps"]["ef.1"]["status"], "SENT")
        self.assertNotIn("EXPIRED", self.log_text())
        self.e.height = t["freshnessBound"] + 2                         # bound + need
        self.assertEqual(self.drive("witness", "ef"), 2)
        self.assertEqual(self.state()["steps"]["ef.1"]["status"], "EXPIRED")
        self.assertEqual(self.state()["steps"]["ef.1"]["expiredAt"], t["freshnessBound"] + 2)

    def test_a_contract_input_with_no_known_freshness_stops(self):
        self.ensure_state()
        d = self.driver()
        r = d.Run(self.run_dir, writable=False)
        spec = os.path.join(self.tmp, "spec-unknown.json")
        with open(spec, "w") as f:
            json.dump({"height": 1000, "contractInputs": 1, "interpreter": {"inputs": [{"input": "Mystery", "ok": True}]}}, f)
        with self.assertRaises(d.Stop) as cm:
            r.spec_bounds(spec)
        self.assertIn("'Mystery'", str(cm.exception))

    def test_an_output_0_off_the_specs_height_is_not_sent(self):
        self.runbook([{"id": "ef", "chain": "ergo", "action": "relay-feed", "expect": "mined",
                       "params": {"role": "relayE", "proof": "pv", "depth": 1, "maxUpdates": 10}}])
        self.world()
        self.approve(steps=("ef",), routes={k: 1000 for k in ALL_ROUTES})
        self.set_ctl(out0Height=True)
        self.assertEqual(self.drive("run", "--upto", "ef"), 2)
        self.assertIn("output 0's creation height", self.log_text())
        self.assertEqual(self.posts(self.e), 0)
        self.assertEqual(self.state()["steps"]["ef.1"]["status"], "NEW")
        self.assertNotIn("txId", self.state()["steps"]["ef.1"])

    def start_relay_steps(self):
        self.runbook([{"id": "es", "chain": "ergo", "action": "split", "expect": "mined", "params": {"outputs": [{"value": 30000000, "as": "mintR"}]}},
                      {"id": "er", "chain": "ergo", "action": "start-relay", "expect": "mined",
                       "params": {"role": "relayE", "file": "relay_e_v0.es", "startHeight": 990, "value": 20000000, "mintFrom": "$boxes.mintR"}}])
        self.approve(steps=("es", "er"))
        self.assertEqual(self.drive("run", "--upto", "es"), 0)

    def test_a_start_relay_rebuilt_after_a_reorganisation_at_its_start_height_books_the_new_start(self):
        self.start_relay_steps()
        old = self.y.header_at(990)["id"]
        self.set_ctl(signerRefuse=True)             # built with the old header, never sent
        self.assertEqual(self.drive("run", "--upto", "er"), 2)
        self.y.fork_at(990)
        new = self.y.header_at(990)["id"]
        self.assertNotEqual(new, old)
        self.set_ctl()
        self.assertEqual(self.drive("run", "--upto", "er"), 0)
        st = self.state()
        with open(os.path.join(self.run_dir, "headers", "relayE.txt")) as f:
            self.assertEqual(f.readline().split()[1], old)          # the file still has the old header on top
        self.assertEqual(st["steps"]["er"]["relayStart"], new)
        self.assertEqual(st["relays"]["relayE"]["start"], new)
        self.assertTrue(st["steps"]["er"]["booked"])

    def test_a_relay_box_that_does_not_carry_the_start_header_is_not_booked(self):
        self.start_relay_steps()
        self.set_ctl(startInBox="ab" * 32)
        self.assertEqual(self.drive("run", "--upto", "er"), 2)
        st = self.state()
        self.assertEqual(st["steps"]["er"]["status"], "SETTLED")
        self.assertFalse(st["steps"]["er"].get("booked"))
        self.assertNotIn("relayE", st.get("relays", {}))
        self.assertIn("carries %s in R7, not the start header %s" % ("ab" * 32, self.y.header_at(990)["id"]), self.log_text())

    def test_a_ledger_line_with_a_transaction_id_counts_once_and_an_old_ledger_sums_as_before(self):
        self.ensure_state()
        a, b = "a1" * 32, "b2" * 32
        lines = ["2026-01-01T00:00:00Z | REQ | GET /info | e1",
                 "2026-01-01T00:00:00Z | OUT | e1 | 5000",              # the old format, no id: each line counts
                 "2026-01-01T00:00:00Z | OUT | e1 | 5000",
                 "2026-01-01T00:00:00Z | CREDIT | e1 | -100",
                 "2026-01-01T00:00:00Z | OUT | e2 | 7000 | " + a,       # written again after a crash: once
                 "2026-01-01T00:00:00Z | OUT | e2 | 7000 | " + a,
                 "2026-01-01T00:00:00Z | OUT | e3 | 7000 | " + b,       # another transaction: counts
                 "2026-01-01T00:00:00Z | CREDIT | e3 | -300 | " + b,
                 "2026-01-01T00:00:00Z | CREDIT | e3 | -300 | " + b]
        with open(os.path.join(self.run_dir, "ledger-ergo.log"), "w") as f:
            f.write("\n".join(lines) + "\n")
        r = self.driver().Run(self.run_dir, writable=False)
        routes, outflow = r.ledger_read()
        self.assertEqual(routes, {"GET /info": 1})
        self.assertEqual(outflow, 5000 + 5000 - 100 + 7000 + 7000 - 300)
        with open(os.path.join(self.run_dir, "ledger-ergo.log"), "w") as f:
            f.write("\n".join(l for l in lines if l.count(" | ") == 3) + "\n")
        self.assertEqual(r.ledger_read()[1], 5000 + 5000 - 100)

    def test_a_send_puts_its_transaction_id_on_the_ledger_line(self):
        self.runbook(self.steps[1:])
        self.approve()
        self.assertEqual(self.drive("run", "--upto", "e1"), 0)
        t = self.state()["steps"]["e1"]
        with open(os.path.join(self.run_dir, "ledger-ergo.log")) as f:
            outs = [l.rstrip("\n").split(" | ") for l in f if " | OUT | " in l]
        self.assertEqual([(x[2], int(x[3]), x[4]) for x in outs], [("e1", t["outflow"], t["txId"])])

    def test_write_atomic_completes_a_short_write(self):
        d = self.driver()

        class ShortOs:
            def __getattr__(self, k):
                return getattr(os, k)

            @staticmethod
            def write(fd, data):
                return os.write(fd, bytes(data[:3]))
        d.os = ShortOs()
        path = os.path.join(self.tmp, "short.json")
        text = json.dumps({"k": "TEST " * 50})
        d.write_atomic(path, text)
        with open(path) as f:
            self.assertEqual(f.read(), text)
        self.assertFalse(os.path.exists(path + ".tmp"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
