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
            return (200, {"id": i, "inclusionHeight": self.included[i], "blockId": "cd" * 32}) if i in self.included else (404, {"error": 404})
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
spec = {"action": cmd, "chain": a.get("chain", "yolo"), "height": h, "expect": "refuse" if refuse else "accept",
        "interpreter": interp, "permanentlyLocked": 0, "contractInputs": 1 if self_id else 0,
        "inputs": ([{"boxId": mint, "extension": {}}] if mint else []) + ([{"boxId": self_id, "extension": {}}] if self_id else []),
        "dataInputs": [], "outputs": outs, "funding": {"value": value, "tokens": fund_tokens}, "notes": []}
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
                 "firstInputChanged": "transaction id or first input", "sendTo": "it is never sent"}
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
        self.y.height = t["acceptedThroughHeight"] + 1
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

    def approve(self):
        def sha(p):
            with open(p, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        routes = {k: 60 for k in ALL_ROUTES}
        with open(os.path.join(self.run_dir, "approved.json"), "w") as f:
            json.dump({"runId": self.state()["runId"], "runbookSha256": sha(os.path.join(self.run_dir, "runbook.json")),
                       "configSha256": sha(os.path.join(self.run_dir, "config.json")), "builderJarSha256": sha(self.cfg["builderJar"]),
                       "signerJarSha256": sha(self.cfg["signerJar"]), "steps": ["e-split", "e-pause"], "routes": routes,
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
