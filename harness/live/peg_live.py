#!/usr/bin/env python3
"""peg_live: the driver for a live run of the peg contracts (Vault, Relay Y and a pause box on YOLO; Pool, Relay E and
a pause box on Ergo).

It runs a RUNBOOK, a JSON list of steps, against two nodes, building each transaction with the builder
(live/PegBuild.scala) and signing it with the signer (live/PegSign.scala), each a jar run as a memory-capped child.
Importing this module does nothing: no file is read, no request made, no key touched. Everything happens under main().

Every site-specific value comes from <run-dir>/config.json; nothing site-specific is in this file. See CONFIG_HELP.

Subcommands (all take --run-dir; --runbook defaults to <run-dir>/runbook.json):
  plan                 no network at all: every step with what it locks, pays in fees and returns, the tokens it moves,
                       per-chain totals, the Ergo payer's worst-case outflow against the ceiling, and an upper bound of
                       the node requests per route
  dry <step>           build and sign one step, send nothing (the check route only: always on yolo, on ergo only when
                       approved.json allows it); a step in flight is refused (use witness)
  run --upto <step>    run the steps in order up to and including <step>, stopping at the first surprise
  status               the state of every step (no network)
  witness <step>       read the fate of a sent step from the chain (who spent its first input), rebroadcast if needed
dry, run and witness hold <run-dir>/driver.lock for the whole run, taken before state.json is read; plan and status
take no lock and never write the state.

The Ergo chain is gated request by request: without <run-dir>/approved.json no request of any kind reaches the Ergo
node. Every Ergo request goes through gate(): approved.json is read and checked (runId, the sha256 of the runbook, of
config.json and of both jars, the payer, the ceiling), then the step id, the route and its count; the count is saved
and appended to <run-dir>/ledger-ergo.log before the request is made. A refuse-expected step goes to the check route
only, never the send route. ledger-ergo.log also holds every Ergo outflow; it is append-only, and at start-up the
counts and the outflow are the larger of the ledger's and the state's. A run directory whose state.json is gone while
tx/, record.txt or a request log is there is never started afresh.

Fates come only from the chain. A sent transaction is SETTLED when its first input is spent by it with enough
confirmations; SUPERSEDED when another transaction spent that input and has enough confirmations; EXPIRED when the tip
is past the height it could be accepted to (acceptedThroughHeight, or the spec's height plus the spent contract's
freshness) while its first input is unspent and it is not in the mempool. A refused rebroadcast is logged and counted;
it never decides anything.

Exit codes: 0 done; 1 usage or configuration; 2 stopped at a surprise; 3 waiting (a step that needs more blocks);
4 crashed (an error the driver did not foresee; logged as CRASH with its type only).

The runbook: [{"id": ..., "chain": "yolo"|"ergo", "action": ..., "expect": "mined"|"refused"|"checked", "params": {...}}].
A step id is letters, digits, '_' and '-'. A parameter value "$payer.<chain>" is that chain's payer tree,
"$tokens.<name>" and "$boxes.<name>" are ids the run recorded, "$tip+N" is the chain's tip plus N when the step is
built. Actions and their params:
  split          outputs: [{value, as?, reserve?}]       payer boxes; a named one is reserved (only a start or a mint
                                                         that names it may spend it)
  mint-token     from (a reserved box), name, description, decimals, amount, value?, as   a token with EIP-4 registers
  start-vault    RELAY_NFT POOL_NFT PAUSE_NFT [DEPTH] value mintFrom
  start-pool     RELAY_NFT VAULT_NFT PAUSE_NFT [DEPTH] wyolo supply emission value mintFrom [confirmLocked]
                 (wyolo must be "$tokens.<name>" of a token this run minted on ergo, its whole amount the supply)
  start-pause    role (pauseY|pauseE) SIGNER_1 SIGNER_2 SIGNER_3 value mintFrom [confirmLocked testValue]
  start-relay    role (relayY|relayE) file [FLOOR] startHeight (on the other chain) value mintFrom [confirmLocked]
                 (FLOOR, TEST ONLY, is kept as the relay's floor; every later relay-feed of it, and every return, claim
                 and pair-check reading it, gives the builder dir and relayFloor / relayEFloor. A state written before
                 the floor was kept takes it from this step.)
  lock, return   amount recipientTree                     (Vault on yolo; Pool on ergo)
  claim, release n proof (a fetch-proof name) payTree [payValue depth minDiff]
  pause-set      role until [add confirmLocked];  pause-refresh  role
  relay-feed     role, maxUpdates, and one target: proof + depth (feed until the proven header has DEPTH times its own
                 work on top), proof + plus, or height; [batch take add confirmLocked]. One update per transaction,
                 each sent only after the last one SETTLED.
  fetch-proof    of (vault on yolo | pool on ergo), as       expect checked
  wait-depth     role proof depth                            expect checked (local check first; a short relay stops)
  pair-check     SIGNER_1 SIGNER_2 SIGNER_3 [wyolo]          expect checked
Any of lock, return, claim, release, pause-set, pause-refresh may expect "refused": built with expect=refuse, sent to
the check route only, and the run stops if the node accepts it.
Tokens: the payer only ever sends out tokens this run minted on that chain (state["tokens"]); a spec asking the
funding for any other token, or a signed transaction that moves one out of the payer, stops the run.
"""

import fcntl
import hashlib
import http.client
import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

CONFIG_HELP = """config.json (in the run directory, outside the repository):
{
  "chains": {
    "yolo": {"node": "http://127.0.0.1:<port>", "genesisId": "<the chain's genesis block id>", "prefix": 16,
             "fee": 1000000, "confirmations": 2,
             "payerAddress": "<the testnet payer's address>", "keyFile": "<path of the testnet key file>"},
    "ergo": {"node": "http://127.0.0.1:<another port>", "genesisId": "<the chain's genesis block id>", "prefix": 0,
             "fee": 2000000, "confirmations": 2,
             "payerAddress": "<the expected mainnet payer address>", "envFile": "<path of the env file>",
             "envVar": "<name of the variable holding the mnemonic in that file>"}
  },
  "ceiling": <nanoERG: the most the Ergo payer may pay out over the whole run>,
  "pauseKeyFile": "<path of the pause key file>", "pauseUse": "1,2",
  "builderJar": "<path>", "signerJar": "<path>", "esDir": "<folder with the nine .es files>",
  "childMemory": "1500M", "childHeap": "1100M", "memoryHeadroomMB": 4096,
  "exclusiveWith": ["<folder name of another project that uses the same wallet>"],
  "relayBatch": 20, "maxCandidates": 6, "pollSeconds": 15, "witnessMinutes": 60, "sourceLag": 2
}
approved.json (written by hand after reading the plan):
{"runId": "<state.json's runId>", "runbookSha256": "...", "configSha256": "<sha256 of config.json>",
 "builderJarSha256": "...", "signerJarSha256": "...", "steps": ["<step id>", ...],
 "routes": {"GET /info": <most requests>, ...}, "ceiling": <config's ceiling>, "payerAddress": "<config's ergo payer>"}"""

COST_LIMIT = {"yolo": 1000000, "ergo": 4900000}
MAX_PAUSE = {"yolo": "20160L", "ergo": "5040L"}
# The builder's freshness spans by the spent contract's label (PegBuild.FRESHNESS): how long after the spec's height a
# transaction spending it can still be accepted.
FRESHNESS = {"Vault": 80, "Pool": 20, "relay": 80, "pause": 2880}
FEE_TREE = ("1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a7017300"
            "73011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304")
ROLE_CHAIN = {"vault": "yolo", "pool": "ergo", "relayY": "yolo", "relayE": "ergo", "pauseY": "yolo", "pauseE": "ergo"}
OTHER = {"yolo": "ergo", "ergo": "yolo"}
TX_ACTIONS = ["split", "mint-token", "start-vault", "start-pool", "start-pause", "start-relay", "lock", "return", "claim",
              "release", "pause-set", "pause-refresh"]
ACTIONS = TX_ACTIONS + ["relay-feed", "fetch-proof", "wait-depth", "pair-check"]
REFUSABLE = ["lock", "return", "claim", "release", "pause-set", "pause-refresh"]
IN_FLIGHT = ("SENDING", "SENT")
FATES = ("SETTLED", "SUPERSEDED", "EXPIRED")
WITNESS_ROUTES = ["GET /blockchain/box/byId/{id}", "GET /blockchain/transaction/byId/{id}", "GET /info",
                  "GET /transactions/unconfirmed/byTransactionId/{id}", "GET /utxo/byId/{id}", "POST /transactions"]
LEDGER = "ledger-ergo.log"

# Every route the driver can ask for: (method, template, path pattern, query pattern). Anything else is refused.
HEX64 = "[0-9a-f]{64}"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ROUTES = [
    ("GET", "/info", r"/info", r""),
    ("GET", "/blocks/at/{height}", r"/blocks/at/[0-9]{1,9}", r""),
    ("GET", "/blocks/{id}/header", r"/blocks/" + HEX64 + r"/header", r""),
    ("GET", "/utxo/byIdBinary/{id}", r"/utxo/byIdBinary/" + HEX64, r""),
    ("GET", "/utxo/byId/{id}", r"/utxo/byId/" + HEX64, r""),
    ("POST", "/utxo/getBoxesBinaryProof", r"/utxo/getBoxesBinaryProof", r""),
    ("GET", "/blockchain/box/byId/{id}", r"/blockchain/box/byId/" + HEX64, r""),
    ("GET", "/blockchain/transaction/byId/{id}", r"/blockchain/transaction/byId/" + HEX64, r""),
    ("GET", "/blockchain/box/unspent/byAddress/{address}", r"/blockchain/box/unspent/byAddress/[" + B58 + r"]{30,120}",
     r"offset=0&limit=[0-9]{1,3}&sortDirection=desc&includeUnconfirmed=false&excludeMempoolSpent=true"),
    ("GET", "/transactions/unconfirmed/byTransactionId/{id}", r"/transactions/unconfirmed/byTransactionId/" + HEX64, r""),
    ("POST", "/transactions/check", r"/transactions/check", r""),
    ("POST", "/transactions", r"/transactions", r""),
]
# The JSON type a 200 answer must have on each route (every other route: an object). Any other allowed status: an object.
ROUTE_TYPES = {"/blocks/at/{height}": list, "/blockchain/box/unspent/byAddress/{address}": list,
               "/transactions": str, "/transactions/check": str, "/utxo/getBoxesBinaryProof": str}


class Stop(Exception):
    """A surprise: the run stops here and says why."""


class Wait(Exception):
    """Not a failure: the step needs more blocks; run again later."""


class Usage(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is never followed: it comes back as an HTTPError, and request() stops on it."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# ---------------------------------------------------------------- small pure helpers

def blake(b):
    return hashlib.blake2b(b, digest_size=32).digest()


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


def read_vlq(b, i):
    n = shift = 0
    while True:
        x = b[i]
        i += 1
        n |= (x & 0x7f) << shift
        shift += 7
        if not x & 0x80:
            return n, i


def header_bytes(h):
    """A header's bytes from the node's header JSON, as harness/fetch_headers.py serialises them (copied, with the
    unparsed bytes required empty, which that file assumes)."""
    if h["version"] > 1 and h.get("unparsedBytes", "") != "":
        raise Stop("header %s carries unparsed bytes; this serialiser does not handle them" % h.get("id"))
    b = bytes([h["version"]]) + bytes.fromhex(h["parentId"]) + bytes.fromhex(h["adProofsRoot"])
    b += bytes.fromhex(h["transactionsRoot"]) + bytes.fromhex(h["stateRoot"]) + vlq(h["timestamp"])
    b += bytes.fromhex(h["extensionHash"]) + h["nBits"].to_bytes(4, "big") + vlq(h["height"]) + bytes.fromhex(h["votes"])
    if h["version"] > 1:
        b += b"\x00"
    b += bytes.fromhex(h["powSolutions"]["pk"]) + bytes.fromhex(h["powSolutions"]["n"])
    return b


def parse_header(bs):
    """(parentId hex, nBits) from a header's bytes."""
    parent = bs[1:33].hex()
    i = 1 + 32 * 3 + 33
    _, i = read_vlq(bs, i)
    i += 32
    return parent, int.from_bytes(bs[i:i + 4], "big")


def decode_compact(nbits):
    """Ergo's NBitsUtils.decodeCompactBits."""
    size = nbits >> 24
    word = nbits & 0x007fffff
    v = word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))
    return -v if nbits & 0x00800000 else v


def b58decode(s):
    n = 0
    for c in s:
        if c not in B58:
            raise Usage("address: not base58")
        n = n * 58 + B58.index(c)
    full = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + full


def p2pk_tree(address, prefix):
    """The P2PK ErgoTree hex of an address under the network prefix, with its checksum checked."""
    raw = b58decode(address)
    if len(raw) != 38 or raw[0] != prefix + 1 or blake(raw[:-4])[:4] != raw[-4:]:
        raise Usage("address %s is not a P2PK address under prefix %d" % (address, prefix))
    return "0008cd" + raw[1:34].hex()


def coll_bytes(b):
    """A Coll[Byte] constant's serialised hex (EIP-4 registers)."""
    return "0e" + vlq(len(b)).hex() + b.hex()


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def is_hex64(x):
    return isinstance(x, str) and re.fullmatch(HEX64, x) is not None


def write_atomic(path, text, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, text.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def match_route(method, path):
    p, _, q = path.partition("?")
    for m, tmpl, pat, qpat in ROUTES:
        if m == method and re.fullmatch(pat, p) and re.fullmatch(qpat, q):
            return tmpl
    raise Stop("route refused: %s %s is not one the driver knows" % (method, p))


def new_state(runbook_sha):
    """A fresh run: a random runId that approved.json must carry, and nothing done yet."""
    return {"runId": os.urandom(16).hex(), "steps": {}, "ergoRequests": {}, "outflow": {"yolo": 0, "ergo": 0}, "boxes": {},
            "tokens": {}, "reserved": [], "records": {"vault": {"locks": [], "paid": []}, "pool": {"returns": [], "paid": []}},
            "relays": {}, "proofs": {}, "runbookSha256": runbook_sha}


# ---------------------------------------------------------------- the run

class Run:
    def __init__(self, run_dir, runbook_path=None, writable=True):
        """writable: the caller holds driver.lock and may save the state (dry, run, witness); plan and status pass
        False and never write."""
        self.dir = os.path.abspath(run_dir)
        self.writable = writable
        self.runbook_path = runbook_path or os.path.join(self.dir, "runbook.json")
        self.secrets = []
        self.identified, self.identifying = set(), set()
        self.jar_sha = {}
        self.cfg_path = os.path.join(self.dir, "config.json")
        if not os.path.exists(self.cfg_path):
            raise Usage("no config.json in the run directory\n" + CONFIG_HELP)
        with open(self.cfg_path) as f:
            self.cfg = json.load(f)
        self.check_config()
        with open(self.runbook_path) as f:
            self.runbook = json.load(f)
        self.runbook_sha = sha256_file(self.runbook_path)
        self.check_runbook()
        self.start_chains = {s["chain"] for s in self.runbook if s["action"].startswith("start-")}
        self.state_path = os.path.join(self.dir, "state.json")
        if os.path.exists(self.state_path):
            with open(self.state_path) as f:
                self.state = json.load(f)
        else:
            seen = [n for n in ("tx", "requests-ergo.log", "requests-yolo.log", "record.txt", LEDGER) if os.path.exists(os.path.join(self.dir, n))]
            if seen:
                raise Stop("no state.json, but %s exist in the run directory: a run whose state is lost is never started afresh "
                           "(its sends, approval and ceiling would start again from zero); use a new run directory" % ", ".join(seen))
            self.state = new_state(self.runbook_sha)
            if writable:
                self.save()
                self.log("new run %s: state.json written; approved.json must carry this runId" % self.state["runId"])
        self.reconcile()
        self.trees = {c: p2pk_tree(self.cfg["chains"][c]["payerAddress"], self.cfg["chains"][c]["prefix"]) for c in ("yolo", "ergo")}
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    # ---------- configuration and runbook
    def check_config(self):
        c = self.cfg
        if not isinstance(c, dict):
            raise Usage("config.json: a JSON object\n" + CONFIG_HELP)
        if "stubs" in c:
            raise Usage("config.json: 'stubs' is not a configuration key; nothing but the jars runs as a child")
        need = ["chains", "ceiling", "builderJar", "signerJar", "esDir"]
        for k in need:
            if k not in c:
                raise Usage("config.json: %s is missing\n%s" % (k, CONFIG_HELP))
        for ch in ("yolo", "ergo"):
            cc = c["chains"].get(ch)
            if not cc:
                raise Usage("config.json: chains.%s is missing" % ch)
            for k in ("node", "genesisId", "prefix", "fee", "confirmations", "payerAddress"):
                if k not in cc:
                    raise Usage("config.json: chains.%s.%s is missing" % (ch, k))
            if not (1000000 <= int(cc["fee"]) <= 100000000):
                raise Usage("config.json: chains.%s.fee out of range" % ch)
            if not is_hex64(cc["genesisId"]):
                raise Usage("config.json: chains.%s.genesisId is not a block id (64 hex)" % ch)
        if c["chains"]["yolo"]["node"].rstrip("/") == c["chains"]["ergo"]["node"].rstrip("/"):
            raise Usage("config.json: the yolo and ergo nodes are the same URL")
        if "keyFile" not in c["chains"]["yolo"]:
            raise Usage("config.json: chains.yolo.keyFile is missing")
        for k in ("envFile", "envVar"):
            if k not in c["chains"]["ergo"]:
                raise Usage("config.json: chains.ergo.%s is missing" % k)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", c["chains"]["ergo"]["envVar"]):
            raise Usage("config.json: chains.ergo.envVar is not a variable name")
        if type(c["ceiling"]) is not int or c["ceiling"] <= 0:
            raise Usage("config.json: ceiling must be a positive whole number of nanoERG")

    def conf(self, k, d):
        return self.cfg.get(k, d)

    def check_runbook(self):
        if not isinstance(self.runbook, list) or not self.runbook:
            raise Usage("runbook: a JSON list of steps")
        seen = set()
        for s in self.runbook:
            for k in ("id", "chain", "action", "expect"):
                if k not in s:
                    raise Usage("runbook: a step without %s" % k)
            # No '.': a relay-feed's updates are named <step>.<n>, and a step must never be taken for one.
            if not isinstance(s["id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", s["id"]) or s["id"] in seen:
                raise Usage("runbook: step id %r is not a plain unique name (letters, digits, '_' and '-')" % (s["id"],))
            seen.add(s["id"])
            if s["chain"] not in ("yolo", "ergo"):
                raise Usage("runbook %s: chain is yolo or ergo" % s["id"])
            if s["action"] not in ACTIONS:
                raise Usage("runbook %s: unknown action %s" % (s["id"], s["action"]))
            if s["expect"] not in ("mined", "refused", "checked"):
                raise Usage("runbook %s: expect is mined, refused or checked" % s["id"])
            if s["expect"] == "refused" and s["action"] not in REFUSABLE:
                raise Usage("runbook %s: only %s can expect refused" % (s["id"], ", ".join(REFUSABLE)))
            want_expect = ("mined", "refused") if s["action"] in TX_ACTIONS else ("mined",) if s["action"] == "relay-feed" else ("checked",)
            if s["expect"] not in want_expect:
                raise Usage("runbook %s: %s expects %s" % (s["id"], s["action"], " or ".join(want_expect)))
            p = s.get("params", {})
            want = {"start-vault": "yolo", "start-pool": "ergo", "lock": "yolo", "release": "yolo", "return": "ergo", "claim": "ergo"}
            if s["action"] in want and s["chain"] != want[s["action"]]:
                raise Usage("runbook %s: %s is on %s" % (s["id"], s["action"], want[s["action"]]))
            role = p.get("role")
            if s["action"] in ("start-pause", "start-relay", "pause-set", "pause-refresh", "relay-feed", "wait-depth"):
                if role not in ROLE_CHAIN or ROLE_CHAIN[role] != s["chain"]:
                    raise Usage("runbook %s: role %r does not live on %s" % (s["id"], role, s["chain"]))

    def step(self, sid):
        for s in self.runbook:
            if s["id"] == sid:
                return s
        raise Usage("no step %s in the runbook" % sid)

    # ---------- state and logs
    def save(self):
        if not self.writable:
            raise Stop("internal: a read-only command tried to write the state")
        write_atomic(self.state_path, json.dumps(self.state, indent=1, sort_keys=True))

    def scrub(self, text):
        for s in sorted(self.secrets, key=len, reverse=True):
            if s:
                text = text.replace(s, "[secret]")
        return text

    def log(self, line, file="run.log"):
        line = self.scrub(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()) + " | " + line)
        with open(os.path.join(self.dir, file), "a") as f:
            f.write(line + "\n")
        if file == "run.log":
            print(line, flush=True)

    def st(self, sid):
        return self.state["steps"].setdefault(sid, {"status": "NEW"})

    # ---------- the append-only Ergo ledger: request counts and outflow that survive a lost or rolled-back state
    def ledger_add(self, kind, *fields):
        line = " | ".join([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), kind] + [str(x) for x in fields]) + "\n"
        fd = os.open(os.path.join(self.dir, LEDGER), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def ledger_read(self):
        routes, outflow = {}, 0
        path = os.path.join(self.dir, LEDGER)
        if not os.path.exists(path):
            return routes, outflow
        with open(path) as f:
            for ln in f:
                x = ln.rstrip("\n").split(" | ")
                if len(x) >= 3 and x[1] == "REQ":
                    routes[x[2]] = routes.get(x[2], 0) + 1
                elif len(x) >= 4 and x[1] in ("OUT", "CREDIT"):
                    outflow += int(x[3])
        return routes, outflow

    def reconcile(self):
        """The counts and the Ergo outflow in use are the larger of the ledger's and the state's."""
        routes, outflow = self.ledger_read()
        raised = []
        for k, n in routes.items():
            if n > self.state["ergoRequests"].get(k, 0):
                self.state["ergoRequests"][k] = n
                raised.append(k)
        if outflow > self.state["outflow"]["ergo"]:
            self.state["outflow"]["ergo"] = outflow
            raised.append("outflow")
        if raised and self.writable:
            self.save()
            self.log("NOTE: %s raised to the ledger's figures (the state held less)" % ", ".join(raised))

    # ---------- the Ergo gate: every request to the Ergo node passes here, or is not made
    def load_approval(self):
        """approved.json, every field typed and every fingerprint compared, on every call."""
        path = os.path.join(self.dir, "approved.json")
        if not os.path.exists(path):
            raise Stop("ergo: no approved.json in the run directory: no request of any kind is made to the Ergo node")
        try:
            with open(path) as f:
                a = json.load(f)
        except ValueError:
            raise Stop("ergo: approved.json is not JSON")
        if not isinstance(a, dict):
            raise Stop("ergo: approved.json is not a JSON object")
        for k in ("runId", "runbookSha256", "configSha256", "builderJarSha256", "signerJarSha256", "steps", "routes", "ceiling", "payerAddress"):
            if k not in a:
                raise Stop("ergo: approved.json has no %s" % k)
        if not isinstance(a["steps"], list) or not all(isinstance(x, str) for x in a["steps"]):
            raise Stop("ergo: approved.json steps is not a list of step ids")
        if not isinstance(a["routes"], dict):
            raise Stop("ergo: approved.json routes is not an object")
        for k, v in a["routes"].items():
            m, _, t = k.partition(" ")
            if not any(r[0] == m and r[1] == t for r in ROUTES) or type(v) is not int or v < 0:
                raise Stop("ergo: approved.json route %r is not a known route with a whole-number maximum" % k)
        for k in ("runbookSha256", "configSha256", "builderJarSha256", "signerJarSha256"):
            if not is_hex64(a[k]):
                raise Stop("ergo: approved.json %s is not a sha256 (64 hex)" % k)
        if not isinstance(a["runId"], str) or a["runId"] != self.state.get("runId"):
            raise Stop("ergo: approved.json is for run %r; this run is %r" % (a["runId"], self.state.get("runId")))
        if a["payerAddress"] != self.cfg["chains"]["ergo"]["payerAddress"]:
            raise Stop("ergo: approved.json names payer %s, config names %s" % (a["payerAddress"], self.cfg["chains"]["ergo"]["payerAddress"]))
        if type(a["ceiling"]) is not int or a["ceiling"] != self.cfg["ceiling"]:
            raise Stop("ergo: approved.json's ceiling %s is not config's %s" % (a["ceiling"], self.cfg["ceiling"]))
        sha = sha256_file(self.runbook_path)
        if sha != a["runbookSha256"] or sha != self.runbook_sha:
            raise Stop("ergo: the runbook changed (sha256 %s, approved %s): nothing more on the Ergo chain" % (sha, a["runbookSha256"]))
        if sha256_file(self.cfg_path) != a["configSha256"]:
            raise Stop("ergo: config.json is not the one approved (configSha256)")
        for kind in ("builder", "signer"):
            if kind not in self.jar_sha:
                try:
                    self.jar_sha[kind] = sha256_file(self.cfg[kind + "Jar"])
                except OSError:
                    raise Stop("ergo: the %s jar cannot be read" % kind)
            if self.jar_sha[kind] != a[kind + "JarSha256"]:
                raise Stop("ergo: the %s jar is not the one approved (%sJarSha256)" % (kind, kind))
        return a

    def gate(self, method, tmpl, sid):
        a = self.load_approval()
        if sid not in a["steps"]:
            raise Stop("ergo: step %s is not approved" % sid)
        key = method + " " + tmpl
        if key not in a["routes"]:
            raise Stop("ergo: route %s is not approved" % key)
        used = self.state["ergoRequests"].get(key, 0)
        if used + 1 > a["routes"][key]:
            raise Stop("ergo: route %s would be request %d, above its approved maximum %d" % (key, used + 1, a["routes"][key]))
        self.ledger_add("REQ", key, sid)
        self.state["ergoRequests"][key] = used + 1
        self.save()   # counted before it is made

    def gate_peek(self, keys, sid):
        """Without counting anything: would one more request on each of these routes pass the gate?"""
        a = self.load_approval()
        if sid not in a["steps"]:
            raise Stop("ergo: step %s is not approved" % sid)
        short = [k for k in keys if self.state["ergoRequests"].get(k, 0) + 1 > a["routes"].get(k, 0)]
        if short:
            raise Stop("ergo: %s: no approved request left on %s; not sent" % (sid, ", ".join(short)))

    # ---------- nodes
    def identify(self, chain, sid):
        """Once per process, before the first request on a chain: is this node on the configured chain?"""
        self.identifying.add(chain)
        try:
            _, j = self.request(chain, "GET", "/info", sid=sid)
        finally:
            self.identifying.discard(chain)
        if j.get("genesisBlockId") != self.cfg["chains"][chain]["genesisId"]:
            raise Stop("%s node: its genesis block is %s, not config's %s: the wrong chain" % (chain, j.get("genesisBlockId"), self.cfg["chains"][chain]["genesisId"]))
        if chain in self.start_chains:
            bv = (j.get("parameters") or {}).get("blockVersion") if isinstance(j.get("parameters"), dict) else None
            if type(bv) is not int or bv < 4:
                raise Stop("%s node: blockVersion %r; the runbook starts contracts on %s, which need block version 4 or above" % (chain, bv, chain))
        self.identified.add(chain)

    def request(self, chain, method, path, body=None, sid=None, allow=(200,)):
        tmpl = match_route(method, path)
        if chain not in self.identified and chain not in self.identifying:
            self.identify(chain, sid)
        if chain == "ergo":
            self.gate(method, tmpl, sid)
        url = self.cfg["chains"][chain]["node"].rstrip("/") + path
        data = None
        hdr = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            hdr["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        try:
            with self.opener.open(req, timeout=60) as r:
                status, raw = r.status, r.read()
            text = raw.decode("utf-8")
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                text = e.read().decode(errors="replace")
            except (OSError, http.client.HTTPException):
                text = ""
        except (urllib.error.URLError, OSError, http.client.HTTPException, UnicodeDecodeError, ValueError) as e:
            self.log("%s %s %s -> no answer (%s)" % (method, tmpl, sid, type(e).__name__), "requests-%s.log" % chain)
            raise Stop("%s node: no usable answer to %s %s (%s)" % (chain, method, tmpl, type(e).__name__))
        self.log("%s %s %s -> %d" % (method, path.split("?")[0], sid, status), "requests-%s.log" % chain)
        if 300 <= status < 400:
            raise Stop("%s node: %s %s answered %d (a redirect); redirects are never followed" % (chain, method, tmpl, status))
        try:
            j = json.loads(text) if text.strip() else None
        except ValueError:
            j = text
        if status not in allow:
            raise Stop("%s node: %s %s answered %d: %s" % (chain, method, tmpl, status, self.scrub(str(j))[:300]))
        want = ROUTE_TYPES.get(tmpl, dict) if status == 200 else dict
        if type(j) is not want:
            raise Stop("%s node: %s %s answered %d with %s, not the JSON %s it must be" % (chain, method, tmpl, status, type(j).__name__, want.__name__))
        if tmpl == "/info" and type(j.get("fullHeight")) is not int:
            raise Stop("%s node: /info has no whole-number fullHeight (%r)" % (chain, j.get("fullHeight")))
        return status, j

    def tip(self, chain, sid):
        _, j = self.request(chain, "GET", "/info", sid=sid)
        if not is_hex64(j.get("bestFullHeaderId")):
            raise Stop("%s node: /info has no bestFullHeaderId" % chain)
        return j["fullHeight"], j["bestFullHeaderId"]

    def box_bytes(self, chain, box_id, sid):
        _, j = self.request(chain, "GET", "/utxo/byIdBinary/" + box_id, sid=sid)
        bs = j.get("bytes")
        if not isinstance(bs, str) or not re.fullmatch(r"(?:[0-9a-f]{2})+", bs):
            raise Stop("%s node: the bytes served for box %s are not hex" % (chain, box_id))
        if blake(bytes.fromhex(bs)).hex() != box_id:
            raise Stop("%s node: the bytes served for box %s do not hash to its id" % (chain, box_id))
        return bs

    def header(self, chain, height=None, hid=None, sid=None):
        if hid is None:
            _, ids = self.request(chain, "GET", "/blocks/at/%d" % height, sid=sid)
            if not ids:
                raise Stop("%s node: no block at %d" % (chain, height))
            hid = ids[0]
            if not is_hex64(hid):
                raise Stop("%s node: the block id at %d is not 64 hex" % (chain, height))
        _, h = self.request(chain, "GET", "/blocks/%s/header" % hid, sid=sid)
        try:
            bs = header_bytes(h)
        except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
            raise Stop("%s node: header %s is not a header this driver can serialise" % (chain, hid))
        if blake(bs).hex() != h.get("id") or h.get("id") != hid:
            raise Stop("%s node: header %s does not hash to its id" % (chain, hid))
        return h["height"], h["id"], bs.hex()

    # ---------- children: the builder and the signer, one at a time, each a capped unit
    def program(self, kind):
        """The command that runs one child: java on the jar. (The tests replace this function to run stub commands.)"""
        cmd = ["java", "-Xmx" + self.conf("childHeap", "1100M")]
        if kind == "signer":
            priv = os.path.join(self.dir, "private")
            os.makedirs(priv, mode=0o700, exist_ok=True)
            os.chmod(priv, 0o700)
            cmd += ["-XX:-CreateCoredumpOnCrash", "-XX:ErrorFile=" + os.path.join(priv, "hs_err_%p.log")]
        return cmd + ["-jar", self.cfg[kind + "Jar"]]

    def child_argv(self, kind, args):
        """The whole command line: a memory-capped user unit (the signer's with no core dump) around program(kind)."""
        argv = ["systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect", "-p", "MemoryMax=" + self.conf("childMemory", "1500M"),
                "-p", "MemorySwapMax=0"]
        if kind == "signer":
            argv += ["-p", "LimitCORE=0"]
        return argv + ["-E", "PATH", "-E", "HOME"] + self.program(kind) + list(args)

    def child(self, kind, args, stdin_text=None):
        cap = self.conf("childMemory", "1500M")
        headroom = int(self.conf("memoryHeadroomMB", 4096))
        cap_mb = int(re.fullmatch(r"([0-9]+)M", cap).group(1))
        lock = open(os.path.join(self.dir, "child.lock"), "w")
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            for _ in range(60):
                with open("/proc/meminfo") as f:
                    avail = int(re.search(r"MemAvailable:\s+([0-9]+) kB", f.read()).group(1)) // 1024
                if avail >= cap_mb + headroom:
                    break
                time.sleep(10)
            else:
                raise Stop("memory: MemAvailable %d MB is below the child cap %d MB plus %d MB for 10 minutes; not starting %s" % (avail, cap_mb, headroom, kind))
            argv = self.child_argv(kind, args)
            # systemd-run's own environment: what it needs to reach the user manager, PATH and HOME (passed on to the
            # unit by name). Nothing else of this process's; no secret in any environment variable or argument.
            cenv = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/")}
            for k in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
                if k in os.environ:
                    cenv[k] = os.environ[k]
            self.log("child %s: %s" % (kind, " ".join(a if len(a) < 200 else a[:60] + "..." for a in args[:3])))
            try:
                r = subprocess.run(argv, capture_output=True, text=True, env=cenv, timeout=3600, input=stdin_text if stdin_text is not None else "")
            except subprocess.TimeoutExpired:
                raise Stop("%s: did not complete within an hour; stopped" % kind)
            out, err = self.scrub(r.stdout), self.scrub(r.stderr)
            for ln in err.strip().splitlines()[-40:]:
                self.log("  %s: %s" % (kind, ln))
            return r.returncode, out, err
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()

    @staticmethod
    def child_words(code, err):
        """Honest words for a child that did not print: 'refused' only when it said so."""
        last = (err.strip().splitlines() or ["(no output)"])[-1]
        if last.startswith("REFUSED:"):
            return "refused: " + last[len("REFUSED:"):].strip()[:400]
        return "did not complete (exit %d): %s" % (code, last[:400])

    def env_note(self):
        """A note when the env file is readable or writable by others (it belongs to another project: noted, not fixed)."""
        try:
            mode = os.stat(self.cfg["chains"]["ergo"]["envFile"]).st_mode & 0o077
        except OSError:
            return "note: the env file cannot be found"
        return "note: the env file is readable or writable by others (mode bits %o)" % mode if mode else None

    def mnemonic(self):
        """Read the phrase from the env file at the moment of use. Never stored, never logged; handed to the signer on
        its standard input only."""
        c = self.cfg["chains"]["ergo"]
        path, var = c["envFile"], c["envVar"]
        note = self.env_note()
        if note:
            self.log(note)
        phrase = None
        with open(path) as f:
            for line in f:
                m = re.match(r"^\s*(?:export\s+)?" + re.escape(var) + r"\s*=\s*(.*)$", line.rstrip("\n"))
                if m:
                    phrase = m.group(1).strip().strip('"').strip("'")
        if not phrase:
            raise Stop("ergo: the env file has no %s" % var)
        self.secrets += [phrase, " ".join(phrase.split())]
        return phrase

    # ---------- references in runbook parameters
    def ref(self, v, chain=None, tip=None):
        if not isinstance(v, str) or not v.startswith("$"):
            return v
        if v.startswith("$tip+"):
            return str(tip + int(v[5:]))
        parts = v[1:].split(".")
        if parts[0] == "payer":
            return self.trees[parts[1]]
        node = self.state
        for p in parts:
            if not isinstance(node, dict) or p not in node:
                raise Stop("reference %s: not in the state yet" % v)
            node = node[p]
        if parts[0] == "tokens" and isinstance(node, dict):
            return node["id"]
        return node

    def minted_on(self, chain):
        """The tokens this run minted on a chain: {id: amount}."""
        return {t["id"]: int(t["amount"]) for t in self.state["tokens"].values() if isinstance(t, dict) and t.get("chain") == chain}

    # ---------- planning: what each step should cost the payer, and the requests it makes
    def planned(self, s):
        """(locked by the payer into contracts, fee, returned to the payer, payer net outflow) of one step, worst case."""
        p = s.get("params", {})
        fee = int(self.cfg["chains"][s["chain"]]["fee"])
        a = s["action"]
        if s["expect"] == "refused" or a in ("fetch-proof", "wait-depth", "pair-check"):
            return 0, 0, 0, 0
        if a == "relay-feed":
            n = int(p["maxUpdates"])
            add, take = int(p.get("add", 0)), int(p.get("take", 0))
            return n * add, n * fee, n * take, n * (fee + add - take)
        if a in ("split", "mint-token"):
            return 0, fee, 0, fee
        if a.startswith("start-") or a == "lock":
            v = int(p["value"] if a.startswith("start-") else p["amount"])
            return v, fee, 0, v + fee
        if a in ("pause-set",):
            add = int(p.get("add", 0))
            return add, fee, 0, add + fee
        if a in ("return", "pause-refresh"):
            return 0, fee, 0, fee
        if a == "claim":
            pay = int(p.get("payValue", 1000000))
            to_payer = p.get("payTree") in ("$payer.ergo", self.trees["ergo"])
            return (0, fee, pay, fee) if to_payer else (pay, fee, 0, pay + fee)
        if a == "release":
            # The Vault pays the record's amount to payTree. To the payer's own tree, the payer's net outflow is the
            # fee less that amount (negative); known once the proof is in the state. Before then, or when the release
            # pays elsewhere, the payer pays the fee only.
            to_payer = p.get("payTree") in ("$payer.yolo", self.trees["yolo"])
            pr = self.state.get("proofs", {}).get(p.get("proof"))
            recs = pr.get("records") if isinstance(pr, dict) else None
            try:
                n = int(p["n"])
            except (KeyError, TypeError, ValueError):
                n = -1
            if to_payer and isinstance(recs, list) and 0 <= n < len(recs):
                amount = int(recs[n][1])
                return 0, fee, amount, fee - amount
            return 0, fee, 0, fee
        return 0, fee, 0, fee

    def planned_tokens(self, s):
        """The tokens a step mints or takes out of the payer, as the runbook states them."""
        a, p = s["action"], s.get("params", {})
        if s["expect"] == "refused":
            return "-"
        if a == "mint-token":
            return "mints %s as %s" % (p.get("amount"), p.get("as"))
        if a == "start-pool":
            return "mints 1 (NFT); payer out %s of %s" % (p.get("supply"), p.get("wyolo"))
        if a.startswith("start-"):
            return "mints 1 (NFT)"
        if a == "return":
            return "payer out %s wYOLO" % p.get("amount")
        return "-"

    def witness_rounds(self):
        return max(1, int(math.ceil(float(self.conf("witnessMinutes", 60)) * 60 / float(self.conf("pollSeconds", 15)))))

    def request_plan(self, s):
        """An upper bound of the requests one pass of a step makes, per chain and route."""
        rounds = self.witness_rounds()
        cands = int(self.conf("maxCandidates", 6))
        a, ch, p = s["action"], s["chain"], s.get("params", {})
        out = {}

        def add(c, k, n=1):
            out.setdefault(c, {})
            out[c][k] = out[c].get(k, 0) + n

        def ident(c):
            add(c, "GET /info", 1)      # the chain check, once per process (counted for every step)

        def tx(c, ins, data, sent=True):
            add(c, "GET /info", 2)      # the tip the spec is built at, and the fresh tip before signing
            add(c, "GET /blockchain/box/unspent/byAddress/{address}", 1)
            add(c, "GET /utxo/byIdBinary/{id}", ins + data + 2 * cands + 1)   # named boxes, candidates (token boxes and clean ones), the mint box
            add(c, "POST /transactions/check", 1)
            if sent:
                add(c, "GET /info", 1)  # the fresh tip before the send
                add(c, "POST /transactions", 1)
                for k in WITNESS_ROUTES:
                    add(c, k, rounds)
                add(c, "GET /utxo/byIdBinary/{id}", 1)   # the settled output, for the books
        refused = s["expect"] == "refused"
        ident(ch)
        if a in ("split", "mint-token"):
            tx(ch, 0, 0)
        elif a == "start-relay":
            ident(OTHER[ch])
            add(OTHER[ch], "GET /blocks/at/{height}", 1)
            add(OTHER[ch], "GET /blocks/{id}/header", 1)
            tx(ch, 0, 0)
        elif a.startswith("start-"):
            tx(ch, 0, 0)
        elif a in ("lock", "return"):
            tx(ch, 1, 2, not refused)
        elif a in ("claim", "release"):
            tx(ch, 1, 2, not refused)
        elif a in ("pause-set", "pause-refresh"):
            tx(ch, 1, 0, not refused)
        elif a == "relay-feed":
            n = int(p["maxUpdates"])
            per = 1 if self.state["relays"].get(p["role"], {}).get("kind") == "single" or p.get("kind") == "single" else int(p.get("batch", self.conf("relayBatch", 20)))
            heads = n * per
            ident(OTHER[ch])
            add(OTHER[ch], "GET /info", n)
            add(OTHER[ch], "GET /blocks/at/{height}", heads + n)      # the new headers, and the relay's tip on the source for the fork check
            add(OTHER[ch], "GET /blocks/{id}/header", heads + n)
            add(ch, "GET /info", n)                                   # the height an update is built at
            add(ch, "GET /utxo/byIdBinary/{id}", n)                   # the relay box
            for _ in range(n):
                tx(ch, 1, 0)
        elif a == "fetch-proof":
            tries = 3
            add(ch, "GET /info", 2 * tries)
            add(ch, "POST /utxo/getBoxesBinaryProof", tries)
            add(ch, "GET /utxo/byIdBinary/{id}", tries)
            add(ch, "GET /blocks/{id}/header", tries)
        elif a == "wait-depth":
            add(ch, "GET /utxo/byId/{id}", 1)
        elif a == "pair-check":
            for c in ("yolo", "ergo"):
                ident(c)
                add(c, "GET /utxo/byIdBinary/{id}", 3)
        return out

    def plan(self):
        print("PLAN for runbook %s (sha256 %s); no network used" % (os.path.basename(self.runbook_path), self.runbook_sha))
        if os.path.exists(self.state_path):
            print("run %s (approved.json must carry this runId)" % self.state.get("runId"))
        else:
            print("no state.json yet: the first dry, run or witness writes it with a new runId; approved.json must carry that runId")
        tot = {c: [0, 0, 0, 0] for c in ("yolo", "ergo")}
        reqs = {"yolo": {}, "ergo": {}}
        print("%-16s %-5s %-12s %-8s %15s %12s %15s %15s  %s" % ("step", "chain", "action", "expect", "locked", "fees", "returned", "payer out", "tokens"))
        for s in self.runbook:
            lk, fe, rt, out = self.planned(s)
            for i, v in enumerate((lk, fe, rt, out)):
                tot[s["chain"]][i] += v
            print("%-16s %-5s %-12s %-8s %15d %12d %15d %15d  %s" % (s["id"], s["chain"], s["action"], s["expect"], lk, fe, rt, out, self.planned_tokens(s)))
            fl = self.floor_args(s)
            if fl:
                print("%-16s Relay E under a test floor: FLOOR %s, TEST ONLY; the builder is given dir and %s" %
                      ("", fl.get("relayFloor", fl.get("relayEFloor")), "relayEFloor" if "relayEFloor" in fl else "relayFloor"))
            for c, m in self.request_plan(s).items():
                for k, n in m.items():
                    reqs[c][k] = reqs[c].get(k, 0) + n
        for c in ("yolo", "ergo"):
            print("TOTAL %-5s locked %d, fees %d, returned to payer %d, payer net outflow %d" % (c, *tot[c]))
        worst = sum(max(0, self.planned(s)[3]) for s in self.runbook if s["chain"] == "ergo")
        print("ERGO payer worst-case outflow %d against the ceiling %d: %s" % (worst, self.cfg["ceiling"], "within" if worst <= self.cfg["ceiling"] else "ABOVE THE CEILING"))
        rounds = self.witness_rounds()
        print("request bound, one pass of every step: a witness makes at most one request on each of %d routes per poll "
              "(%s), and at most ceil(witnessMinutes %s * 60 / pollSeconds %s) = %d polls, so %d x %d = %d requests per "
              "transaction; one /info per chain per process (the chain check, counted for every step); up to 2 x %s "
              "funding candidates; each later run or witness of a step in flight adds one more witness pass" %
              (len(WITNESS_ROUTES), ", ".join(WITNESS_ROUTES), self.conf("witnessMinutes", 60), self.conf("pollSeconds", 15), rounds,
               len(WITNESS_ROUTES), rounds, len(WITNESS_ROUTES) * rounds, self.conf("maxCandidates", 6)))
        for c in ("yolo", "ergo"):
            print("requests to the %s node (upper bound):" % c)
            for k in sorted(reqs[c]):
                print("  %-60s %d" % (k, reqs[c][k]))
        note = self.env_note()
        if note:
            print(note)
        return 0 if worst <= self.cfg["ceiling"] else 2

    # ---------- building and signing
    def work(self, sid):
        d = os.path.join(self.dir, "work", sid)
        os.makedirs(d, exist_ok=True)
        return d

    def wfile(self, sid, name, lines):
        p = os.path.join(self.work(sid), name)
        write_atomic(p, "".join(x + "\n" for x in lines))
        return p

    def build(self, sid, cmd, args):
        """Run the builder; return the spec path."""
        spec = os.path.join(self.work(sid), "spec.json")
        if os.path.exists(spec):
            os.remove(spec)
        argv = [cmd] + ["%s=%s" % (k, v) for k, v in args.items()] + ["out=" + spec]
        code, out, err = self.child("builder", argv)
        if code != 0 or not os.path.exists(spec):
            raise Stop("builder %s for %s: %s" % (cmd, sid, self.child_words(code, err)))
        return spec

    def driver_spec(self, sid, chain, tip, action, outputs, fund_value, mint=None, mint_amount=None):
        spec = {"action": action, "chain": chain, "height": tip, "expect": "accept",
                "interpreter": {"verdict": "no contract input", "inputs": [], "transactionCost": 0, "costLimit": COST_LIMIT[chain]},
                "permanentlyLocked": 0, "contractInputs": 0,
                "inputs": ([{"boxId": mint, "extension": {}}] if mint else []), "dataInputs": [], "outputs": outputs,
                "funding": {"value": fund_value, "tokens": [], "note": "made by peg_live"}, "notes": ["made by peg_live for " + sid]}
        if mint:
            spec["mintFirstInput"] = mint
            spec["mintAmount"] = mint_amount
        path = os.path.join(self.work(sid), "spec.json")
        write_atomic(path, json.dumps(spec))
        return path

    def candidates(self, chain, sid, spec, mint=None, allow_tokens=False):
        """The payer's unspent boxes to offer the signer: token-free ones (largest first, at most maxCandidates), boxes
        holding only the tokens the spec asks the funding for (at most maxCandidates), and the mint box. Reserved boxes
        and boxes under another script stay out. Returns (box bytes, {boxId: assets} of every payer box listed)."""
        addr = self.cfg["chains"][chain]["payerAddress"]
        _, boxes = self.request(chain, "GET", "/blockchain/box/unspent/byAddress/%s?offset=0&limit=100&sortDirection=desc&includeUnconfirmed=false&excludeMempoolSpent=true" % addr, sid=sid)
        with open(spec) as f:
            sj = json.load(f)
        need = {t["tokenId"] for t in sj["funding"]["tokens"]}
        reserved = set(self.state["reserved"]) - {mint}
        cands = int(self.conf("maxCandidates", 6))
        assets, tok, clean = {}, [], []
        mint_seen = False
        for b in boxes:
            if not (isinstance(b, dict) and is_hex64(b.get("boxId")) and type(b.get("value")) is int and isinstance(b.get("assets", []), list)):
                raise Stop("%s node: the payer's box listing holds an entry that is not a box" % chain)
            if b.get("ergoTree") != self.trees[chain]:
                continue
            assets[b["boxId"]] = b.get("assets", [])
            if b["boxId"] in reserved:
                continue
            ids = {a["tokenId"] for a in b.get("assets", [])}
            if b["boxId"] == mint:
                mint_seen = True
            elif ids and ids <= need:
                tok.append(b)
            elif not ids or allow_tokens:
                clean.append(b)
        if mint and not mint_seen:
            raise Stop("%s: the mint box %s is not among the payer's unspent boxes" % (sid, mint))
        tok.sort(key=lambda b: (-b["value"], b["boxId"]))
        clean.sort(key=lambda b: (-b["value"], b["boxId"]))
        pick = ([mint] if mint else []) + [b["boxId"] for b in tok[:cands]] + [b["boxId"] for b in clean[:cands]]
        return [self.box_bytes(chain, i, sid) for i in pick], assets

    def sign(self, sid, chain, spec, boxes, funding, tip, extra=None, assets=None):
        c = self.cfg["chains"][chain]
        with open(spec) as f:
            sj = json.load(f)
        # The funding brings only tokens this run minted on this chain, never more than it minted.
        minted = self.minted_on(chain)
        fund = []
        for t in sj["funding"]["tokens"]:
            if t["tokenId"] not in minted:
                raise Stop("%s: the spec asks the funding for token %s, which this run did not mint on %s; not signed" % (sid, t["tokenId"], chain))
            if int(t["amount"]) > minted[t["tokenId"]]:
                raise Stop("%s: the spec asks the funding for %s of token %s; this run minted %d" % (sid, t["amount"], t["tokenId"], minted[t["tokenId"]]))
            fund.append("%s:%d" % (t["tokenId"], int(t["amount"])))
        args = ["sign", "spec=" + spec, "boxes=" + self.wfile(sid, "boxes.txt", boxes), "funding=" + self.wfile(sid, "funding.txt", funding),
                "fee=%d" % c["fee"], "tip=%d" % tip, "payerTree=" + self.trees[chain], "prefix=%d" % c["prefix"], "fundTokens=" + ",".join(fund)]
        stdin = None
        if chain == "yolo":
            args.append("keyFile=" + c["keyFile"])
        else:
            stdin = self.mnemonic() + "\n"
            args += ["mnemonicStdin=yes", "expectAddress=" + c["payerAddress"]]
        args += extra or []
        try:
            code, out, err = self.child("signer", args, stdin)
        finally:
            stdin = None
        if code != 0:
            raise Stop("signer for %s: %s" % (sid, self.child_words(code, err)))
        try:
            signed = json.loads(out)
        except ValueError:
            raise Stop("signer: output for %s is not JSON" % sid)
        self.check_signed(sid, chain, signed, assets or {})
        return signed

    def check_signed(self, sid, chain, signed, assets):
        """The driver's own look at the ledger: tokens never burned, the payer sends out no token this run did not mint,
        the change and the fee where they belong."""
        try:
            led, tx = signed["ledger"], signed["tx"]
            tin, tout = {}, {}
            for x in led["inputs"]:
                for t in x["tokens"]:
                    tin[t["tokenId"]] = tin.get(t["tokenId"], 0) + t["amount"]
            for x in led["outputs"]:
                for t in x["tokens"]:
                    tout[t["tokenId"]] = tout.get(t["tokenId"], 0) + t["amount"]
            minted = (led.get("minted") or {}).get("tokenId")
            for k in set(tin) | set(tout):
                if k == minted:
                    if k in tin or k != tx["inputs"][0]["boxId"]:
                        raise Stop("%s: the minted token is not the first input's id" % sid)
                elif tin.get(k, 0) != tout.get(k, 0):
                    raise Stop("%s: token %s: %d in, %d out; never burned" % (sid, k, tin.get(k, 0), tout.get(k, 0)))
            if sum(x["value"] for x in led["inputs"]) != sum(x["value"] for x in led["outputs"]):
                raise Stop("%s: value in is not value out" % sid)
            # The payer's tokens, from the node's listing of the payer's boxes and the transaction's own outputs.
            pin, pout = {}, {}
            for i in tx["inputs"]:
                for t in assets.get(i["boxId"], []):
                    pin[t["tokenId"]] = pin.get(t["tokenId"], 0) + int(t["amount"])
            for o in tx["outputs"]:
                if o["ergoTree"] == self.trees[chain]:
                    for t in o.get("assets", []):
                        pout[t["tokenId"]] = pout.get(t["tokenId"], 0) + int(t["amount"])
            ours = self.minted_on(chain)
            for k in sorted(set(pin) | set(pout)):
                if pin.get(k, 0) - pout.get(k, 0) > 0 and k not in ours:
                    raise Stop("%s: the payer would send out %d of token %s, which this run did not mint on %s; not sent" % (sid, pin.get(k, 0) - pout.get(k, 0), k, chain))
            outs = tx["outputs"]
            if len(outs) != len(signed["outputIds"]) or len(outs) != len(led["outputs"]):
                raise Stop("%s: the signer's output ids or ledger do not match its transaction's outputs" % sid)
            if outs[-1]["ergoTree"] != self.trees[chain] or outs[-2]["ergoTree"] != FEE_TREE:
                raise Stop("%s: the change is not last to the payer, or the fee is not second to last" % sid)
            if outs[-2]["value"] != self.cfg["chains"][chain]["fee"]:
                raise Stop("%s: the fee output is not the configured fee" % sid)
            if tx["id"] != signed["txId"] or tx["inputs"][0]["boxId"] != signed["firstInput"]:
                raise Stop("%s: the signer's transaction id or first input does not match its transaction" % sid)
        except (KeyError, TypeError, IndexError, ValueError, AttributeError) as e:
            raise Stop("%s: the signer's output is not the shape it must be (%s)" % (sid, type(e).__name__))

    # ---------- sending, checking, witnessing
    def exclusive(self):
        names = [n for n in self.conf("exclusiveWith", []) if n]
        me = {os.getpid(), os.getppid()}
        for p in os.listdir("/proc"):
            if not p.isdigit() or int(p) in me:
                continue
            try:
                with open("/proc/%s/cmdline" % p, "rb") as f:
                    cl = f.read().replace(b"\0", b" ").decode(errors="replace")
            except OSError:
                continue
            try:
                cwd = os.readlink("/proc/%s/cwd" % p)
            except OSError:
                cwd = ""
            for n in names:
                if n in cl or n in cwd:
                    return "pid %s (its command line or folder names %s)" % (p, n)
        return None

    def check_only(self, chain, sid, signed):
        """A refuse-expected step: the check route only. The node must refuse it."""
        if signed["sendTo"] != "check-only":
            raise Stop("%s expects refused, but the signer did not mark it check-only" % sid)
        status, j = self.request(chain, "POST", "/transactions/check", body=signed["tx"], sid=sid, allow=(200, 400))
        if status == 200:
            self.log("!!!!!! %s: THE NODE ACCEPTED A TRANSACTION THAT MUST BE REFUSED (tx %s). Nothing was sent. STOP." % (sid, signed["txId"]))
            raise Stop("%s: the %s node's check ACCEPTED a transaction the contracts must refuse" % (sid, chain))
        reason = (j.get("detail") if isinstance(j, dict) else str(j)) or str(j)
        return str(reason)

    def spec_bounds(self, spec):
        """(acceptedThroughHeight or None, the spec's height plus the freshness of the contracts it spends, or None when
        it spends none: a transaction of payer boxes only stays valid while they are unspent)."""
        with open(spec) as f:
            sj = json.load(f)
        through = (sj.get("interpreter") or {}).get("acceptedThroughHeight")
        labels = [x.get("input") for x in (sj.get("interpreter") or {}).get("inputs", []) if isinstance(x, dict)]
        fresh = None
        if int(sj.get("contractInputs", 0)) > 0:
            fresh = int(sj["height"]) + max([FRESHNESS.get(l, 0) for l in labels] or [0])
        return through, fresh

    def fresh_tip(self, chain, sid, spec):
        """Read the tip again; stop when the spec could no longer be accepted at the next block. Nothing is saved as
        SENDING at this point, so a later run builds the step again."""
        with open(spec) as f:
            sj = json.load(f)
        h, _ = self.tip(chain, sid)
        through = (sj.get("interpreter") or {}).get("acceptedThroughHeight")
        if through is not None and h + 1 > int(through):
            raise Stop("%s: the tip is now %d; the next block %d is past the spec's acceptedThroughHeight %s; not sent (a later run rebuilds it)" % (sid, h, h + 1, through))
        if not (h - 2 <= int(sj["height"]) <= h + 1):
            raise Stop("%s: the tip is now %d; the spec's height %s is no longer within 2 below to 1 above it; not sent (a later run rebuilds it)" % (sid, h, sj["height"]))
        return h

    def send(self, chain, sid, sub, signed, planned_out, spec):
        if signed["sendTo"] != "send":
            raise Stop("%s: the signer marked it %s; it is never sent" % (sub, signed["sendTo"]))
        out = int(signed["ledger"]["payerNetOutflow"])
        fee = int(self.cfg["chains"][chain]["fee"])
        if abs(out - planned_out) > fee:
            raise Stop("%s: the payer's net outflow %d is not the planned %d (within the fee %d)" % (sub, out, planned_out, fee))
        add = max(out, 0)          # a negative outflow is credited only once the transaction SETTLED
        if chain == "ergo":
            a = self.load_approval()
            if sid not in a["steps"]:
                raise Stop("ergo: step %s is not approved" % sid)
            if self.state["outflow"]["ergo"] + add > self.cfg["ceiling"]:
                raise Stop("%s: the Ergo payer would reach %d nanoERG out, above the ceiling %d; not sent" % (sub, self.state["outflow"]["ergo"] + add, self.cfg["ceiling"]))
            who = self.exclusive()
            if who:
                raise Stop("%s: another program that uses the paying wallet is running: %s; not sent" % (sub, who))
        self.request(chain, "POST", "/transactions/check", body=signed["tx"], sid=sid)
        if chain == "ergo":
            # The send and at least one round of the witness must be approved before the transaction is saved: a saved
            # transaction is one a later witness may rebroadcast.
            self.gate_peek(WITNESS_ROUTES + ["GET /utxo/byIdBinary/{id}"], sid)
        self.fresh_tip(chain, sid, spec)
        through, fresh = self.spec_bounds(spec)
        os.makedirs(os.path.join(self.dir, "tx"), exist_ok=True)
        path = os.path.join(self.dir, "tx", sub + ".json")
        write_atomic(path, json.dumps(signed))
        t = self.st(sub)
        t.update({"status": "SENDING", "txId": signed["txId"], "firstInput": signed["firstInput"], "txFile": path, "outflow": out,
                  "chain": chain, "parent": sid, "size": signed["ledger"]["sizeBytes"], "cost": signed["ledger"]["cost"], "fee": fee,
                  "outputIds": signed["outputIds"], "acceptedThroughHeight": through, "freshnessBound": fresh, "booked": False, "refusals": 0})
        if chain == "ergo":
            self.ledger_add("OUT", sub, add)
        self.state["outflow"][chain] += add   # counted from the moment it may reach the chain
        self.save()
        status, j = self.request(chain, "POST", "/transactions", body=signed["tx"], sid=sid, allow=(200, 400))
        if status == 200:
            t["status"] = "SENT"
            self.save()
            self.log("sent %s on %s: %s (payer out %d)" % (sub, chain, signed["txId"], out))
        else:
            self.log("send of %s answered %d (%s); the chain decides its fate" % (sub, status, self.scrub(str(j))[:200]))
        return self.witness(chain, sid, sub)

    def witness(self, chain, sid, sub):
        """The fate of a sent transaction, read from the chain: who spent its first input box, and how deep."""
        t = self.st(sub)
        if t.get("status") in FATES:
            return t["status"]
        with open(t["txFile"]) as f:
            signed = json.load(f)
        first, txid = t["firstInput"], t["txId"]
        need = int(self.cfg["chains"][chain]["confirmations"])
        bound = t.get("acceptedThroughHeight")
        if bound is None:
            bound = t.get("freshnessBound")

        def included(tid):
            _, tj = self.request(chain, "GET", "/blockchain/transaction/byId/" + tid, sid=sid)
            if type(tj.get("inclusionHeight")) is not int:
                raise Stop("%s node: transaction %s has no whole-number inclusionHeight" % (chain, tid))
            return tj
        for k in range(self.witness_rounds()):
            if k:
                time.sleep(float(self.conf("pollSeconds", 15)))
            st, b = self.request(chain, "GET", "/blockchain/box/byId/" + first, sid=sid, allow=(200, 404))
            spent = b.get("spentTransactionId") if st == 200 else None
            if spent is not None and not is_hex64(spent):
                raise Stop("%s node: box %s names a spending transaction that is not 64 hex" % (chain, first))
            if spent == txid:
                tj = included(txid)
                h, _ = self.tip(chain, sid)
                conf = h - tj["inclusionHeight"] + 1
                if conf >= need:
                    credit = min(int(t.get("outflow", 0)), 0)
                    if credit and chain == "ergo":
                        self.ledger_add("CREDIT", sub, credit)
                    self.state["outflow"][chain] += credit
                    t.update({"status": "SETTLED", "block": tj["inclusionHeight"], "blockId": tj.get("blockId"), "credited": credit})
                    self.save()
                    self.log("SETTLED %s: %s in block %s (%d confirmations; first input %s spent by it)" % (sub, txid, tj["inclusionHeight"], conf, first))
                    return "SETTLED"
                self.log("witness %s: in block %s, %d of %d confirmations" % (sub, tj["inclusionHeight"], conf, need))
            elif spent:
                sst, sj = self.request(chain, "GET", "/blockchain/transaction/byId/" + spent, sid=sid, allow=(200, 404))
                if sst == 200 and type(sj.get("inclusionHeight")) is int:
                    h, _ = self.tip(chain, sid)
                    conf = h - sj["inclusionHeight"] + 1
                    if conf >= need:
                        t.update({"status": "SUPERSEDED", "by": spent, "byBlock": sj["inclusionHeight"]})
                        self.save()
                        self.log("SUPERSEDED %s: its first input %s was spent by %s (block %s, %d confirmations), not by %s" % (sub, first, spent, sj["inclusionHeight"], conf, txid))
                        return "SUPERSEDED"
                    self.log("witness %s: first input spent by %s, %d of %d confirmations; watching" % (sub, spent, conf, need))
                else:
                    self.log("witness %s: first input spent by %s, not yet seen in a block; watching" % (sub, spent))
            else:
                h, _ = self.tip(chain, sid)
                pst, _ = self.request(chain, "GET", "/transactions/unconfirmed/byTransactionId/" + txid, sid=sid, allow=(200, 404))
                if pst == 404:
                    ust, _ = self.request(chain, "GET", "/utxo/byId/" + first, sid=sid, allow=(200, 404))
                    if ust == 200:
                        if bound is not None and h > int(bound):
                            t.update({"status": "EXPIRED", "expiredAt": h})
                            self.save()
                            self.log("EXPIRED %s: the tip %d is past %s, the first input %s is unspent and %s is not in the mempool" % (sub, h, bound, first, txid))
                            return "EXPIRED"
                        rs, rj = self.request(chain, "POST", "/transactions", body=signed["tx"], sid=sid, allow=(200, 400))
                        if rs == 200:
                            self.log("witness %s: not in the mempool, first input unspent: the same signed transaction rebroadcast" % sub)
                        else:
                            t["refusals"] = int(t.get("refusals", 0)) + 1
                            t["lastRefusal"] = self.scrub(str(rj))[:200]
                            self.save()
                            self.log("witness %s: rebroadcast refused (%d so far): %s; the step stays %s, the chain decides" % (sub, t["refusals"], t["lastRefusal"], t["status"]))
        self.log("witness %s: still pending after %d polls; status stays %s" % (sub, self.witness_rounds(), t["status"]))
        return "PENDING"

    def settle_output(self, chain, sid, sub, i=0):
        """Output i of a settled transaction, checked on the node: it must be unspent and its bytes hash to its id."""
        t = self.st(sub)
        oid = t["outputIds"][i]
        st, j = self.request(chain, "GET", "/utxo/byIdBinary/" + oid, sid=sid, allow=(200, 404))
        if st == 404:
            raise Stop("%s: output %s of the settled transaction is not unspent on the %s node; the books are not written" % (sub, oid, chain))
        bs = j.get("bytes")
        if not isinstance(bs, str) or not re.fullmatch(r"(?:[0-9a-f]{2})+", bs) or blake(bytes.fromhex(bs)).hex() != oid:
            raise Stop("%s: output %s on the node does not hash to its id" % (sub, oid))
        return oid

    def record(self, sid, what):
        t = self.st(sid)
        line = "RECORD | %s | %s | tx %s | block %s | %s bytes | cost %s | fee %s | payer out %s" % (
            sid, what, t.get("txId"), t.get("block"), t.get("size"), t.get("cost"), t.get("fee"), t.get("outflow"))
        self.log(line)
        with open(os.path.join(self.dir, "record.txt"), "a") as f:
            f.write(line.split("Z | ", 1)[-1] + "\n")

    # ---------- one transaction step, from build to SETTLED, or a refused check
    def tx_step(self, s, dry=False):
        sid, ch, a, p = s["id"], s["chain"], s["action"], s.get("params", {})
        t = self.st(sid)
        if t["status"] in IN_FLIGHT:
            if dry:
                raise Usage("dry: step %s is in flight; use witness" % sid)
            fate = self.witness(ch, sid, sid)
            return self.after(s, fate)
        if t["status"] == "SETTLED":
            return self.after(s, "SETTLED")
        tip, _ = self.tip(ch, sid)
        extra, mint, boxes, allow_tokens = [], None, [], bool(p.get("allowTokenFunding"))
        if a == "split":
            outs = [{"value": int(o["value"]), "ergoTree": self.trees[ch], "creationHeight": tip, "assets": [], "additionalRegisters": {}} for o in p["outputs"]]
            spec = self.driver_spec(sid, ch, tip, a, outs, sum(o["value"] for o in outs))
        elif a == "mint-token":
            mint = self.ref(p["from"])
            amount, value = int(p["amount"]), int(p.get("value", 1000000))
            regs = {"R4": coll_bytes(p["name"].encode()), "R5": coll_bytes(p.get("description", "").encode()), "R6": coll_bytes(str(int(p["decimals"])).encode())}
            outs = [{"value": value, "ergoTree": self.trees[ch], "creationHeight": tip, "assets": [{"tokenId": mint, "amount": amount}], "additionalRegisters": regs}]
            spec = self.driver_spec(sid, ch, tip, a, outs, value, mint=mint, mint_amount=amount)
        else:
            cmd, args, boxes = self.builder_args(s, tip)
            if s["expect"] == "refused":
                args["expect"] = "refuse"
            spec = self.build(sid, cmd, args)
            mint = args.get("mintFrom")
        if "confirmLocked" in p:
            extra.append("confirmLocked=%s" % p["confirmLocked"])
        if a in ("pause-set",):
            extra += ["pauseKeyFile=" + self.cfg["pauseKeyFile"], "pauseUse=" + self.conf("pauseUse", "1,2")]
        if allow_tokens:
            extra.append("allowTokenFunding=yes")
        funding, assets = self.candidates(ch, sid, spec, mint, allow_tokens)
        tip2 = self.fresh_tip(ch, sid, spec)
        signed = self.sign(sid, ch, spec, boxes, funding, tip2, extra, assets)
        if s["expect"] == "refused":
            if dry and ch == "ergo" and not self.route_approved("POST /transactions/check"):
                self.log("dry %s: signed check-only %s; the check route is not approved on ergo, so not checked" % (sid, signed["txId"]))
                return "DRY"
            reason = self.check_only(ch, sid, signed)
            if dry:
                self.log("dry %s: the node refuses it, as it must: %s" % (sid, reason))
                return "DRY"
            t.update({"status": "REFUSED-OK", "txId": signed["txId"], "reason": reason})
            self.save()
            self.log("REFUSED as expected %s: %s" % (sid, reason))
            self.record(sid, a + " refused: " + reason[:80])
            return "REFUSED-OK"
        if dry:
            if ch == "yolo" or self.route_approved("POST /transactions/check"):
                self.request(ch, "POST", "/transactions/check", body=signed["tx"], sid=sid)
                self.log("dry %s: the node's check accepts %s; payer out %s; nothing sent" % (sid, signed["txId"], signed["ledger"]["payerNetOutflow"]))
            else:
                self.log("dry %s: signed %s; the check route is not approved on ergo; nothing sent" % (sid, signed["txId"]))
            return "DRY"
        fate = self.send(ch, sid, sid, signed, self.planned(s)[3], spec)
        return self.after(s, fate)

    def route_approved(self, key):
        try:
            a = self.load_approval()
        except Stop:
            return False
        return key in a["routes"]

    def after(self, s, fate):
        """A settled step is booked once (the books and 'booked' in one save), then recorded."""
        sid = s["id"]
        if fate == "SETTLED":
            if not self.st(sid).get("booked"):
                self.bookkeep(s)
                self.record(sid, s["action"])
            return fate
        if fate == "PENDING":
            raise Wait("%s: sent, not yet settled; run witness %s later" % (sid, sid))
        raise Stop("%s: %s" % (sid, fate))

    def builder_args(self, s, tip):
        """The builder command, its arguments, and the bytes of every box the spec will name."""
        ch, a, p = s["chain"], s["action"], s.get("params", {})
        sid = s["id"]
        R = lambda v: self.ref(v, ch, tip)
        dirk = self.cfg["esDir"]
        recs = self.state["records"]

        def bx(role):
            return self.box_bytes(ROLE_CHAIN[role], self.ref("$boxes." + role), sid)

        def rows(xs):
            return ["%s:%d" % (r, n) for r, n in xs]

        def paid(xs):
            return ["%d:%s:%d" % (n, r, v) for n, r, v in xs]
        pass_keys = {"span", "costLimit", "depth", "minDiff", "recipient", "payValue", "DEPTH", "FLOOR", "confirmLocked", "testValue"}
        args = {k: R(v) for k, v in p.items() if k in pass_keys}
        if a in ("start-vault", "start-pool", "start-pause", "start-relay"):
            if a == "start-pool":
                # wYOLO is a token this run minted on Ergo, named in the runbook, its whole amount the Pool's supply.
                w = p.get("wyolo")
                name = w[len("$tokens."):] if isinstance(w, str) and w.startswith("$tokens.") else None
                tok = self.state["tokens"].get(name) if name else None
                if not isinstance(tok, dict) or tok.get("chain") != "ergo" or int(tok.get("amount", -1)) != int(p["supply"]):
                    raise Stop("%s: wyolo %r is not a token this run minted on ergo with amount equal to supply %s" % (sid, w, p.get("supply")))
            m = R(p["mintFrom"])
            args.update({"dir": dirk, "value": int(p["value"]), "height": tip, "mintFrom": m})
            for k in ("RELAY_NFT", "POOL_NFT", "VAULT_NFT", "PAUSE_NFT", "SIGNER_1", "SIGNER_2", "SIGNER_3", "wyolo", "supply", "emission"):
                if k in p:
                    args[k] = R(p[k])
            if a == "start-vault":
                args["vaultNft"] = m
            elif a == "start-pool":
                args["poolNft"] = m
            elif a == "start-pause":
                args.update({"pauseNft": m, "chain": ch, "MAX_PAUSE_BLOCKS": MAX_PAUSE[ch]})
            else:
                src = OTHER[ch]
                h, hid, hb = self.header(src, height=int(p["startHeight"]), sid=sid)
                hf = self.headers_file(p["role"], [(h, hid, hb)])
                args.update({"relayNft": m, "file": p["file"], "headers": hf, "start": hid})
            return a, args, []
        if a in ("lock", "return"):
            isv = a == "lock"
            self_role, relay, pause = ("vault", "relayY", "pauseY") if isv else ("pool", "relayE", "pauseE")
            sb, rb, pb = bx(self_role), bx(relay), bx(pause)
            args.update({"self": sb, "relay": rb, "pause": pb, "height": tip, "amount": int(p["amount"]), "recipientTree": R(p["recipientTree"])})
            if isv:
                args.update({"locks": "@" + self.wfile(sid, "locks.txt", rows(recs["vault"]["locks"])),
                             "paid": "@" + self.wfile(sid, "paid.txt", paid(recs["vault"]["paid"])), "poolNft": self.ref("$tokens.poolNft")})
            else:
                args.update({"returns": "@" + self.wfile(sid, "returns.txt", rows(recs["pool"]["returns"])),
                             "paid": "@" + self.wfile(sid, "paid.txt", paid(recs["pool"]["paid"])), "vaultNft": self.ref("$tokens.vaultNft")})
            args.update(self.floor_args(s))
            return a, args, [sb]
        if a in ("claim", "release"):
            isv = a == "release"
            self_role, relay, pause = ("vault", "relayY", "pauseY") if isv else ("pool", "relayE", "pauseE")
            pr = self.state["proofs"][p["proof"]]
            rl = self.state["relays"][relay]
            if not 0 <= int(p["n"]) < len(pr["records"]):
                raise Stop("%s: record %s is not among the %d records of proof %s" % (sid, p["n"], len(pr["records"]), p["proof"]))
            sb, rb, pb = bx(self_role), bx(relay), bx(pause)
            args.update({"self": sb, "relay": rb, "pause": pb, "height": tip, "n": int(p["n"]), "payTree": R(p["payTree"]),
                         "relayHeaders": rl["headerFile"], "relayStart": rl["start"], "relayDone": "@" + self.wfile(sid, "done.txt", rl["done"]),
                         "header": pr["header"], "src": pr["boxBytes"], "stateProof": pr["proof"]})
            if isv:
                args.update({"locks": "@" + self.wfile(sid, "locks.txt", rows(recs["vault"]["locks"])),
                             "paid": "@" + self.wfile(sid, "paid.txt", paid(recs["vault"]["paid"])),
                             "srcReturns": "@" + self.wfile(sid, "src.txt", rows(pr["records"]))})
            else:
                args.update({"returns": "@" + self.wfile(sid, "returns.txt", rows(recs["pool"]["returns"])),
                             "paid": "@" + self.wfile(sid, "paid.txt", paid(recs["pool"]["paid"])),
                             "srcLocks": "@" + self.wfile(sid, "src.txt", rows(pr["records"]))})
            args.update(self.floor_args(s))
            return a, args, [sb, rb, pb]
        if a in ("pause-set", "pause-refresh"):
            sb = bx(p["role"])
            args.update({"self": sb, "chain": ch, "height": tip})
            if a == "pause-set":
                args["until"] = R(p["until"])
                if "add" in p:
                    args["add"] = int(p["add"])
            return a, args, [sb]
        raise Stop("%s: %s is not a builder action" % (sid, a))

    def headers_file(self, role, new):
        d = os.path.join(self.dir, "headers")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, role + ".txt")
        have = {}
        if os.path.exists(path):
            with open(path) as f:
                for ln in f:
                    x = ln.split()
                    if x:
                        have[x[1]] = ln.strip()
        for h, hid, hb in new:
            have.setdefault(hid, "%d %s %s main" % (h, hid, hb))
        write_atomic(path, "".join(v + "\n" for v in have.values()))
        return path

    def header_map(self, role):
        out = {}
        with open(os.path.join(self.dir, "headers", role + ".txt")) as f:
            for ln in f:
                x = ln.split()
                if x:
                    parent, nbits = parse_header(bytes.fromhex(x[2]))
                    out[x[1]] = {"height": int(x[0]), "parent": parent, "nBits": nbits}
        return out

    def relay_view(self, role):
        """The relay's records as the driver keeps them: cumulative work of each, and the best tip."""
        rl = self.state["relays"][role]
        hm = self.header_map(role)
        cum = {rl["start"]: decode_compact(hm[rl["start"]]["nBits"])}
        tip = rl["start"]
        for i in rl["done"]:
            cum[i] = cum[hm[i]["parent"]] + decode_compact(hm[i]["nBits"])
            if cum[i] > cum[tip]:
                tip = i
        return hm, cum, tip

    def relay_floor(self, role):
        """TEST ONLY: the FLOOR the relay of this role was started under (start-relay's FLOOR), or None. A state written
        before the floor was recorded has no "floor": it is then the runbook's start-relay step for the role (the one
        booked, if any is), and two such steps with different FLOORs stop the run."""
        rl = self.state["relays"].get(role)
        if isinstance(rl, dict) and "floor" in rl:
            return rl["floor"]
        starts = [s for s in self.runbook if s["action"] == "start-relay" and s.get("params", {}).get("role") == role]
        booked = [s for s in starts if self.state["steps"].get(s["id"], {}).get("booked")]
        floors = {json.dumps(s["params"].get("FLOOR")) for s in (booked or starts)}
        if len(floors) > 1:
            raise Stop("relay %s: the runbook starts it in more than one step with different FLOORs; cannot tell its floor" % role)
        f = (booked or starts)[0]["params"].get("FLOOR") if starts else None
        return None if f is None else str(self.ref(f))

    def floor_args(self, s):
        """TEST ONLY: the builder arguments for a step that reads a relay started under a test floor: relay-feed (its
        own relay), return and claim (the Ergo relay), pair-check (the Ergo relay); {} otherwise."""
        a, p = s["action"], s.get("params", {})
        role = p.get("role") if a == "relay-feed" else "relayE" if a in ("return", "claim", "pair-check") else None
        f = self.relay_floor(role) if role else None
        if f is None:
            return {}
        return {"dir": self.cfg["esDir"], ("relayEFloor" if a == "pair-check" else "relayFloor"): f}

    def depth_of(self, sid, role, pr, depth):
        """From the driver's own records, no request: (work on top of the proven header, work DEPTH needs), or None when
        the relay does not hold the header yet. Stops when it never will (a reorganised chain) or holds it off its best
        chain."""
        hm, cum, tip = self.relay_view(role)
        hid = pr["header"]
        if hid not in cum:
            if hm[tip]["height"] >= int(pr["height"]):
                raise Stop("%s: the relay is past height %s but does not hold the proven header %s: the chain it follows was "
                           "reorganised; fetch the proof again" % (sid, pr["height"], hid))
            return None
        on_best, x = False, tip
        while x in hm:
            if x == hid:
                on_best = True
                break
            if x == self.state["relays"][role]["start"]:
                break
            x = hm[x]["parent"]
        if not on_best:
            raise Stop("%s: the proven header %s is not on the relay's best chain" % (sid, hid))
        return cum[tip] - cum[hid], decode_compact(hm[hid]["nBits"]) * int(depth)

    # ---------- bookkeeping after a transaction settled
    def bookkeep(self, s):
        """The books of a settled step. The one request (the settled output, checked on the node) comes first; then the
        books change and 'booked' is set, in one save."""
        sid, ch, a, p = s["id"], s["chain"], s["action"], s.get("params", {})
        t = self.st(sid)
        ids = t["outputIds"]
        out0 = self.settle_output(ch, sid, sid) if a != "split" else None
        if a == "split":
            for i, o in enumerate(p["outputs"]):
                if o.get("as"):
                    self.state["boxes"][o["as"]] = ids[i]
                    if o.get("reserve", True) and ids[i] not in self.state["reserved"]:
                        self.state["reserved"].append(ids[i])
        elif a == "mint-token":
            m = self.ref(p["from"])
            self.state["tokens"][p["as"]] = {"id": m, "chain": ch, "amount": int(p["amount"])}
            self.state["boxes"][p["as"] + "Box"] = out0
            self.unreserve(m)
        elif a.startswith("start-"):
            role = {"start-vault": "vault", "start-pool": "pool"}.get(a, p.get("role"))
            m = self.ref(p["mintFrom"])
            self.state["boxes"][role] = out0
            self.state["tokens"][role + "Nft"] = {"id": m, "chain": ch, "amount": 1}
            self.unreserve(m)
            if a == "start-relay":
                with open(os.path.join(self.dir, "headers", role + ".txt")) as f:
                    start = f.readline().split()[1]
                self.state["relays"][role] = {"file": p["file"], "kind": "batch" if "batch" in p["file"] else "single", "start": start, "done": [],
                                              "headerFile": os.path.join(self.dir, "headers", role + ".txt"),
                                              "floor": str(self.ref(p["FLOOR"])) if "FLOOR" in p else None}
        elif a in ("lock", "return"):
            rec = blake(bytes.fromhex(self.ref(p["recipientTree"]))).hex()
            if a == "lock":
                self.state["records"]["vault"]["locks"].append([rec, int(p["amount"])])
                self.state["boxes"]["vault"] = out0
            else:
                self.state["records"]["pool"]["returns"].append([rec, int(p["amount"])])
                self.state["boxes"]["pool"] = out0
        elif a in ("claim", "release"):
            pr = self.state["proofs"][p["proof"]]
            n = int(p["n"])
            r, v = pr["records"][n]
            side = "pool" if a == "claim" else "vault"
            self.state["records"][side]["paid"].append([n, r, v])
            self.state["boxes"][side] = out0
            self.state["boxes"]["payment-" + sid] = ids[1]
        elif a in ("pause-set", "pause-refresh"):
            self.state["boxes"][p["role"]] = out0
        t["booked"] = True
        self.save()

    def unreserve(self, box):
        self.state["reserved"] = [x for x in self.state["reserved"] if x != box]

    # ---------- the steps that are not one transaction
    def fetch_proof(self, s):
        sid, ch, p = s["id"], s["chain"], s.get("params", {})
        role = p["of"]
        if ROLE_CHAIN.get(role) != ch or role not in ("vault", "pool"):
            raise Stop("%s: fetch-proof of the vault (yolo) or the pool (ergo)" % sid)
        box = self.ref("$boxes." + role)
        for attempt in range(3):
            h1, id1 = self.tip(ch, sid)
            _, proof = self.request(ch, "POST", "/utxo/getBoxesBinaryProof", body=[box], sid=sid)
            h2, id2 = self.tip(ch, sid)
            if id1 != id2:
                self.log("%s: the tip moved during the proof call (%s to %s); again" % (sid, h1, h2))
                continue
            if not re.fullmatch(r"(?:[0-9a-f]{2})+", proof):
                raise Stop("%s: the %s node's state proof is not hex" % (sid, ch))
            bb = self.box_bytes(ch, box, sid)
            hh, hid, hb = self.header(ch, hid=id1, sid=sid)
            code, out, err = self.child("signer", ["proof-check", "header=" + hb, "box=" + bb, "proof=" + proof])
            if code != 0:
                words = self.child_words(code, err)
                if words.startswith("refused"):
                    raise Stop("%s: the state proof does not verify against header %s: %s" % (sid, hid, words))
                raise Stop("%s: the proof check %s" % (sid, words))
            recs = self.state["records"]["vault"]["locks"] if role == "vault" else self.state["records"]["pool"]["returns"]
            self.state["proofs"][p["as"]] = {"of": role, "boxId": box, "boxBytes": bb, "header": hid, "height": hh, "headerBytes": hb,
                                            "proof": proof, "records": [list(x) for x in recs]}
            self.st(sid).update({"status": "DONE", "header": hid, "height": hh})
            self.save()
            self.log("proof %s: box %s in the state of header %s at %d, verified by the builder's state lookup" % (p["as"], box, hid, hh))
            return "DONE"
        raise Stop("%s: the tip moved during three proof calls in a row" % sid)

    def wait_depth(self, s):
        """The relay's depth from the driver's own records first (no request); a relay that is short stops: only
        relay-feed makes it deeper. Then the relay box must be unspent on the node."""
        sid, ch, p = s["id"], s["chain"], s.get("params", {})
        role, pr = p["role"], self.state["proofs"][p["proof"]]
        d = self.depth_of(sid, role, pr, p["depth"])
        if d is None:
            raise Stop("%s: the relay does not hold the proven header %s yet: extend relay-feed (proof and depth) before this step" % (sid, pr["header"]))
        have, need = d
        self.log("%s: work on top of %s is %d; DEPTH %s needs %d (%s)" % (sid, pr["header"][:16], have, p["depth"], need, "deep enough" if have >= need else "NOT YET"))
        if have < need:
            raise Stop("%s: the relay is not deep enough (%d of %d): extend relay-feed (proof and depth) before this step" % (sid, have, need))
        st, _ = self.request(ch, "GET", "/utxo/byId/" + self.ref("$boxes." + role), sid=sid, allow=(200, 404))
        if st != 200:
            raise Stop("%s: the relay box %s is not unspent on %s" % (sid, self.ref("$boxes." + role), ch))
        self.st(sid).update({"status": "DONE", "work": str(have)})
        self.save()
        return "DONE"

    def relay_feed(self, s):
        sid, ch, p = s["id"], s["chain"], s.get("params", {})
        role = p["role"]
        rl = self.state["relays"][role]
        src = OTHER[ch]
        per = 1 if rl["kind"] == "single" else int(p.get("batch", self.conf("relayBatch", 20)))
        by_work = "proof" in p and "depth" in p
        if by_work:
            pr = self.state["proofs"][p["proof"]]
            target = None
        elif "proof" in p:
            target = int(self.state["proofs"][p["proof"]]["height"]) + int(p.get("plus", 0))
        else:
            target = int(p["height"])
        t = self.st(sid)
        subs = t.setdefault("subs", [])
        while True:
            pending = False
            if subs:
                last = subs[-1]
                if self.st(last)["status"] in IN_FLIGHT:
                    fate = self.witness(ch, sid, last)
                    if fate == "PENDING":
                        raise Wait("%s: update %s sent, not yet settled" % (sid, last))
                    if fate != "SETTLED":
                        raise Stop("%s: %s; the feed stops (no update is built beside one that did not settle)" % (last, fate))
                lt = self.st(last)
                if lt["status"] == "SETTLED":
                    if not lt.get("booked"):
                        self.relay_settled(role, last)
                elif lt["status"] == "NEW":
                    pending = True       # built, never saved as SENDING: built again below under the same name
                else:
                    raise Stop("%s is %s; the feed stops (no update is built beside one that did not settle)" % (last, lt["status"]))
            hm, cum, tipid = self.relay_view(role)
            th = hm[tipid]["height"]
            if by_work:
                d = self.depth_of(sid, role, pr, p["depth"])
                if d is not None and d[0] >= d[1]:
                    t["status"] = "DONE"
                    self.save()
                    self.log("%s: the relay %s holds %d of work on top of %s; DEPTH %s needs %d" % (sid, role, d[0], pr["header"][:16], p["depth"], d[1]))
                    return "DONE"
            elif th >= target:
                t["status"] = "DONE"
                self.save()
                self.log("%s: the relay %s holds up to %d (target %d)" % (sid, role, th, target))
                return "DONE"
            n = len(subs) - (1 if pending else 0)
            if n >= int(p["maxUpdates"]):
                raise Stop("%s: %d updates made, the runbook's maxUpdates; the relay is at %d" % (sid, n, th))
            stip, _ = self.tip(src, sid)
            top = min(stip - int(self.conf("sourceLag", 2)), th + per)
            if target is not None:
                top = min(top, target)
            if top <= th:
                raise Wait("%s: the %s chain is at %d; the relay (at %d) needs more headers than it has yet" % (sid, src, stip, th))
            sh, sid_at, _ = self.header(src, height=th, sid=sid)
            if sid_at != tipid:
                raise Stop("%s: the %s node's header at %d is %s, the relay's tip is %s: a fork; stop" % (sid, src, th, sid_at, tipid))
            new = [self.header(src, height=h, sid=sid) for h in range(th + 1, top + 1)]
            hf = self.headers_file(role, new)
            sub = subs[-1] if pending else "%s.%d" % (sid, n + 1)
            ctip, _ = self.tip(ch, sid)
            args = {"self": self.box_bytes(ch, self.ref("$boxes." + role), sid), "chain": ch, "kind": rl["kind"], "headers": hf,
                    "start": rl["start"], "done": "@" + self.wfile(sub, "done.txt", rl["done"]), "next": ",".join(x[1] for x in new), "height": ctip}
            for k in ("take", "add", "confirmLocked"):
                if k in p:
                    args[k] = p[k]
            args.update(self.floor_args(s))
            spec = self.build(sub, "relay-update", args)
            extra = ["confirmLocked=%s" % p["confirmLocked"]] if "confirmLocked" in p else []
            funding, assets = self.candidates(ch, sid, spec)
            tip2 = self.fresh_tip(ch, sid, spec)
            signed = self.sign(sub, ch, spec, [args["self"]], funding, tip2, extra, assets)
            if not pending:
                subs.append(sub)
            self.st(sub)["next"] = [x[1] for x in new]
            self.save()
            fee = int(self.cfg["chains"][ch]["fee"])
            fate = self.send(ch, sid, sub, signed, fee + int(p.get("add", 0)) - int(p.get("take", 0)), spec)
            if fate != "SETTLED":
                if fate == "PENDING":
                    raise Wait("%s: update %s sent, not yet settled" % (sid, sub))
                raise Stop("%s: %s; the feed stops" % (sub, fate))
            self.relay_settled(role, sub)

    def relay_settled(self, role, sub):
        """The books of a settled relay update: the request first, then the books and 'booked' in one save."""
        t = self.st(sub)
        if t.get("booked"):
            return
        oid = self.settle_output(t["chain"], t["parent"], sub)
        self.state["relays"][role]["done"] += t["next"]
        self.state["boxes"][role] = oid
        t["booked"] = True
        self.save()
        self.record(sub, "relay-update of %s: %d header(s)" % (role, len(t["next"])))

    def pair_check(self, s):
        sid, p = s["id"], s.get("params", {})
        args = {"dir": self.cfg["esDir"], "relayYFile": self.state["relays"]["relayY"]["file"], "relayEFile": self.state["relays"]["relayE"]["file"],
                "wyolo": self.ref(p.get("wyolo", "$tokens.wyolo"))}
        for k in ("vaultNft", "poolNft", "relayYNft", "relayENft", "pauseYNft", "pauseENft"):
            args[k] = self.ref("$tokens." + k)
        for k in ("SIGNER_1", "SIGNER_2", "SIGNER_3"):
            args[k] = p[k]
        for role, k in (("vault", "vault"), ("pauseY", "pauseY"), ("relayY", "relayY"), ("pool", "pool"), ("pauseE", "pauseE"), ("relayE", "relayE")):
            args[k] = self.box_bytes(ROLE_CHAIN[role], self.ref("$boxes." + role), sid)
        args.update(self.floor_args(s))
        code, out, err = self.child("builder", ["pair-check"] + ["%s=%s" % kv for kv in args.items()])
        if code != 0:
            raise Stop("%s: pair-check %s" % (sid, self.child_words(code, err)))
        self.st(sid)["status"] = "DONE"
        self.save()
        self.log("%s: pair-check: all hold" % sid)
        return "DONE"

    # ---------- the subcommands
    def run_step(self, s, dry=False):
        t = self.st(s["id"])
        if t["status"] == "SETTLED" and s["action"] in TX_ACTIONS and not t.get("booked"):
            return self.after(s, "SETTLED")
        if t["status"] in ("SETTLED", "REFUSED-OK", "DONE"):
            return t["status"]
        if t["status"] in ("SUPERSEDED", "EXPIRED"):
            raise Stop("%s is %s; the runbook cannot go on past it" % (s["id"], t["status"]))
        if s["chain"] == "ergo" and sha256_file(self.runbook_path) != self.state.get("runbookSha256", self.runbook_sha):
            raise Stop("ergo: the runbook changed since the run began; nothing more on the Ergo chain")
        a = s["action"]
        self.log("step %s (%s on %s, expect %s)%s" % (s["id"], a, s["chain"], s["expect"], " DRY" if dry else ""))
        if a in TX_ACTIONS:
            return self.tx_step(s, dry)
        if dry:
            raise Usage("dry is for a transaction step")
        return {"relay-feed": self.relay_feed, "fetch-proof": self.fetch_proof, "wait-depth": self.wait_depth, "pair-check": self.pair_check}[a](s)

    def run(self, upto):
        self.step(upto)
        if self.state.get("runbookSha256") != self.runbook_sha:
            self.log("NOTE: the runbook's sha256 changed since the run began (was %s, is %s)" % (self.state.get("runbookSha256"), self.runbook_sha))
        for s in self.runbook:
            self.run_step(s)
            if s["id"] == upto:
                break
        self.log("run: done up to %s" % upto)

    def status(self):
        print("run %s" % self.state.get("runId"))
        for s in self.runbook:
            t = self.state["steps"].get(s["id"], {"status": "NEW"})
            print("%-16s %-5s %-12s %-8s %-11s %s" % (s["id"], s["chain"], s["action"], s["expect"], t["status"], t.get("txId", "")))
            for sub in t.get("subs", []):
                u = self.state["steps"].get(sub, {})
                print("   %-30s %-11s %s" % (sub, u.get("status"), u.get("txId", "")))
        print("payer outflow: yolo %d, ergo %d (ceiling %d)" % (self.state["outflow"]["yolo"], self.state["outflow"]["ergo"], self.cfg["ceiling"]))
        for k in sorted(self.state["ergoRequests"]):
            print("ergo requests %-60s %d" % (k, self.state["ergoRequests"][k]))
        return 0

    def witness_cmd(self, sid):
        """Exit 0 only for SETTLED, REFUSED-OK or DONE."""
        s = self.step(sid)
        t = self.st(sid)
        if s["action"] == "relay-feed":
            subs = t.get("subs", [])
            if not subs:
                print("%s: no update sent (%s)" % (sid, t["status"]))
                return 0 if t["status"] == "DONE" else 2
            last = subs[-1]
            fate = self.witness(s["chain"], sid, last) if self.st(last)["status"] in IN_FLIGHT else self.st(last)["status"]
            if fate == "SETTLED" and not self.st(last).get("booked"):
                self.relay_settled(s["params"]["role"], last)
            print("%s: %s" % (last, fate))
            return 0 if fate == "SETTLED" else 2
        if s["action"] not in TX_ACTIONS:
            print("%s: %s (not a transaction step)" % (sid, t["status"]))
            return 0 if t["status"] == "DONE" else 2
        fate = self.witness(s["chain"], sid, sid) if t["status"] in IN_FLIGHT else t["status"]
        if fate == "SETTLED" and not self.st(sid).get("booked"):
            self.bookkeep(s)
            self.record(sid, s["action"])
        print("%s: %s" % (sid, fate))
        return 0 if fate in ("SETTLED", "REFUSED-OK", "DONE") else 2


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="peg_live.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--runbook")
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("plan")
    sp.add_parser("status")
    d = sp.add_parser("dry")
    d.add_argument("step")
    r = sp.add_parser("run")
    r.add_argument("--upto", required=True)
    w = sp.add_parser("witness")
    w.add_argument("step")
    a = ap.parse_args(argv)
    run_dir = os.path.abspath(a.run_dir)
    lock = None
    if a.cmd in ("dry", "run", "witness"):
        # The lock comes before state.json is read: a second driver never acts on a state another is changing.
        if not os.path.isdir(run_dir):
            print("USAGE: no run directory %s" % run_dir, file=sys.stderr)
            return 1
        lock = open(os.path.join(run_dir, "driver.lock"), "a")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            lock.close()
            print("another driver holds this run directory", file=sys.stderr)
            return 1
    run = None

    def say(line):
        if run is not None:
            run.log(line)
        else:
            print(line, file=sys.stderr)
    try:
        run = Run(run_dir, a.runbook, writable=lock is not None)
        if a.cmd == "plan":
            return run.plan()
        if a.cmd == "status":
            return run.status()
        if a.cmd == "dry":
            run.run_step(run.step(a.step), dry=True)
        elif a.cmd == "run":
            run.run(a.upto)
        elif a.cmd == "witness":
            return run.witness_cmd(a.step)
        return 0
    except Usage as e:
        print("USAGE: %s" % e, file=sys.stderr)
        return 1
    except Wait as e:
        say("WAIT | %s" % e)
        return 3
    except Stop as e:
        say("STOP | %s" % e)
        return 2
    except Exception as e:
        say("CRASH | %s" % type(e).__name__)
        return 4
    finally:
        if run is not None:
            run.secrets.clear()
        if lock is not None:
            fcntl.flock(lock, fcntl.LOCK_UN)
            lock.close()


if __name__ == "__main__":
    sys.exit(main())
