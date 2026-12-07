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
  leave <step>         no network: a send-held step is given up (LEFT); its held bytes are never posted again and its
                       alt node is never asked anything again. Only for a send-held step that is not DONE whose held
                       lock a later reorg-settle names live with ifHeld "again".
  amend --from <file>  no network: the runbook grows by steps appended to it. <file> is the runbook the run began with
                       (its sha256 is state.json's runbookSha256); the new runbook starts with its steps unchanged, in
                       order, every one of them finished; approved.json carries this runId and the new runbook's
                       sha256. The old sha256 is kept in runbookHistory, the new one becomes runbookSha256.
dry, run, witness, leave and amend hold <run-dir>/driver.lock for the whole run, taken before state.json is read; plan
and status take no lock and never write the state.

The Ergo chain is gated request by request: without <run-dir>/approved.json no request of any kind reaches the Ergo
node. Every Ergo request goes through gate(): approved.json is read and checked (runId, the sha256 of the runbook, of
config.json and of both jars, the payer, the ceiling), then the step id, the route and its count; the count is saved
and appended to <run-dir>/ledger-ergo.log before the request is made. A refuse-expected step goes to the check route
only, never the send route. ledger-ergo.log also holds every Ergo outflow (each line with its transaction id, counted
once); it is append-only, and at start-up the counts and the outflow are the larger of the ledger's and the state's. A
run directory whose state.json is gone while tx/, record.txt or a request log is there is never started afresh.

Fates come only from the chain. A sent transaction is SETTLED when its first input is spent by it with enough
confirmations; SUPERSEDED when another transaction spent that input and has enough confirmations; EXPIRED when the tip
has reached its freshnessBound plus the confirmations (freshnessBound: the spec's height plus the spent contract's
freshness; none, for a transaction that spends no contract) while its first input is unspent and it is not in the
mempool. freshnessBound is an upper bound: past it a transaction can never land, but it may stop landing earlier. A
Vault release or a Pool claim built before the end of a cap window is refused for good from the height the next window
opens, which the builder's acceptedThroughHeight shows. The driver waits to the upper bound on purpose: it keeps the
step SENT and rebroadcasts, refusals logged, rather than trust a simulated refusal. acceptedThroughHeight (only as far
as the builder looked, 20 blocks by default) decides whether to send or rebuild, never a fate. A refused rebroadcast
is logged and counted; it never decides anything. HELD is a signed lock kept unsent;
ROLLED-BACK is a step reorg-settle found spent away on the final chain; DROPPED is a held lock whose bytes are never
sent (never posted, or lost to the dead step); LEFT is a send-held step given up. All four are passed over by run,
as SETTLED is. A step rebuilt by reorg-settle keeps its earlier attempts: its first input spent by one of them is
SETTLED by that one, not SUPERSEDED, even once the step is EXPIRED (which it is only past the freshnessBound of every
attempt, plus the confirmations). For such a step, and in every fate reorg-settle reads, a spend counts only when the spending
transaction's block is the node's block at that height (GET /blocks/at): a node's index can still show a spend of the
branch that lost.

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
For a planned reorganisation of the YOLO chain (a second YOLO node cut off, two branches, then a rejoin):
  save-headers   from to (a height, or "tip" with [max], default 100) as      expect checked: the node's best-chain
                 headers from..to, each the child of the one before and the first the child of the header at from - 1,
                 kept in the state under the name (a name saved again with other headers stops the run)
  relay-feed     role maxUpdates saved (a save-headers name) [first count expectTip (moves|stays) batch take add
                 confirmLocked]: exactly that slice of the saved headers, in order, from the state, never from the
                 node; the first header's parent must be recorded by the relay. No fork check against the source node.
                 expectTip is checked from the driver's own records before anything is sent, against the builder's
                 note on each update, and again once the last update settled.
  lock           [hold: true]: built, signed, checked on the main node and kept in tx/; status HELD, never sent by the
                 run. Its payer boxes are reserved; the Vault box is not advanced (the next lock spends the same box).
                 A snapshot of the YOLO side (the Vault box and records) is kept with it.
  send-held      step (a held lock) node (a name in chains.yolo.altNodes) [requirePeers requireMining]      expect mined,
                 yolo: the held bytes are posted to that node and witnessed there; DONE once settled there. Boxes,
                 records and books stay. requirePeers / requireMining: the alt node's /info, read just before every
                 post of the held bytes (the first, and every rebroadcast), must show exactly that peersCount and
                 isMining true, or nothing is posted. A DROPPED step is never sent. A send-held of a lock that a later
                 reorg-settle names live with ifHeld "again" must carry both, and come before that reorg-settle; once
                 the alt node's next block is past the held lock's acceptedThroughHeight it is LEFT (and the run goes
                 on) instead of stopping.
  reorg-settle   [live dead again forkAfter rebuildMargin rebuildFeeFactor ifHeld]      expect checked, yolo, after the
                 rejoin: live (held locks, posted through send-held) must be in the main node's chain; dead (at most
                 one settled lock or release) must be spent away by another transaction and out of the main node's
                 pool (ROLLED-BACK); again (other settled steps, a lock or release that is not held among them, or
                 relay-feed updates <step>.<n>) must be settled again: the same bytes posted again while missing, or,
                 once the tip is within rebuildMargin (default 10) blocks of the old transaction's acceptedThroughHeight
                 and its first input is unspent, the step is un-booked and left NEW for run to build afresh at the old
                 fee times rebuildFeeFactor (2 to 10, default 2); the old txid and signed bytes are kept as an earlier
                 attempt (its payer boxes reserved until the step settles or the tip is past its freshnessBound (the
                 spec's height plus the contract's freshness)), and whichever lands settles the step, booked once with
                 that one's amounts and fee. forkAfter: the height of the last block common to both branches (needed
                 when live is empty): every yolo step that settled above it (above the hold, without forkAfter) must be
                 named. ifHeld "again": live steps never posted become DROPPED (their payer boxes reserved until the tip
                 is past its freshnessBound (the spec's height plus the contract's freshness)) and the dead step is
                 taken as an again step; live steps posted are decided by who spent the held lock's first input on the
                 main node: the held lock (as without ifHeld), the dead step or one of its attempts (the held lock is
                 DROPPED, lost to it, its payer boxes freed, and the dead step taken as an again step), or nobody yet
                 (the dead step is taken by the again rules meanwhile, and no decision). Nothing else changes until
                 every fate is known; then the Vault side becomes the live lock's snapshot plus the live locks, in one
                 save.
  claim, release with expect refused and [offChain: true [requireBuried: true]]: the proven header must be recorded by
                 the relay off its best chain, the builder's spec must say so; requireBuried first waits (exit 3) until
                 the relay's tip work over the header's own is DEPTH times max(its difficulty, minDiff).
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
Any chain may also hold "minGapSeconds": the least time between the starts of two requests to its node (and, apart, to
each of its alt nodes); each process also waits one gap before its first request to each node, so two processes in a
row keep it too. Absent, requests are not paced.
chains.yolo may also hold "altNodes": {"<name>": "http://127.0.0.1:<port>", ...}: other YOLO nodes that send-held posts
to. Each is checked for the yolo genesis id before its first use and takes only the driver's routes; every request to
it passes the approval like an Ergo request, counted under "<name> <METHOD> <route>".
approved.json (written by hand after reading the plan):
{"runId": "<state.json's runId>", "runbookSha256": "...", "configSha256": "<sha256 of config.json>",
 "builderJarSha256": "...", "signerJarSha256": "...", "steps": ["<step id>", ...],
 "routes": {"GET /info": <most requests>, ..., "<alt name> GET /info": <most requests>, ...},
 "ceiling": <config's ceiling>, "payerAddress": "<config's ergo payer>"}"""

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
ACTIONS = TX_ACTIONS + ["relay-feed", "fetch-proof", "wait-depth", "pair-check", "save-headers", "send-held", "reorg-settle"]
NO_PAYER = ("fetch-proof", "wait-depth", "pair-check", "save-headers", "send-held", "reorg-settle")
PASSED = ("SETTLED", "REFUSED-OK", "DONE", "HELD", "ROLLED-BACK", "DROPPED", "LEFT")
OFF_BEST = "the header is not on the relay's best chain"
REFUSABLE = ["lock", "return", "claim", "release", "pause-set", "pause-refresh"]
IN_FLIGHT = ("SENDING", "SENT")
FATES = ("SETTLED", "SUPERSEDED", "EXPIRED")
LEFT_TO_REORG = "LEFT-TO-REORG"     # a dead step put back for a rebuild whose held lock landed: its reorg-settle decides it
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


def relay_tip_ids(bs, txid):
    """The header ids a relay box's R7 (Coll[Byte], the tip's id; at the start, the start header's) can be, read from
    the end of output 0's bytes: R7 (0e 20, 32 bytes), R8 (a BigInt: 06, its length, its bytes), the transaction id
    and the index 0. Empty when the bytes do not end so."""
    if len(bs) < 34 + 3 + 33 or bs[-1] != 0 or bs[-33:-1] != bytes.fromhex(txid):
        return []
    end, out = len(bs) - 33, []
    for n in range(1, 34):
        i = end - n - 2
        if i >= 34 and bs[i] == 0x06 and bs[i + 1] == n and bs[i - 34:i - 32] == b"\x0e\x20":
            out.append(bs[i - 32:i].hex())
    return out


def write_atomic(path, text, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        data = memoryview(text.encode())
        while data:
            data = data[os.write(fd, data):]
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
        self.last_start = {}      # node key -> the monotonic time the last request to that node started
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
            g = cc.get("minGapSeconds")
            if g is not None and (type(g) not in (int, float) or not g >= 0 or g == float("inf")):
                raise Usage("config.json: chains.%s.minGapSeconds is a number of seconds, 0 or more" % ch)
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
        alts = c["chains"]["yolo"].get("altNodes")
        if alts is not None:
            if not isinstance(alts, dict):
                raise Usage("config.json: chains.yolo.altNodes is an object of name to node address")
            urls = {c["chains"][ch]["node"].rstrip("/") for ch in ("yolo", "ergo")}
            for n, u in alts.items():
                if not re.fullmatch(r"[A-Za-z0-9_-]{1,30}", n) or n in ("yolo", "ergo", "GET", "POST"):
                    raise Usage("config.json: altNodes name %r is not a plain name (letters, digits, '_' and '-'; not yolo, ergo, GET or POST)" % (n,))
                if not isinstance(u, str) or not re.match(r"https?://", u):
                    raise Usage("config.json: altNodes.%s is not an http(s) address" % n)
                if u.rstrip("/") in urls:
                    raise Usage("config.json: altNodes.%s is the same URL as another node" % n)
                urls.add(u.rstrip("/"))

    def conf(self, k, d):
        return self.cfg.get(k, d)

    def alt_nodes(self):
        return self.cfg["chains"]["yolo"].get("altNodes") or {}

    def check_runbook(self):
        if not isinstance(self.runbook, list) or not self.runbook:
            raise Usage("runbook: a JSON list of steps")
        seen = set()
        earlier = {}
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
            want_expect = ("mined", "refused") if s["action"] in TX_ACTIONS else ("mined",) if s["action"] in ("relay-feed", "send-held") else ("checked",)
            if s["expect"] not in want_expect:
                raise Usage("runbook %s: %s expects %s" % (s["id"], s["action"], " or ".join(want_expect)))
            p = s.get("params", {})
            want = {"start-vault": "yolo", "start-pool": "ergo", "lock": "yolo", "release": "yolo", "return": "ergo", "claim": "ergo",
                    "send-held": "yolo", "reorg-settle": "yolo"}
            if s["action"] in want and s["chain"] != want[s["action"]]:
                raise Usage("runbook %s: %s is on %s" % (s["id"], s["action"], want[s["action"]]))
            role = p.get("role")
            if s["action"] in ("start-pause", "start-relay", "pause-set", "pause-refresh", "relay-feed", "wait-depth"):
                if role not in ROLE_CHAIN or ROLE_CHAIN[role] != s["chain"]:
                    raise Usage("runbook %s: role %r does not live on %s" % (s["id"], role, s["chain"]))
            self.check_reorg_params(s, p, earlier)
            earlier[s["id"]] = s
        self.check_held_sends()

    def later_if_held(self, held, after):
        """The reorg-settle steps after runbook position 'after' that name the held lock live with ifHeld "again"."""
        return [r for r in self.runbook[after + 1:] if r["action"] == "reorg-settle" and r.get("params", {}).get("ifHeld") == "again"
                and held in r.get("params", {}).get("live", [])]

    def check_held_sends(self):
        """A held lock that a reorg-settle names live with ifHeld "again": each of its send-held steps carries
        requirePeers and requireMining and comes before that reorg-settle."""
        pos = {s["id"]: i for i, s in enumerate(self.runbook)}
        for r in self.runbook:
            p = r.get("params", {})
            if r["action"] != "reorg-settle" or p.get("ifHeld") != "again":
                continue
            for x in p.get("live", []):
                for sh in self.runbook:
                    sp = sh.get("params", {})
                    if sh["action"] != "send-held" or sp.get("step") != x:
                        continue
                    if "requirePeers" not in sp or "requireMining" not in sp:
                        raise Usage("runbook %s: send-held of %s, which %s names live with ifHeld \"again\", needs requirePeers and requireMining" % (sh["id"], x, r["id"]))
                    if pos[sh["id"]] > pos[r["id"]]:
                        raise Usage("runbook %s: send-held of %s comes after %s, which names it live with ifHeld \"again\"" % (sh["id"], x, r["id"]))

    def check_reorg_params(self, s, p, earlier):
        """The parameters of the steps for a planned reorganisation (and of hold and offChain); nothing else is
        looked at here, so a runbook without them is checked exactly as before."""
        sid, a, ch = s["id"], s["action"], s["chain"]

        def bad(msg):
            raise Usage("runbook %s: %s" % (sid, msg))

        def whole(x, lo):
            return type(x) is int and x >= lo

        def digits(x, lo):
            return (type(x) is int or (isinstance(x, str) and x.isdigit())) and int(x) >= lo
        if "hold" in p and (a != "lock" or p["hold"] is not True or s["expect"] != "mined"):
            bad("hold is true, on a lock that expects mined")
        if "offChain" in p or "requireBuried" in p:
            if a not in ("claim", "release") or s["expect"] != "refused" or p.get("offChain") is not True:
                bad("offChain is true, on a claim or release that expects refused (requireBuried only with it)")
            if "requireBuried" in p and (p["requireBuried"] is not True or not digits(p.get("depth"), 1)):
                bad("requireBuried is true and needs depth, a whole number above 0")
            if "minDiff" in p and not digits(p["minDiff"], 0):
                bad("minDiff is a whole number")
        if a == "save-headers":
            if set(p) - {"from", "to", "as", "max"}:
                bad("save-headers takes from, to, as and max only")
            if not whole(p.get("from"), 2):
                bad("from is a height of 2 or more (the header at from - 1 is read too)")
            if not (p.get("to") == "tip" or (whole(p.get("to"), 2) and p["to"] >= p["from"])):
                bad("to is \"tip\" or a height at or above from")
            if "max" in p and not whole(p["max"], 1):
                bad("max is a whole number above 0")
            if not isinstance(p.get("as"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", p["as"]):
                bad("as is a plain name (letters, digits, '_' and '-')")
        if a == "relay-feed" and "saved" in p:
            if any(k in p for k in ("proof", "height", "depth", "plus")):
                bad("a feed of saved headers takes no other target (proof, height, depth, plus)")
            src = [e for e in earlier.values() if e["action"] == "save-headers" and e.get("params", {}).get("as") == p["saved"]]
            if not src:
                bad("saved %r is not the name of an earlier save-headers step" % (p["saved"],))
            if any(e["chain"] != OTHER[ch] for e in src):
                bad("saved %s holds %s headers; a relay on %s records %s headers" % (p["saved"], src[0]["chain"], ch, OTHER[ch]))
            if "first" in p and not whole(p["first"], 0):
                bad("first is a whole number")
            if "count" in p and not whole(p["count"], 1):
                bad("count is a whole number above 0")
            if "expectTip" in p and p["expectTip"] not in ("moves", "stays"):
                bad("expectTip is moves or stays")
            if not whole(p.get("maxUpdates"), 1):
                bad("a feed of saved headers needs maxUpdates, a whole number above 0")
        if a == "send-held":
            if not {"step", "node"} <= set(p) or set(p) - {"step", "node", "requirePeers", "requireMining"}:
                bad("send-held takes step and node, and requirePeers and requireMining")
            if "requirePeers" in p and not whole(p["requirePeers"], 0):
                bad("requirePeers is a whole number")
            if "requireMining" in p and p["requireMining"] is not True:
                bad("requireMining is true, or absent")
            e = earlier.get(p["step"])
            if not e or e["action"] != "lock" or e.get("params", {}).get("hold") is not True:
                bad("step %r is not an earlier lock with hold true" % (p["step"],))
            if p["node"] not in self.alt_nodes():
                bad("node %r is not in config's chains.yolo.altNodes" % (p["node"],))
        if a == "reorg-settle":
            if set(p) - {"live", "dead", "again", "forkAfter", "rebuildMargin", "rebuildFeeFactor", "ifHeld"}:
                bad("reorg-settle takes live, dead, again, forkAfter, rebuildMargin, rebuildFeeFactor and ifHeld only")
            if "rebuildMargin" in p and not whole(p["rebuildMargin"], 0):
                bad("rebuildMargin is a whole number of blocks")
            if "rebuildFeeFactor" in p and not (whole(p["rebuildFeeFactor"], 2) and p["rebuildFeeFactor"] <= 10):
                bad("rebuildFeeFactor is a whole number from 2 to 10")
            if "forkAfter" in p and not whole(p["forkAfter"], 0):
                bad("forkAfter is a whole number: the height of the last block common to both branches")
            if not p.get("live") and "forkAfter" not in p:
                bad("forkAfter is needed when live is empty: the height of the last block common to both branches")
            if "ifHeld" in p and p["ifHeld"] != "again":
                bad("ifHeld is \"again\", or absent")
            ids = []
            for k in ("live", "dead", "again"):
                v = p.get(k, [])
                if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                    bad("%s is a list of step ids" % k)
                ids += v
            if not ids:
                bad("reorg-settle names at least one step")
            if len(set(ids)) != len(ids):
                bad("a step is named twice")
            if len(p.get("dead", [])) > 1:
                bad("dead names at most one step")
            if p.get("dead") and not p.get("live"):
                bad("dead steps need a live step: the Vault side is put right from the live lock's snapshot")
            for x in p.get("live", []):
                e = earlier.get(x)
                if not e or e["action"] != "lock" or e.get("params", {}).get("hold") is not True:
                    bad("live %r is not an earlier lock with hold true" % x)
            for x in p.get("dead", []):
                e = earlier.get(x)
                if not e or e["chain"] != "yolo" or e["action"] not in ("lock", "release") or e["expect"] != "mined" or e.get("params", {}).get("hold"):
                    bad("dead %r is not an earlier yolo lock or release that expects mined (and is not held)" % x)
            for x in p.get("again", []):
                feed, dot, n = x.partition(".")
                e = earlier.get(feed)
                if dot:
                    ok = bool(e) and e["chain"] == "yolo" and e["action"] == "relay-feed" and n.isdigit()
                else:
                    ok = bool(e) and e["chain"] == "yolo" and e["action"] in TX_ACTIONS and e["expect"] == "mined" and e.get("params", {}).get("hold") is not True
                if not ok:
                    bad("again %r is not an earlier yolo transaction step that expects mined (a held lock is not one) or an update <relay-feed>.<n> of one" % x)
                if not dot and p.get("live") and e["action"] in ("lock", "release"):
                    bad("again %r is a lock or release, and live is not empty: the Vault side is then put right from the live lock's "
                        "snapshot and the dead step only, so a lock or release since the hold goes in dead, not again" % x)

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
            data = memoryview(line.encode())
            while data:
                data = data[os.write(fd, data):]
            os.fsync(fd)
        finally:
            os.close(fd)

    def ledger_read(self):
        """OUT and CREDIT lines carry the transaction id last: one (kind, step, id) counts once, at its largest amount
        (a line written again after a crash). A line with no id (an older ledger) counts each time, as it always did."""
        routes, outflow, once = {}, 0, {}
        path = os.path.join(self.dir, LEDGER)
        if not os.path.exists(path):
            return routes, outflow
        with open(path) as f:
            for ln in f:
                x = ln.rstrip("\n").split(" | ")
                if len(x) >= 3 and x[1] == "REQ":
                    routes[x[2]] = routes.get(x[2], 0) + 1
                elif len(x) >= 5 and x[1] in ("OUT", "CREDIT") and is_hex64(x[4]):
                    k = (x[1], x[2], x[4])
                    once[k] = max(once.get(k, int(x[3])), int(x[3]))
                elif len(x) >= 4 and x[1] in ("OUT", "CREDIT"):
                    outflow += int(x[3])
        return routes, outflow + sum(once.values())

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
        alts = self.alt_nodes()
        for k, v in a["routes"].items():
            m, _, t = k.partition(" ")
            known = any(r[0] == m and r[1] == t for r in ROUTES)
            if not known and m in alts:
                m2, _, t2 = t.partition(" ")
                known = any(r[0] == m2 and r[1] == t2 for r in ROUTES)
            if not known or type(v) is not int or v < 0:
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

    def gate(self, method, tmpl, sid, prefix=""):
        """prefix: "<alt name> " for a request to an alt YOLO node, counted under that prefix; "" for the Ergo node."""
        who = "ergo" if not prefix else "yolo alt node " + prefix.strip()
        if prefix and not os.path.exists(os.path.join(self.dir, "approved.json")):
            raise Stop("%s: no approved.json in the run directory: no request of any kind is made to an alt node" % who)
        a = self.load_approval()
        if sid not in a["steps"]:
            raise Stop("%s: step %s is not approved" % (who, sid))
        key = prefix + method + " " + tmpl
        if key not in a["routes"]:
            raise Stop("%s: route %s is not approved" % (who, key))
        used = self.state["ergoRequests"].get(key, 0)
        if used + 1 > a["routes"][key]:
            raise Stop("%s: route %s would be request %d, above its approved maximum %d" % (who, key, used + 1, a["routes"][key]))
        self.ledger_add("REQ", key, sid)
        self.state["ergoRequests"][key] = used + 1
        self.save()   # counted before it is made

    def gate_peek(self, keys, sid, prefix=""):
        """Without counting anything: would one more request on each of these routes pass the gate? (A route listed n
        times: n more requests.)"""
        who = "ergo" if not prefix else "yolo alt node " + prefix.strip()
        a = self.load_approval()
        if sid not in a["steps"]:
            raise Stop("%s: step %s is not approved" % (who, sid))
        short = [prefix + k for k in sorted(set(keys), key=keys.index)
                 if self.state["ergoRequests"].get(prefix + k, 0) + keys.count(k) > a["routes"].get(prefix + k, 0)]
        if short:
            raise Stop("%s: %s: no approved request left on %s; not sent" % (who, sid, ", ".join(short)))

    # ---------- nodes
    def identify(self, chain, sid, node=None):
        """Once per process, before the first request on a chain (or alt node): is this node on the configured chain?"""
        nk, label = self.node_key(chain, node)
        self.identifying.add(nk)
        try:
            _, j = self.request(chain, "GET", "/info", sid=sid, node=node)
        finally:
            self.identifying.discard(nk)
        if j.get("genesisBlockId") != self.cfg["chains"][chain]["genesisId"]:
            raise Stop("%s node: its genesis block is %s, not config's %s: the wrong chain" % (label, j.get("genesisBlockId"), self.cfg["chains"][chain]["genesisId"]))
        if chain in self.start_chains:
            bv = (j.get("parameters") or {}).get("blockVersion") if isinstance(j.get("parameters"), dict) else None
            if type(bv) is not int or bv < 4:
                raise Stop("%s node: blockVersion %r; the runbook starts contracts on %s, which need block version 4 or above" % (label, bv, chain))
        self.identified.add(nk)

    def node_key(self, chain, node):
        """(the key a node is identified under, the name it goes by in messages)."""
        if node is None:
            return chain, chain
        if chain != "yolo" or node not in self.alt_nodes():
            raise Stop("internal: %r is not an alt node of the yolo chain" % (node,))
        return "alt " + node, "yolo alt %s" % node

    def request(self, chain, method, path, body=None, sid=None, allow=(200,), node=None):
        """node: None for the chain's own node, or the name of an alt YOLO node (gated and counted under that name)."""
        tmpl = match_route(method, path)
        nk, label = self.node_key(chain, node)
        if nk not in self.identified and nk not in self.identifying:
            self.identify(chain, sid, node)
        if chain == "ergo":
            self.gate(method, tmpl, sid)
        elif node is not None:
            self.gate(method, tmpl, sid, prefix=node + " ")
        lp = "" if node is None else "@%s " % node
        chain_log, chain = chain, label    # from here on, chain names the node in every message
        url = (self.cfg["chains"][chain_log]["node"] if node is None else self.alt_nodes()[node]).rstrip("/") + path
        data = None
        hdr = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            hdr["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=hdr, method=method)
        self.pace(chain_log, nk)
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
            self.log("%s%s %s %s -> no answer (%s)" % (lp, method, tmpl, sid, type(e).__name__), "requests-%s.log" % chain_log)
            raise Stop("%s node: no usable answer to %s %s (%s)" % (chain, method, tmpl, type(e).__name__))
        self.log("%s%s %s %s -> %d" % (lp, method, path.split("?")[0], sid, status), "requests-%s.log" % chain_log)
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

    def clock(self):
        return time.monotonic()

    def nap(self, seconds):
        time.sleep(seconds)

    def pace(self, chain, nk):
        """chains.<chain>.minGapSeconds: at least that long between the starts of two requests to one node (the chain's
        own node, and each of its alt nodes on its own). The first request to a node in this process waits one gap too:
        a process just before may have asked it a moment ago. Absent: no pacing. (The tests replace clock and nap.)"""
        gap = self.cfg["chains"][chain].get("minGapSeconds")
        if not gap:
            return
        now = self.clock()
        last = self.last_start.get(nk)
        if last is None:
            self.nap(gap)
            now = self.clock()
        elif now - last < gap:
            self.nap(gap - (now - last))
            now = self.clock()
        self.last_start[nk] = now

    def tip(self, chain, sid, node=None):
        _, j = self.request(chain, "GET", "/info", sid=sid, node=node)
        if not is_hex64(j.get("bestFullHeaderId")):
            raise Stop("%s node: /info has no bestFullHeaderId" % self.node_key(chain, node)[1])
        return j["fullHeight"], j["bestFullHeaderId"]

    def best_block(self, chain, sid, tj, node=None):
        """Is the block a transaction lookup names (tj: blockId, inclusionHeight) the node's block at that height?"""
        bid = tj.get("blockId")
        _, ids = self.request(chain, "GET", "/blocks/at/%d" % tj["inclusionHeight"], sid=sid, node=node)
        return is_hex64(bid) and bool(ids) and ids[0] == bid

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

    def fee_of(self, chain, sid):
        """The fee of a step's (or relay update's) current attempt: the config's, or for an attempt rebuilt by
        reorg-settle, the earlier attempt's fee times rebuildFeeFactor (kept in the step as rebuildFee)."""
        f = self.state.get("steps", {}).get(sid, {}).get("rebuildFee")
        return int(f) if f else int(self.cfg["chains"][chain]["fee"])

    def minted_on(self, chain):
        """The tokens this run minted on a chain: {id: amount}."""
        return {t["id"]: int(t["amount"]) for t in self.state["tokens"].values() if isinstance(t, dict) and t.get("chain") == chain}

    # ---------- planning: what each step should cost the payer, and the requests it makes
    def planned(self, s):
        """(locked by the payer into contracts, fee, returned to the payer, payer net outflow) of one step, worst case."""
        p = s.get("params", {})
        fee = self.fee_of(s["chain"], s["id"])
        a = s["action"]
        if s["expect"] == "refused" or a in NO_PAYER:
            return 0, 0, 0, 0
        if a == "relay-feed":
            n = int(p["maxUpdates"])
            add, take = int(p.get("add", 0)), int(p.get("take", 0))
            # an update rebuilt by reorg-settle pays its own (higher) fee
            more = sum(self.fee_of(s["chain"], x) - fee for x in self.state.get("steps", {}).get(s["id"], {}).get("subs", []))
            return n * add, n * fee + more, n * take, n * (fee + add - take) + more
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
        # a step a reorg-settle may put back for a rebuild (named again or dead, or an update of the feed)
        rebuilt = any(s["id"] in [x.partition(".")[0] for x in r.get("params", {}).get("again", []) + r.get("params", {}).get("dead", [])]
                      for r in self.runbook if r["action"] == "reorg-settle")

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
                if rebuilt:
                    # an earlier attempt looked for first (its spender, its block, the tip), and the spender's block on
                    # the node's best chain in every poll of the witness
                    for k, m in (("GET /blockchain/box/byId/{id}", 1), ("GET /blockchain/transaction/byId/{id}", 1), ("GET /info", 1),
                                 ("GET /blocks/at/{height}", 1 + rounds)):
                        add(c, k, m)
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
            tx(ch, 1, 2, not refused and not p.get("hold"))     # a held lock: built, signed and checked, never sent
        elif a in ("claim", "release"):
            tx(ch, 1, 2, not refused)
        elif a in ("pause-set", "pause-refresh"):
            tx(ch, 1, 0, not refused)
        elif a == "relay-feed" and "saved" in p:
            n = int(p["maxUpdates"])                                  # no request to the source node at all
            add(ch, "GET /info", n)
            add(ch, "GET /utxo/byIdBinary/{id}", n)
            for _ in range(n):
                tx(ch, 1, 0)
        elif a == "save-headers":
            frm = int(p["from"])
            to = int(p["to"]) if p["to"] != "tip" else frm + int(p.get("max", 100)) - 1
            add(ch, "GET /info", 1)
            add(ch, "GET /blocks/at/{height}", to - frm + 2)          # from - 1 to to
            add(ch, "GET /blocks/{id}/header", to - frm + 2)
        elif a == "send-held":
            pre = p["node"] + " "
            add("alt", pre + "GET /info", 2)                          # the chain check and the tip before the post
            add("alt", pre + "POST /transactions/check", 1)
            if "requirePeers" in p or "requireMining" in p:
                add("alt", pre + "GET /info", 1 + rounds)             # the guards, read just before the post and before each rebroadcast
            add("alt", pre + "POST /transactions", 1)
            for k in WITNESS_ROUTES:
                add("alt", pre + k, rounds)
        elif a == "reorg-settle":
            n = sum(len(p.get(k, [])) for k in ("live", "dead", "again"))
            add(ch, "GET /info", 1 + 2 * n)                           # the tip; up to two per named step
            add(ch, "GET /blockchain/box/byId/{id}", n)
            add(ch, "GET /blockchain/transaction/byId/{id}", n)
            add(ch, "GET /blocks/at/{height}", n)                     # the spender's block, on the node's best chain
            add(ch, "GET /transactions/unconfirmed/byTransactionId/{id}", n)
            add(ch, "GET /utxo/byId/{id}", n)
            add(ch, "POST /transactions", n)
            add(ch, "GET /utxo/byIdBinary/{id}", 1)                   # the live lock's Vault box
            if p.get("ifHeld") == "again" and p.get("live"):
                # who spent the held lock's first input, read first; then the dead step taken by the again rules
                for k, m in (("GET /blockchain/box/byId/{id}", 1), ("GET /blockchain/transaction/byId/{id}", 1), ("GET /blocks/at/{height}", 1),
                             ("GET /info", 2), ("GET /utxo/byId/{id}", 1), ("POST /transactions", 1)):
                    add(ch, k, m)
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
                    m2 = reqs.setdefault(c, {})
                    m2[k] = m2.get(k, 0) + n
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
        if reqs.get("alt"):
            print("requests to the yolo alt nodes (upper bound; approved.json routes under these keys):")
            for k in sorted(reqs["alt"]):
                print("  %-60s %d" % (k, reqs["alt"][k]))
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
                "fee=%d" % self.fee_of(chain, sid), "tip=%d" % tip, "payerTree=" + self.trees[chain], "prefix=%d" % c["prefix"], "fundTokens=" + ",".join(fund)]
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
            if outs[-2]["value"] != self.fee_of(chain, sid):
                raise Stop("%s: the fee output is not the configured fee" % sid)
            if tx["id"] != signed["txId"] or tx["inputs"][0]["boxId"] != signed["firstInput"]:
                raise Stop("%s: the signer's transaction id or first input does not match its transaction" % sid)
            if not is_hex64(signed["txId"]) or not is_hex64(signed["firstInput"]):
                raise Stop("%s: the signer's transaction id or first input is not 64 hex" % sid)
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
            if not labels:
                raise Stop("the spec spends a contract input and names none in its interpreter block; not sent")
            for l in labels:
                if l not in FRESHNESS:
                    raise Stop("the spec spends a contract input labelled %r, which has no known freshness; not sent" % (l,))
            fresh = int(sj["height"]) + max(FRESHNESS[l] for l in labels)
        return through, fresh

    def check_out0_height(self, sid, signed, spec):
        """The freshnessBound is computed from the spec's height: it holds only if output 0 carries that height."""
        with open(spec) as f:
            h = int(json.load(f)["height"])
        got = ((signed.get("tx") or {}).get("outputs") or [{}])[0].get("creationHeight")
        if got != h:
            raise Stop("%s: output 0's creation height %s is not the spec's height %d; not sent" % (sid, got, h))

    @staticmethod
    def land_bound(t):
        """An upper bound on the height at which a node could still accept t's transaction: its freshnessBound. Every
        path of every peg contract needs the successor's creation height (the spec's height) within FRESHNESS of
        HEIGHT, so past it the transaction can never land. It may stop landing earlier: a Vault release or a Pool claim
        built before the end of a cap window is refused for good from the height the next window opens, which the
        builder's acceptedThroughHeight shows. The driver waits to the upper bound on purpose (the step stays SENT and
        is rebroadcast, refusals logged) rather than trust a simulated refusal. None (a transaction of payer boxes
        only): it never expires by height. acceptedThroughHeight is only as far as the builder looked (its span,
        default 20 blocks): it may decide whether to send or rebuild, never that a transaction can no longer land."""
        return t.get("freshnessBound")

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
        fee = self.fee_of(chain, sub)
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
        if fresh is not None:
            self.check_out0_height(sub, signed, spec)
        os.makedirs(os.path.join(self.dir, "tx"), exist_ok=True)
        path = os.path.join(self.dir, "tx", sub + ".json")
        write_atomic(path, json.dumps(signed))
        t = self.st(sub)
        t.update({"status": "SENDING", "txId": signed["txId"], "firstInput": signed["firstInput"], "txFile": path, "outflow": out,
                  "chain": chain, "parent": sid, "size": signed["ledger"]["sizeBytes"], "cost": signed["ledger"]["cost"], "fee": fee,
                  "outputIds": signed["outputIds"], "acceptedThroughHeight": through, "freshnessBound": fresh, "booked": False, "refusals": 0})
        if chain == "ergo":
            self.ledger_add("OUT", sub, add, signed["txId"])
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

    def witness(self, chain, sid, sub, node=None):
        """The fate of a sent transaction, read from the chain: who spent its first input box, and how deep. node: an
        alt YOLO node to read it from instead (send-held)."""
        t = self.st(sub)
        # A rebuilt step marked EXPIRED is looked at again: one of its earlier attempts may still land.
        if t.get("status") in FATES and not (t["status"] == "EXPIRED" and t.get("attempts")):
            return t["status"]
        with open(t["txFile"]) as f:
            signed = json.load(f)
        first, txid = t["firstInput"], t["txId"]
        need = int(self.cfg["chains"][chain]["confirmations"])
        bound = self.land_bound(t)
        if t.get("attempts"):
            # expired only past the last accepted height of every attempt (none when one of them has no bound)
            bounds = [bound] + [self.land_bound(x) for x in t["attempts"]]
            bound = None if any(b is None for b in bounds) else max(int(b) for b in bounds)
        label = self.node_key(chain, node)[1]
        where = "" if node is None else " on the alt node %s" % node
        earlier = {x["txId"]: x for x in t.get("attempts", [])}

        def included(tid):
            _, tj = self.request(chain, "GET", "/blockchain/transaction/byId/" + tid, sid=sid, node=node)
            if type(tj.get("inclusionHeight")) is not int:
                raise Stop("%s node: transaction %s has no whole-number inclusionHeight" % (label, tid))
            return tj

        def on_best(tid, tj):
            """A rebuilt step only: is the block the node names for tid its block at that height? (Its index can still
            show a spend of the branch that lost.)"""
            if not t.get("attempts"):
                return True
            if self.best_block(chain, sid, tj, node):
                return True
            self.log("witness %s%s: %s is shown in block %s at %d, which is not the node's best chain there; no decision, watching"
                     % (sub, where, tid, tj.get("blockId"), tj["inclusionHeight"]))
            return False
        for k in range(self.witness_rounds()):
            if k:
                time.sleep(float(self.conf("pollSeconds", 15)))
            st, b = self.request(chain, "GET", "/blockchain/box/byId/" + first, sid=sid, allow=(200, 404), node=node)
            spent = b.get("spentTransactionId") if st == 200 else None
            if spent is not None and not is_hex64(spent):
                raise Stop("%s node: box %s names a spending transaction that is not 64 hex" % (label, first))
            if spent == txid:
                tj = included(txid)
                if not on_best(txid, tj):
                    continue
                h, _ = self.tip(chain, sid, node=node)
                conf = h - tj["inclusionHeight"] + 1
                if conf >= need:
                    credit = min(int(t.get("outflow", 0)), 0)
                    if credit and chain == "ergo":
                        self.ledger_add("CREDIT", sub, credit, txid)
                    self.state["outflow"][chain] += credit
                    t.update({"status": "SETTLED", "block": tj["inclusionHeight"], "blockId": tj.get("blockId"), "credited": credit})
                    if earlier:
                        t.update({"landed": txid, "notMined": sorted(earlier)})
                    self.save()
                    self.log("SETTLED %s%s: %s in block %s (%d confirmations; first input %s spent by it)" % (sub, where, txid, tj["inclusionHeight"], conf, first))
                    return "SETTLED"
                self.log("witness %s%s: in block %s, %d of %d confirmations" % (sub, where, tj["inclusionHeight"], conf, need))
            elif spent in earlier:
                # A rebuilt step: one of its own earlier attempts landed. It is settled by that one, not superseded.
                tj = included(spent)
                if not on_best(spent, tj):
                    continue
                h, _ = self.tip(chain, sid, node=node)
                conf = h - tj["inclusionHeight"] + 1
                if conf >= need:
                    self.settle_by_attempt(chain, sub, earlier[spent], tj, max(int(t.get("outflow", 0)), 0))
                    return "SETTLED"
                self.log("witness %s%s: first input spent by its earlier attempt %s, %d of %d confirmations; watching" % (sub, where, spent, conf, need))
            elif spent:
                ho = self.held_over(sub) if node is None else None
                if ho and spent == ho[1]:
                    self.log("witness %s: first input %s spent by the held lock %s, not by %s: %s decides it" % (sub, first, spent, txid, ho[0]))
                    return LEFT_TO_REORG
                sst, sj = self.request(chain, "GET", "/blockchain/transaction/byId/" + spent, sid=sid, allow=(200, 404), node=node)
                if sst == 200 and type(sj.get("inclusionHeight")) is int:
                    if not on_best(spent, sj):
                        continue
                    h, _ = self.tip(chain, sid, node=node)
                    conf = h - sj["inclusionHeight"] + 1
                    if conf >= need:
                        t.update({"status": "SUPERSEDED", "by": spent, "byBlock": sj["inclusionHeight"]})
                        self.save()
                        self.log("SUPERSEDED %s%s: its first input %s was spent by %s (block %s, %d confirmations), not by %s" % (sub, where, first, spent, sj["inclusionHeight"], conf, txid))
                        return "SUPERSEDED"
                    self.log("witness %s%s: first input spent by %s, %d of %d confirmations; watching" % (sub, where, spent, conf, need))
                else:
                    self.log("witness %s%s: first input spent by %s, not yet seen in a block; watching" % (sub, where, spent))
            else:
                h, _ = self.tip(chain, sid, node=node)
                pst, _ = self.request(chain, "GET", "/transactions/unconfirmed/byTransactionId/" + txid, sid=sid, allow=(200, 404), node=node)
                if pst == 404:
                    ust, _ = self.request(chain, "GET", "/utxo/byId/" + first, sid=sid, allow=(200, 404), node=node)
                    if ust == 200:
                        if bound is not None and h >= int(bound) + need:
                            t.update({"status": "EXPIRED", "expiredAt": h})
                            self.save()
                            self.log("EXPIRED %s%s: the tip %d is past %s, the first input %s is unspent and %s is not in the mempool" % (sub, where, h, bound, first, txid))
                            return "EXPIRED"
                        self.check_bytes(sub, signed, txid)
                        if node is not None:
                            self.alt_guard(self.step(sid), node)
                        rs, rj = self.request(chain, "POST", "/transactions", body=signed["tx"], sid=sid, allow=(200, 400), node=node)
                        if rs == 200:
                            self.log("witness %s%s: not in the mempool, first input unspent: the same signed transaction rebroadcast" % (sub, where))
                        else:
                            t["refusals"] = int(t.get("refusals", 0)) + 1
                            t["lastRefusal"] = self.scrub(str(rj))[:200]
                            self.save()
                            self.log("witness %s%s: rebroadcast refused (%d so far): %s; the step stays %s, the chain decides" % (sub, where, t["refusals"], t["lastRefusal"], t["status"]))
        self.log("witness %s%s: still pending after %d polls; status stays %s" % (sub, where, self.witness_rounds(), t["status"]))
        return "PENDING"

    # ---------- a step put back for a rebuild (reorg-settle, again at the margin): its earlier attempts
    ATTEMPT_KEYS = ("txId", "txFile", "firstInput", "outputIds", "outflow", "credited", "block", "blockId", "acceptedThroughHeight",
                    "freshnessBound", "size", "cost", "fee", "next", "chain", "parent")

    def settle_by_attempt(self, chain, sub, att, tj, counted):
        """SETTLED by an earlier attempt of the same step: the step takes that attempt's transaction (its outputs, amounts,
        fee and signed bytes), the one sent since is listed as not mined, and the books take the landed one's outflow in
        place of what was counted for the other (counted: the part of the newer attempt's outflow already added)."""
        if chain != "yolo":
            raise Stop("internal: %s: a step is settled by an earlier attempt only on yolo" % sub)
        t = self.st(sub)
        others = [x["txId"] for x in t.get("attempts", []) if x["txId"] != att["txId"]]
        newer = t.get("txId") if t.get("txId") and t["txId"] != att["txId"] and t.get("status") in IN_FLIGHT + ("EXPIRED",) else None
        if newer and newer not in others:
            others.append(newer)
            # The attempt sent since is kept as an earlier attempt too (its bytes under its own name, its payer boxes
            # reserved), as put_back keeps one: after another rollback it may still land and settle the step.
            nat = {k: t[k] for k in self.ATTEMPT_KEYS if k in t}
            with open(t["txFile"]) as fh:
                nsigned = json.load(fh)
            keep = os.path.join(self.dir, "tx", "%s.%s.json" % (sub, newer))
            write_atomic(keep, json.dumps(nsigned))
            nat["txFile"] = keep
            nat["reservedByAttempt"] = [i["boxId"] for i in nsigned["tx"]["inputs"][1:]]
            for b in nat["reservedByAttempt"]:
                if b not in self.state["reserved"]:
                    self.state["reserved"].append(b)
            t["attempts"] = t.get("attempts", []) + [nat]
        out = int(att.get("outflow", 0))
        delta = out - counted
        if delta and chain == "ergo":
            self.ledger_add("CREDIT", sub, delta, att["txId"])
        self.state["outflow"][chain] += delta
        for k in self.ATTEMPT_KEYS:
            if k in att and k not in ("credited", "block", "blockId"):
                t[k] = att[k]
        t.update({"status": "SETTLED", "block": tj["inclusionHeight"], "blockId": tj.get("blockId"), "credited": min(out, 0), "booked": False,
                  "landed": att["txId"], "notMined": sorted(others), "rebuildFee": int(att.get("fee") or self.cfg["chains"][chain]["fee"])})
        self.save()
        self.log("SETTLED %s by its earlier attempt %s in block %s (first input %s spent by it); not mined: %s" % (sub, att["txId"], tj["inclusionHeight"], t["firstInput"], ", ".join(t["notMined"]) or "none"))

    def attempt_landed(self, chain, sid, sub):
        """A step put back for a rebuild, not sent again yet: did one of its earlier attempts land meanwhile? SETTLED
        (by that attempt), PENDING (too few confirmations), or None (rebuild it)."""
        t = self.st(sub)
        earlier = {x["txId"]: x for x in t.get("attempts", [])}
        if not earlier or t.get("status") != "NEW":
            return None
        first = t["attempts"][-1]["firstInput"]
        st, b = self.request(chain, "GET", "/blockchain/box/byId/" + first, sid=sid, allow=(200, 404))
        spent = b.get("spentTransactionId") if st == 200 else None
        if spent not in earlier:
            ho = self.held_over(sub)
            if ho and spent == ho[1]:
                self.log("%s: its first input %s is spent by the held lock %s: not built afresh; %s decides it" % (sub, first, spent, ho[0]))
                return LEFT_TO_REORG
            return None
        _, tj = self.request(chain, "GET", "/blockchain/transaction/byId/" + spent, sid=sid)
        if type(tj.get("inclusionHeight")) is not int:
            raise Stop("%s node: transaction %s has no whole-number inclusionHeight" % (chain, spent))
        if not self.best_block(chain, sid, tj):
            self.log("%s: its earlier attempt %s is shown in block %s at %d, which is not the node's best chain there; no decision" % (sub, spent, tj.get("blockId"), tj["inclusionHeight"]))
            return "PENDING"
        h, _ = self.tip(chain, sid)
        if h - tj["inclusionHeight"] + 1 < int(self.cfg["chains"][chain]["confirmations"]):
            self.log("%s: its earlier attempt %s is in block %s; waiting for its confirmations" % (sub, spent, tj["inclusionHeight"]))
            return "PENDING"
        t["firstInput"] = first
        self.settle_by_attempt(chain, sub, earlier[spent], tj, 0)
        return "SETTLED"

    def settle_output(self, chain, sid, sub, i=0, with_bytes=False):
        """Output i of a settled transaction, checked on the node: it must be unspent and its bytes hash to its id.
        with_bytes: (its id, its bytes)."""
        t = self.st(sub)
        oid = t["outputIds"][i]
        st, j = self.request(chain, "GET", "/utxo/byIdBinary/" + oid, sid=sid, allow=(200, 404))
        if st == 404:
            raise Stop("%s: output %s of the settled transaction is not unspent on the %s node; the books are not written" % (sub, oid, chain))
        bs = j.get("bytes")
        if not isinstance(bs, str) or not re.fullmatch(r"(?:[0-9a-f]{2})+", bs) or blake(bytes.fromhex(bs)).hex() != oid:
            raise Stop("%s: output %s on the node does not hash to its id" % (sub, oid))
        return (oid, bytes.fromhex(bs)) if with_bytes else oid

    def record(self, sid, what):
        t = self.st(sid)
        line = "RECORD | %s | %s | tx %s | block %s | %s bytes | cost %s | fee %s | payer out %s" % (
            sid, what, t.get("txId"), t.get("block"), t.get("size"), t.get("cost"), t.get("fee"), t.get("outflow"))
        if t.get("attempts") and t.get("status") == "SETTLED":
            line += " | landed %s; not mined: %s" % (t.get("landed", t.get("txId")), ", ".join(t.get("notMined", [])) or "none")
        self.log(line)
        with open(os.path.join(self.dir, "record.txt"), "a") as f:
            f.write(line.split("Z | ", 1)[-1] + "\n")

    # ---------- one transaction step, from build to SETTLED, or a refused check
    def tx_step(self, s, dry=False):
        sid, ch, a, p = s["id"], s["chain"], s["action"], s.get("params", {})
        t = self.st(sid)
        if t["status"] in IN_FLIGHT or (t["status"] == "EXPIRED" and t.get("attempts")):
            if dry:
                raise Usage("dry: step %s is in flight; use witness" % sid)
            fate = self.witness(ch, sid, sid)
            if fate == LEFT_TO_REORG:
                return fate
            return self.after(s, fate)
        if t["status"] == "SETTLED":
            return self.after(s, "SETTLED")
        if t.get("attempts") and not dry:
            landed = self.attempt_landed(ch, sid, sid)
            if landed == LEFT_TO_REORG:
                return landed
            if landed:
                return self.after(s, landed)
        if p.get("offChain"):
            self.offchain_check(s)          # the driver's own records first, no request
        tip, _ = self.tip(ch, sid)
        self.release_dropped(ch, tip, dry)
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
            if p.get("offChain"):
                with open(spec) as f:
                    notes = json.load(f).get("notes") or []
                if not any(OFF_BEST in str(n) for n in notes):
                    raise Stop("%s: offChain, but the builder's spec does not say '%s'; not checked" % (sid, OFF_BEST))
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
            if p.get("offChain"):
                t["offChain"] = True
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
        if p.get("hold"):
            return self.hold(s, signed, spec, assets, tip2)
        fate = self.send(ch, sid, sid, signed, self.planned(s)[3], spec)
        return self.after(s, fate)

    def hold(self, s, signed, spec, assets, tip):
        """A lock built and signed, checked on the main node, kept in tx/ and never sent by the run (HELD). Its payer
        boxes are reserved; the Vault box is not advanced. The YOLO side as it stands (the Vault box and records) is kept
        with it: reorg-settle starts from it."""
        sid, ch = s["id"], s["chain"]
        t = self.st(sid)
        if signed["sendTo"] != "send":
            raise Stop("%s: the signer marked it %s; it is never held" % (sid, signed["sendTo"]))
        out = int(signed["ledger"]["payerNetOutflow"])
        planned, fee = self.planned(s)[3], self.fee_of(ch, sid)
        if abs(out - planned) > fee:
            raise Stop("%s: the payer's net outflow %d is not the planned %d (within the fee %d)" % (sid, out, planned, fee))
        vault = self.state["boxes"].get("vault")
        if signed["firstInput"] != vault:
            raise Stop("%s: the held lock's first input %s is not the Vault box %s; not held" % (sid, signed["firstInput"], vault))
        self.request(ch, "POST", "/transactions/check", body=signed["tx"], sid=sid)
        through, fresh = self.spec_bounds(spec)
        if fresh is not None:
            self.check_out0_height(sid, signed, spec)
        os.makedirs(os.path.join(self.dir, "tx"), exist_ok=True)
        path = os.path.join(self.dir, "tx", sid + ".json")
        write_atomic(path, json.dumps(signed))
        payer = [i["boxId"] for i in signed["tx"]["inputs"] if i["boxId"] in assets]
        t.update({"status": "HELD", "txId": signed["txId"], "firstInput": signed["firstInput"], "txFile": path, "outflow": out, "chain": ch,
                  "parent": sid, "size": signed["ledger"]["sizeBytes"], "cost": signed["ledger"]["cost"], "fee": fee, "outputIds": signed["outputIds"],
                  "acceptedThroughHeight": through, "freshnessBound": fresh, "booked": False, "heldAt": tip, "reservedByHold": payer,
                  "snapshot": {"vaultBox": vault, "vaultRecords": json.loads(json.dumps(self.state["records"]["vault"]))}})
        for b in payer:
            if b not in self.state["reserved"]:
                self.state["reserved"].append(b)
        self.save()
        self.log("HELD %s: lock %s signed and kept in tx/%s.json, not sent; payer box(es) %s reserved; the Vault box %s is not advanced"
                 % (sid, signed["txId"], sid, ", ".join(payer) or "none", vault))
        self.record(sid, "lock HELD: signed and kept, not sent")
        return "HELD"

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
                # kept on the step and booked when it settles: the file keeps older headers at that height on top
                self.st(sid)["relayStart"] = hid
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
        out0, ob = self.settle_output(ch, sid, sid, with_bytes=True) if a != "split" else (None, None)
        start = None
        if a == "start-relay":
            # checked before anything in the state changes
            start = t.get("relayStart")
            if start is None:     # sent before the start id was kept on the step
                with open(os.path.join(self.dir, "headers", p.get("role") + ".txt")) as f:
                    start = f.readline().split()[1]
            carried = relay_tip_ids(ob, t["txId"])
            if start not in carried:
                raise Stop("%s: the relay box %s carries %s in R7, not the start header %s; the books are not written"
                           % (sid, out0, " or ".join(carried) or "no start header id", start))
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

    def feed_resume(self, sid, ch, role, subs):
        """The last update of a feed, before any new one: witnessed if in flight, booked if settled. True when it was
        built but never saved as SENDING (it is built again under the same name)."""
        if not subs:
            return False
        last = subs[-1]
        if self.st(last)["status"] in IN_FLIGHT or (self.st(last)["status"] == "EXPIRED" and self.st(last).get("attempts")):
            fate = self.witness(ch, sid, last)
            if fate == "PENDING":
                raise Wait("%s: update %s sent, not yet settled" % (sid, last))
            if fate != "SETTLED":
                raise Stop("%s: %s; the feed stops (no update is built beside one that did not settle)" % (last, fate))
        elif self.st(last).get("attempts"):
            landed = self.attempt_landed(ch, sid, last)      # put back for a rebuild: did an earlier attempt land?
            if landed == "PENDING":
                raise Wait("%s: an earlier attempt of %s is in a block, not yet settled" % (sid, last))
        lt = self.st(last)
        if lt["status"] == "SETTLED":
            if not lt.get("booked"):
                self.relay_settled(role, last)
            return False
        if lt["status"] == "NEW":
            return True          # built, never saved as SENDING: built again below under the same name
        raise Stop("%s is %s; the feed stops (no update is built beside one that did not settle)" % (last, lt["status"]))

    def relay_feed(self, s):
        sid, ch, p = s["id"], s["chain"], s.get("params", {})
        if "saved" in p:
            return self.relay_feed_saved(s)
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
            pending = self.feed_resume(sid, ch, role, subs)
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
            self.release_dropped(ch, ctip)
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
            fee = self.fee_of(ch, sub)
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

    # ---------- a planned reorganisation of the YOLO chain
    @staticmethod
    def simulate(cum, tipid, hs):
        """The relay's tip after recording headers hs ([height, id, bytes], in order) on top of cum, as the builder's
        advance() moves it: only on strictly more work. None when a header's parent is not recorded."""
        cum, tip = dict(cum), tipid
        for _, i, b in hs:
            parent, nbits = parse_header(bytes.fromhex(b))
            if parent not in cum:
                return None
            cum[i] = cum[parent] + decode_compact(nbits)
            if cum[i] > cum[tip]:
                tip = i
        return tip

    def on_best_chain(self, role, hm, tip, hid):
        """Is the recorded header hid on the relay's best chain (the parents of its tip, back to its start)?"""
        x = tip
        while x in hm:
            if x == hid:
                return True
            if x == self.state["relays"][role]["start"]:
                return False
            x = hm[x]["parent"]
        return False

    def save_headers(self, s):
        """The node's best-chain headers from..to, each the child of the one before, kept in the state under 'as'."""
        sid, ch, p = s["id"], s["chain"], s.get("params", {})
        frm = int(p["from"])
        h, _ = self.tip(ch, sid)
        if p["to"] == "tip":
            to = h
            if to - frm + 1 > int(p.get("max", 100)):
                raise Stop("%s: the %s tip is %d; from %d that is %d headers, above max %s" % (sid, ch, h, frm, to - frm + 1, p.get("max", 100)))
        else:
            to = int(p["to"])
        if h < to or to < frm:
            raise Wait("%s: the %s node is at %d; the headers from %d to %s are not all there yet" % (sid, ch, h, frm, p["to"]))
        _, prev, _ = self.header(ch, height=frm - 1, sid=sid)
        base = prev
        out = []
        for k in range(frm, to + 1):
            hh, hid, hb = self.header(ch, height=k, sid=sid)
            parent, _ = parse_header(bytes.fromhex(hb))
            if hh != k or parent != prev:
                raise Stop("%s: the %s node's header %s at %d is not the child of %s, the header it served at %d: its best chain "
                           "changed while it was read; nothing saved (run again)" % (sid, ch, hid, k, prev, k - 1))
            out.append([k, hid, hb])
            prev = hid
        saved = self.state.setdefault("saved", {})
        rec = {"chain": ch, "from": frm, "to": to, "parent": base, "headers": out}
        old = saved.get(p["as"])
        if old is not None and (old.get("chain"), old.get("headers")) != (ch, out):
            raise Stop("%s: saved headers %s already exist with other content (%s, heights %s to %s, last %s); nothing saved" %
                       (sid, p["as"], old.get("chain"), old.get("from"), old.get("to"), (old.get("headers") or [[0, "?"]])[-1][1]))
        saved[p["as"]] = rec
        self.st(sid).update({"status": "DONE", "from": frm, "to": to, "first": out[0][1], "last": out[-1][1]})
        self.save()
        self.log("%s: saved %d %s headers as %s, heights %d to %d (%s.. to %s..)" % (sid, len(out), ch, p["as"], frm, to, out[0][1][:16], out[-1][1][:16]))
        return "DONE"

    def relay_feed_saved(self, s):
        """A slice of saved headers submitted to the relay exactly, in order, in updates of at most the batch size; no
        request to the source node and no fork check against it. expectTip is checked from the driver's records before
        anything is sent, against the builder's note on every update, and again once the last update settled."""
        sid, ch, p = s["id"], s["chain"], s.get("params", {})
        role = p["role"]
        rl = self.state["relays"][role]
        per = 1 if rl["kind"] == "single" else int(p.get("batch", self.conf("relayBatch", 20)))
        sv = self.state.get("saved", {}).get(p["saved"])
        if not isinstance(sv, dict):
            raise Stop("%s: no saved headers %s in the state (its save-headers step has not run)" % (sid, p["saved"]))
        if sv.get("chain") != OTHER[ch]:
            raise Stop("%s: the saved headers %s are %s headers; relay %s records %s headers" % (sid, p["saved"], sv.get("chain"), role, OTHER[ch]))
        first = int(p.get("first", 0))
        count = int(p["count"]) if "count" in p else len(sv["headers"]) - first
        hs = sv["headers"][first:first + count]
        if count < 1 or len(hs) != count:
            raise Stop("%s: first %d and count %d are not within the %d saved headers of %s" % (sid, first, count, len(sv["headers"]), p["saved"]))
        for a, b in zip(hs, hs[1:]):
            if parse_header(bytes.fromhex(b[2]))[0] != a[1]:
                raise Stop("%s: saved header %s is not the child of the one before it in %s" % (sid, b[1], p["saved"]))
        ids = [x[1] for x in hs]
        need_updates = -(-count // per)
        if need_updates > int(p["maxUpdates"]):
            raise Stop("%s: %d headers in updates of %d take %d updates, above maxUpdates %s; nothing sent" % (sid, count, per, need_updates, p["maxUpdates"]))
        expect = p.get("expectTip")
        t = self.st(sid)
        subs = t.setdefault("subs", [])
        while True:
            pending = self.feed_resume(sid, ch, role, subs)
            hm, cum, tipid = self.relay_view(role)
            mine = set()
            for x in subs:
                if self.st(x).get("booked"):
                    mine |= set(self.st(x).get("next", []))
            k = sum(1 for i in ids if i in cum)
            if any(i in cum for i in ids[k:]) or ids[:k] != [i for i in ids if i in cum] or set(ids[:k]) - mine:
                raise Stop("%s: the relay %s already records header(s) of the slice that this step did not submit, or not in order; nothing sent" % (sid, role))
            if "tipBefore" not in t:
                t["tipBefore"] = tipid
                self.save()
            want = None if expect is None else ids[-1] if expect == "moves" else t["tipBefore"]
            if k == len(ids):
                if want is not None and tipid != want:
                    raise Stop("%s: expectTip %s, but after the last update the relay's tip is %s, not %s" % (sid, expect, tipid, want))
                t["status"] = "DONE"
                self.save()
                self.log("%s: %d saved header(s) of %s recorded by %s; its tip is %s at %d%s" % (sid, len(ids), p["saved"], role, tipid[:16], hm[tipid]["height"],
                                                                                              "" if expect is None else " (expectTip %s holds)" % expect))
                return "DONE"
            rest = hs[k:]
            parent = parse_header(bytes.fromhex(rest[0][2]))[0]
            if parent not in cum:
                raise Stop("%s: the parent %s of saved header %s (height %d) is not recorded by the relay %s; nothing sent" % (sid, parent, rest[0][1], rest[0][0], role))
            final = self.simulate(cum, tipid, rest)
            if want is not None and final != want:
                raise Stop("%s: expectTip %s cannot hold: after the slice the relay's tip would be %s, not %s; nothing sent" % (sid, expect, final, want))
            nxt = rest[:per]
            after = self.simulate(cum, tipid, nxt)
            note = ("the tip moves to %s.. at %d" % (after[:16], nxt[[x[1] for x in nxt].index(after)][0])) if after != tipid else ("the tip stays at %d" % hm[tipid]["height"])
            n = len(subs) - (1 if pending else 0)
            if n >= int(p["maxUpdates"]):
                raise Stop("%s: %d updates made, the runbook's maxUpdates" % (sid, n))
            hf = self.headers_file(role, [tuple(x) for x in hs])
            sub = subs[-1] if pending else "%s.%d" % (sid, n + 1)
            ctip, _ = self.tip(ch, sid)
            self.release_dropped(ch, ctip)
            args = {"self": self.box_bytes(ch, self.ref("$boxes." + role), sid), "chain": ch, "kind": rl["kind"], "headers": hf,
                    "start": rl["start"], "done": "@" + self.wfile(sub, "done.txt", rl["done"]), "next": ",".join(x[1] for x in nxt), "height": ctip}
            for kk in ("take", "add", "confirmLocked"):
                if kk in p:
                    args[kk] = p[kk]
            args.update(self.floor_args(s))
            spec = self.build(sub, "relay-update", args)
            with open(spec) as f:
                notes = json.load(f).get("notes") or []
            note += ";"          # with its terminator, as the builder writes it ("...; the relay then holds N headers")
            if not any(note in str(x) for x in notes):
                raise Stop("%s: the builder's spec does not say '%s', which the driver's own records say of this update (notes: %s); not sent" % (sub, note, "; ".join(str(x) for x in notes)[:300]))
            extra = ["confirmLocked=%s" % p["confirmLocked"]] if "confirmLocked" in p else []
            funding, assets = self.candidates(ch, sid, spec)
            tip2 = self.fresh_tip(ch, sid, spec)
            signed = self.sign(sub, ch, spec, [args["self"]], funding, tip2, extra, assets)
            if not pending:
                subs.append(sub)
            self.st(sub)["next"] = [x[1] for x in nxt]
            self.save()
            fee = self.fee_of(ch, sub)
            fate = self.send(ch, sid, sub, signed, fee + int(p.get("add", 0)) - int(p.get("take", 0)), spec)
            if fate != "SETTLED":
                if fate == "PENDING":
                    raise Wait("%s: update %s sent, not yet settled" % (sid, sub))
                raise Stop("%s: %s; the feed stops" % (sub, fate))
            self.relay_settled(role, sub)

    def offchain_check(self, s):
        """A claim or release that must be refused because its header is off the relay's best chain: from the driver's
        own records, the header is recorded by the relay and off its best chain; with requireBuried, the relay's tip
        has DEPTH times max(the header's difficulty, minDiff) of work over the header's own (else wait)."""
        sid, p = s["id"], s.get("params", {})
        relay = "relayY" if s["action"] == "release" else "relayE"
        pr = self.state["proofs"].get(p["proof"])
        if not isinstance(pr, dict):
            raise Stop("%s: no proof %s in the state" % (sid, p["proof"]))
        hm, cum, tip = self.relay_view(relay)
        hid = pr["header"]
        if hid not in cum:
            raise Stop("%s: the proven header %s is not recorded by the relay %s; an off-chain refusal needs it recorded" % (sid, hid, relay))
        if self.on_best_chain(relay, hm, tip, hid):
            raise Stop("%s: the proven header %s is on the relay's best chain; offChain expects it off" % (sid, hid))
        if p.get("requireBuried"):
            diff = decode_compact(hm[hid]["nBits"])
            need = max(diff, int(p.get("minDiff", 0))) * int(p["depth"])
            have = cum[tip] - cum[hid]
            self.log("%s: the relay's tip has %d of work over the off-chain header %s; DEPTH %s needs %d (%s)" % (sid, have, hid[:16], p["depth"], need, "buried" if have >= need else "NOT YET"))
            if have < need:
                raise Wait("%s: the relay's tip has %d of work over the off-chain header %s; DEPTH %s needs %d: feed the relay further" % (sid, have, hid, p["depth"], need))

    def send_held(self, s, dry=False):
        """The held lock's signed bytes posted to an alt node and witnessed there. The run's boxes, records and books
        stay: the main node is on the other branch."""
        sid, p = s["id"], s.get("params", {})
        node, hsid = p["node"], p["step"]
        t = self.st(sid)
        if t["status"] == "SETTLED":
            return self.send_held_fate(s, "SETTLED")
        if t["status"] in IN_FLIGHT:
            if dry:
                raise Usage("dry: step %s is in flight; use witness" % sid)
            return self.send_held_fate(s, self.witness("yolo", sid, sid, node=node))
        ht = self.st(hsid)
        if ht.get("status") != "HELD":
            raise Stop("%s: step %s is %s, not HELD: there is no held transaction to send%s" % (sid, hsid, ht.get("status"), " (a DROPPED step is never sent)" if ht.get("status") == "DROPPED" else ""))
        with open(ht["txFile"]) as f:
            signed = json.load(f)
        if signed.get("txId") != ht["txId"] or signed.get("firstInput") != ht["firstInput"]:
            raise Stop("%s: the saved bytes of %s are not the held transaction %s" % (sid, hsid, ht["txId"]))
        bound = ht.get("acceptedThroughHeight")
        if bound is None:
            bound = ht.get("freshnessBound")
        h, _ = self.tip("yolo", sid, node=node)
        if bound is not None and h + 1 > int(bound):
            pos = [r["id"] for r in self.runbook].index(sid)
            if self.later_if_held(hsid, pos) and not dry:
                # The held lock is not posted; a later reorg-settle with ifHeld "again" takes it from here.
                t.update({"status": "LEFT", "leftAt": h, "node": node, "held": hsid})
                self.save()
                self.log("%s: the alt node %s is at %d; the held transaction %s is past the builder's acceptedThroughHeight %s: not posted; "
                         "LEFT, the run goes on" % (sid, node, h, ht["txId"], bound))
                self.record(sid, "send-held LEFT: %s is past the builder's acceptedThroughHeight %s: not posted" % (hsid, bound))
                return "LEFT"
            raise Stop("%s: the alt node %s is at %d; the held transaction %s is past the builder's acceptedThroughHeight %s: not posted" % (sid, node, h, ht["txId"], bound))
        cst, cj = self.request("yolo", "POST", "/transactions/check", body=signed["tx"], sid=sid, allow=(200, 400), node=node)
        if cst != 200:
            raise Stop("%s: the alt node %s's check refuses the held transaction %s: %s; not sent" % (sid, node, ht["txId"], self.scrub(str(cj))[:200]))
        if dry:
            self.log("dry %s: the alt node %s's check accepts the held transaction %s; nothing sent" % (sid, node, ht["txId"]))
            return "DRY"
        guarded = "requirePeers" in p or "requireMining" in p
        self.gate_peek(WITNESS_ROUTES + (["GET /info"] if guarded else []), sid, prefix=node + " ")
        self.alt_guard(s, node)
        t.update({"status": "SENDING", "txId": ht["txId"], "firstInput": ht["firstInput"], "txFile": ht["txFile"], "chain": "yolo", "parent": sid,
                  "node": node, "held": hsid, "acceptedThroughHeight": ht.get("acceptedThroughHeight"), "freshnessBound": ht.get("freshnessBound"), "refusals": 0})
        ht.update({"sentThrough": node, "sentBy": sid})
        self.save()
        st, j = self.request("yolo", "POST", "/transactions", body=signed["tx"], sid=sid, allow=(200, 400), node=node)
        if st == 200:
            t["status"] = "SENT"
            self.save()
            self.log("sent %s: the held transaction %s of %s to the alt node %s" % (sid, ht["txId"], hsid, node))
        else:
            self.log("send of %s to the alt node %s answered %d (%s); the chain decides its fate" % (sid, node, st, self.scrub(str(j))[:200]))
        return self.send_held_fate(s, self.witness("yolo", sid, sid, node=node))

    def send_held_fate(self, s, fate):
        sid, node = s["id"], s["params"]["node"]
        t = self.st(sid)
        if fate == "SETTLED":
            t.update({"status": "DONE", "altBlock": t.get("block"), "altBlockId": t.get("blockId")})
            self.save()
            self.log("%s: the held transaction %s is in block %s (header %s) on the alt node %s; the run's boxes, records and books are unchanged"
                     % (sid, t["txId"], t.get("block"), t.get("blockId"), node))
            return "DONE"
        if fate == "PENDING":
            raise Wait("%s: posted to the alt node %s, not yet settled there; run again later" % (sid, node))
        raise Stop("%s: %s on the alt node %s" % (sid, fate, node))

    def alt_guard(self, s, node):
        """A send-held step's requirePeers / requireMining, read from the alt node's /info at the moment of use: called
        right before every post of the held bytes. A missing or malformed field stops, as a wrong value does."""
        sid, p = s["id"], s.get("params", {})
        if "requirePeers" not in p and "requireMining" not in p:
            return
        _, info = self.request("yolo", "GET", "/info", sid=sid, node=node)
        if "requirePeers" in p:
            pc = info.get("peersCount")
            if type(pc) is not int or pc != p["requirePeers"]:
                raise Stop("%s: the alt node %s reports peersCount %r, not the required %s; not sent" % (sid, node, pc, p["requirePeers"]))
        if p.get("requireMining") and info.get("isMining") is not True:
            raise Stop("%s: the alt node %s reports isMining %r, not true; not sent" % (sid, node, info.get("isMining")))

    def check_bytes(self, sub, signed, txid):
        """Saved bytes are posted again only when they are the step's own transaction."""
        if not isinstance(signed, dict) or signed.get("txId") != txid or not isinstance(signed.get("tx"), dict) or signed["tx"].get("id") != txid:
            raise Stop("%s: the saved signed bytes are not its transaction %s; not posted again" % (sub, txid))

    def leave(self, sid):
        """A send-held step given up (LEFT), with no request: its held bytes are never posted again and its alt node is
        never asked anything again. Only when a later reorg-settle names the held lock live with ifHeld "again"."""
        s = self.step(sid)
        if s["action"] != "send-held":
            raise Usage("leave: %s is not a send-held step" % sid)
        hsid, node = s["params"]["step"], s["params"]["node"]
        if not self.later_if_held(hsid, [r["id"] for r in self.runbook].index(sid)):
            raise Usage("leave: no reorg-settle after %s names %s live with ifHeld \"again\"; a send-held is left only for one" % (sid, hsid))
        t = self.st(sid)
        if t["status"] == "LEFT":
            self.log("leave %s: already LEFT; nothing changed" % sid)
            return 0
        if t["status"] == "DONE":
            raise Usage("leave: %s is DONE (the held transaction settled on the alt node %s); it is not left" % (sid, node))
        ht = self.st(hsid)
        posted = ht.get("sentThrough")
        before = t["status"]
        t.update({"status": "LEFT", "leftFrom": before, "node": node, "held": hsid})
        self.save()
        self.log("leave %s: was %s; LEFT: the held bytes of %s are never posted again and the alt node %s is never asked anything again"
                 % (sid, before, hsid, node))
        self.record(sid, "send-held LEFT (was %s): the held bytes of %s %s" % (before, hsid, "were posted to the alt node %s (sentThrough)" % posted if posted else "were never posted"))
        return 0

    def amend(self, old_path):
        """The runbook grows by appended steps, with no request: the old runbook (the one state.json's runbookSha256
        names) is an exact prefix of the new one, every old step finished, and approved.json carries this runId and the
        new runbook's sha256. The old sha256 goes to runbookHistory; the new one becomes runbookSha256."""
        try:
            old_sha = sha256_file(old_path)
            with open(old_path) as f:
                old = json.load(f)
        except (OSError, ValueError):
            raise Usage("amend: %s cannot be read as a runbook" % old_path)
        if old_sha != self.state.get("runbookSha256"):
            raise Usage("amend: %s has sha256 %s; the run began with %s" % (old_path, old_sha, self.state.get("runbookSha256")))
        if self.runbook_sha == old_sha:
            raise Usage("amend: the runbook is the one the run began with; nothing to amend")
        if not isinstance(old, list) or self.runbook[:len(old)] != old:
            raise Usage("amend: the new runbook does not start with the old runbook's steps, unchanged and in the same order")
        for s in old:
            t = self.state["steps"].get(s["id"], {"status": "NEW"})
            unbooked = t["status"] == "SETTLED" and ((s["action"] in TX_ACTIONS and not t.get("booked")) or s["action"] == "send-held")
            if t["status"] not in PASSED or unbooked:
                raise Usage("amend: step %s of the old runbook is %s%s, not finished" % (s["id"], t["status"], " (not yet booked)" if unbooked else ""))
        path = os.path.join(self.dir, "approved.json")
        try:
            with open(path) as f:
                a = json.load(f)
        except (OSError, ValueError):
            raise Usage("amend: approved.json is missing or not JSON; it must carry this runId and the new runbook's sha256")
        if not isinstance(a, dict) or a.get("runId") != self.state.get("runId") or a.get("runbookSha256") != self.runbook_sha:
            raise Usage("amend: approved.json must carry this runId %s and the new runbook's sha256 %s" % (self.state.get("runId"), self.runbook_sha))
        self.state.setdefault("runbookHistory", []).append(old_sha)
        self.state["runbookSha256"] = self.runbook_sha
        self.save()
        line = "RECORD | amend | runbook sha256 %s -> %s; %d step(s) appended after %d" % (old_sha, self.runbook_sha, len(self.runbook) - len(old), len(old))
        self.log(line)
        with open(os.path.join(self.dir, "record.txt"), "a") as f:
            f.write(line + "\n")
        return 0

    def release_dropped(self, chain, tip, dry=False):
        """The payer boxes of a DROPPED held lock go back to the funding only once the tip is past the height its
        transaction could be accepted to; those of an earlier attempt of a rebuilt step, once the step settled or the
        tip is past that attempt's accepted height. A dry run changes nothing."""
        if chain != "yolo" or dry:
            return
        need = int(self.cfg["chains"][chain]["confirmations"])
        for x, t in self.state["steps"].items():
            for att in t.get("attempts", []):
                if not att.get("reservedByAttempt") or att.get("released"):
                    continue
                ab = self.land_bound(att)
                if t.get("status") == "SETTLED" or (ab is not None and tip >= int(ab) + need):
                    self.state["reserved"] = [b for b in self.state["reserved"] if b not in att["reservedByAttempt"]]
                    att["released"] = tip
                    self.save()
                    self.log("%s: its earlier attempt %s %s: its payer box(es) %s are no longer reserved" % (
                        x, att["txId"], "is settled with the step" if t.get("status") == "SETTLED" else "can no longer land (the tip %d is past its freshnessBound %s and the confirmations)" % (tip, ab),
                        ", ".join(att["reservedByAttempt"])))
            if t.get("status") != "DROPPED" or t.get("released") or not t.get("reservedByHold"):
                continue
            bound = self.land_bound(t)
            if bound is not None and tip >= int(bound) + need:
                self.state["reserved"] = [b for b in self.state["reserved"] if b not in t["reservedByHold"]]
                t["released"] = tip
                self.save()
                self.log("%s: DROPPED, and the tip %d is past %s: its payer box(es) %s are no longer reserved" % (x, tip, bound, ", ".join(t["reservedByHold"])))

    def peek(self, chain, method, path, sid, body=None, allow=(200, 404)):
        """A request whose missing or unreadable answer is 'unknown' (None), never a decision."""
        try:
            return self.request(chain, method, path, body=body, sid=sid, allow=allow)
        except Stop as e:
            self.log("%s: %s %s: no usable answer (%s); taken as unknown" % (sid, method, path.split("?")[0], e))
            return None

    def read_spend(self, chain, sid, first):
        """Who spent box first on the chain's node: None (unknown), {"spent": None} (unspent), or {"spent": txid, "incl":
        its inclusion height or None, "blockId", "conf"}. A spend whose block is not the node's block at that height
        (the index still shows the branch that lost) is unknown."""
        r = self.peek(chain, "GET", "/blockchain/box/byId/" + first, sid)
        if r is None or r[0] != 200:
            return None
        sp = r[1].get("spentTransactionId")
        if sp is None:
            return {"spent": None}
        if not is_hex64(sp):
            self.log("%s: box %s names a spending transaction that is not 64 hex; taken as unknown" % (sid, first))
            return None
        r2 = self.peek(chain, "GET", "/blockchain/transaction/byId/" + sp, sid)
        if r2 is None or r2[0] != 200 or type(r2[1].get("inclusionHeight")) is not int:
            return {"spent": sp, "incl": None}
        incl, bid = r2[1]["inclusionHeight"], r2[1].get("blockId")
        r4 = self.peek(chain, "GET", "/blocks/at/%d" % incl, sid)
        if r4 is None or r4[0] != 200 or not r4[1] or not is_hex64(bid) or r4[1][0] != bid:
            self.log("%s: box %s is shown spent by %s in block %s at %d, which is not the %s node's best chain there; taken as unknown"
                     % (sid, first, sp, bid, incl, chain))
            return None
        r3 = self.peek(chain, "GET", "/info", sid)
        if r3 is None or r3[0] != 200:
            return {"spent": sp, "incl": None}
        return {"spent": sp, "incl": incl, "blockId": bid, "conf": r3[1]["fullHeight"] - incl + 1}

    def held_over(self, x):
        """(the reorg-settle id, the held lock's txid) when step x was put back for a rebuild by a reorg-settle that
        names it dead with ifHeld "again" and is not DONE: if that held lock spent its first input after all, the
        reorg-settle decides the step (ROLLED-BACK), and it is neither built afresh nor SUPERSEDED. Else None."""
        t = self.state["steps"].get(x, {})
        r = t.get("putBackIn")
        if not t.get("attempts") or not r or self.state["steps"].get(r, {}).get("status") == "DONE":
            return None
        rs = next((s for s in self.runbook if s["id"] == r), None)
        p = (rs or {}).get("params", {})
        if not rs or rs["action"] != "reorg-settle" or p.get("ifHeld") != "again" or x not in p.get("dead", []) or not p.get("live"):
            return None
        own = self.state["steps"].get(p["live"][0], {}).get("txId")
        return (r, own) if is_hex64(own) else None

    def unbook(self, x):
        """Undo the books of a settled step (or relay update) that is to be built afresh; only where the undo is exact:
        a lock, a release, a pause set or refresh, the last update of a relay feed. Stops otherwise, or when a later
        step already built on its output."""
        steps, boxes = self.state["steps"], self.state["boxes"]
        t = steps[x]
        feed, dot, _ = x.partition(".")
        s = self.step(feed)
        out0, first = t["outputIds"][0], t["firstInput"]
        if dot:
            role = s["params"]["role"]
            rl = self.state["relays"][role]
            n = len(t.get("next", []))
            if steps[feed].get("subs", [])[-1:] != [x] or not n or rl["done"][-n:] != t["next"] or boxes.get(role) != out0:
                raise Stop("%s: it is not the last update the relay %s recorded; a later update built on it, so it cannot be built afresh" % (x, role))
            rl["done"] = rl["done"][:-n]
            boxes[role] = first
            steps[feed]["status"] = "NEW"
            return
        a, p = s["action"], s.get("params", {})
        if a in ("pause-set", "pause-refresh"):
            if boxes.get(p["role"]) != out0:
                raise Stop("%s: the %s box is no longer its output; it cannot be built afresh" % (x, p["role"]))
            boxes[p["role"]] = first
        elif a in ("lock", "release"):
            recs = self.state["records"]["vault"]
            if a == "lock":
                row = [blake(bytes.fromhex(self.ref(p["recipientTree"]))).hex(), int(p["amount"])]
                lst = recs["locks"]
            else:
                r, v = self.state["proofs"][p["proof"]]["records"][int(p["n"])]
                row, lst = [int(p["n"]), r, v], recs["paid"]
            if boxes.get("vault") != out0 or not lst or lst[-1] != row:
                raise Stop("%s: the Vault box or records are no longer the ones it left; it cannot be built afresh" % x)
            lst.pop()
            boxes["vault"] = first
            boxes.pop("payment-" + x, None)
        else:
            raise Stop("%s: a %s cannot be built afresh by reorg-settle (only a lock, a release, a pause set or refresh, or the last "
                       "update of a relay feed); its old transaction can only be posted again" % (x, a))

    def put_back(self, rsid, x, factor):
        """An again step whose old bytes are near their last accepted height: un-booked, its transaction kept as an
        earlier attempt, and left NEW for the normal loop to build, sign and send afresh at a higher fee."""
        t = self.state["steps"][x]
        if t.get("chain") != "yolo":
            raise Stop("internal: %s: %s is not a yolo step; only a yolo step is built afresh" % (rsid, x))
        with open(t["txFile"]) as fh:
            signed = json.load(fh)
        self.unbook(x)
        att = {k: t[k] for k in self.ATTEMPT_KEYS if k in t}
        # Its signed bytes are kept under a name that carries its txid (the new attempt is saved under the step's name),
        # and its payer boxes stay reserved while those bytes can still land.
        keep = os.path.join(self.dir, "tx", "%s.%s.json" % (x, att["txId"]))
        write_atomic(keep, json.dumps(signed))
        att["txFile"] = keep
        att["reservedByAttempt"] = [i["boxId"] for i in signed["tx"]["inputs"][1:]]
        for b in att["reservedByAttempt"]:
            if b not in self.state["reserved"]:
                self.state["reserved"].append(b)
        counted = max(int(t.get("outflow", 0)), 0) + int(t.get("credited") or 0)
        self.state["outflow"]["yolo"] -= counted
        fee = int(t.get("fee") or self.cfg["chains"]["yolo"]["fee"]) * int(factor)
        # An attempt is listed once: one that landed and is put back again takes its old place, refreshed. Earlier
        # attempts freed when the step settled are reserved again: after this rollback they may land once more.
        attempts = list(t.get("attempts", []))
        ids = [a.get("txId") for a in attempts]
        if att["txId"] in ids:
            attempts[ids.index(att["txId"])] = att
        else:
            attempts.append(att)
        for a in attempts:
            if a is not att and a.get("reservedByAttempt") and "released" in a:
                del a["released"]
                for b in a["reservedByAttempt"]:
                    if b not in self.state["reserved"]:
                        self.state["reserved"].append(b)
        self.st(rsid).setdefault("blocksBefore", {}).setdefault(x, att.get("blockId"))
        self.state["steps"][x] = {"status": "NEW", "attempts": attempts, "rebuildFee": fee, "putBackIn": rsid}
        self.save()
        if os.path.abspath(t["txFile"]) != os.path.abspath(keep) and os.path.exists(t["txFile"]):
            os.remove(t["txFile"])
        self.log("%s: %s: its transaction %s (block %s before the reorganisation) is near its acceptedThroughHeight %s: put back to be "
                 "built afresh with fee %d; the old one is kept as an earlier attempt and settles the step if it lands" %
                 (rsid, x, att["txId"], att.get("block"), att.get("acceptedThroughHeight", att.get("freshnessBound")), fee))

    def block_before(self, rsid, x):
        """The block id step x had settled in before the reorganisation: its own, or, for a step this reorg-settle put
        back, that of the attempt it put back (the last one listed)."""
        t = self.state["steps"].get(x, {})
        src = t["attempts"][-1] if t.get("attempts") and t.get("putBackIn") == rsid else t
        return src.get("blockId")

    def still_before(self, rsid, x, f, ctx):
        """ctx: (the fork point, blocksBefore). True when the spend f by step x's own transaction is in the very block x
        had settled in before the reorganisation, above the fork point: the main node's chain is still the one from
        before, so it decides nothing. A step that settled at or below the fork point is not looked at."""
        if ctx is None:
            return False
        since, before = ctx
        bid = before.get(x)
        t = self.state["steps"].get(x, {})
        h = next((u["block"] for u in [t] + list(t.get("attempts", [])) if bid is not None and u.get("blockId") == bid and type(u.get("block")) is int), None)
        if since is not None and h is not None and h <= since:
            return False
        if f.get("blockId") != bid:
            return False
        self.log("%s: %s: still in its block from before the reorganisation: the main node has not reorganised past it" % (rsid, x))
        return True

    def reorg_fate(self, rsid, ch, kind, x, need, margin, factor, dry, ctx=None, hold_until=None):
        """One step's fate on the main node after the rejoin: a decision (a dict) or None (unknown or not yet; nothing
        is decided). Stops on a fate that cannot be. ctx: see still_before. hold_until: the dead step of an ifHeld
        reorg-settle taken by the again rules while the held lock is unspent: not built afresh while the tip is at or
        below this height (the held lock can still be accepted); only its same bytes are posted again."""
        t = self.state["steps"][x]
        first, txid = t.get("firstInput"), t.get("txId")
        own = {txid}
        if kind == "dead" and t.get("attempts") and t.get("status") != "SETTLED":
            # put back for a rebuild (and perhaps rebuilt): every attempt is its own; the newest is looked up in the pool
            first = t["attempts"][-1]["firstInput"]
            own = ({txid} | {a.get("txId") for a in t["attempts"]}) - {None}
            txid = txid or t["attempts"][-1]["txId"]
        if kind == "again" and t.get("attempts") and t.get("status") == "SETTLED" and not t.get("booked"):
            self.log("%s: again step %s settled, not yet booked; waiting for the normal loop to book it" % (rsid, x))
            return None
        if kind == "again" and t.get("attempts") and t.get("status") != "SETTLED":
            if t.get("status") == "SUPERSEDED":
                raise Stop("%s: again step %s, rebuilt, is %s" % (rsid, x, t["status"]))
            self.log("%s: again step %s was put back to be built afresh; it is %s; waiting for the normal loop to settle it" % (rsid, x, t["status"]))
            return None
        f = self.read_spend(ch, rsid, first)
        if f is None:
            self.log("%s: %s step %s: no usable answer about its first input %s; no decision" % (rsid, kind, x, first))
            return None
        sp = f["spent"]
        if kind == "dead":
            if sp in own:
                if f["incl"] is None:
                    self.log("%s: dead step %s: first input %s spent by its own %s, not yet seen in a block; no decision" % (rsid, x, first, txid))
                    return None
                raise Stop("%s: dead step %s: its first input %s is still spent by its own transaction %s on the main node: the branch it is on did not lose" % (rsid, x, first, txid))
            if sp is None or f["incl"] is None or f["conf"] < need:
                self.log("%s: dead step %s: first input %s %s; no decision" % (rsid, x, first, "unspent" if sp is None else
                         "spent by %s, %s" % (sp, "not yet seen in a block" if f["incl"] is None else "%d of %d confirmations" % (f["conf"], need))))
                return None
            r = self.peek(ch, "GET", "/transactions/unconfirmed/byTransactionId/" + txid, rsid)
            if r is None or r[0] != 404:
                self.log("%s: dead step %s: spent away by %s, but %s; no decision" % (rsid, x, sp, "its transaction is still in the main node's pool" if r else "the pool lookup has no usable answer"))
                return None
            return {"by": sp, "byBlock": f["incl"], "conf": f["conf"]}
        if sp == txid:
            if kind == "again" and f["incl"] is not None and self.still_before(rsid, x, f, ctx):
                return None
            if f["incl"] is None or f["conf"] < need:
                self.log("%s: %s step %s: in the main node's chain, %s; no decision" % (rsid, kind, x, "block not yet seen" if f["incl"] is None else "%d of %d confirmations" % (f["conf"], need)))
                return None
            return {"block": f["incl"], "blockId": f.get("blockId"), "conf": f["conf"]}
        if sp is not None:
            if f["incl"] is None:
                self.log("%s: %s step %s: first input %s spent by %s, not yet seen in a block; no decision" % (rsid, kind, x, first, sp))
                return None
            raise Stop("%s: %s step %s: its first input %s was spent by another transaction %s, not by its own %s" % (rsid, kind, x, first, sp, txid))
        if kind == "live":
            self.log("%s: live step %s: its first input %s is unspent on the main node; not yet in the chain" % (rsid, x, first))
            return None
        bound = t.get("acceptedThroughHeight")
        if bound is None:
            bound = t.get("freshnessBound")
        r = self.peek(ch, "GET", "/info", rsid)
        if r is None:
            return None
        h = r[1]["fullHeight"]
        if bound is not None and h >= int(bound) - margin and hold_until is not None and h <= hold_until:
            self.log("%s: again step %s: the tip %d is within %d of %s, but the held lock can still be accepted through %s: "
                     "not built afresh; its same bytes only" % (rsid, x, h, margin, bound, hold_until))
        elif bound is not None and h >= int(bound) - margin:
            # Built afresh only while its first input is unspent on the main node (its old transaction may still be in
            # the pool: the new attempt at the higher fee is meant to replace it).
            r = self.peek(ch, "GET", "/utxo/byId/" + first, rsid)
            if r is None or r[0] != 200:
                self.log("%s: again step %s: the tip %d is within %d of %s, but its first input %s is not in the main node's UTXO set; no decision"
                         % (rsid, x, h, margin, bound, first))
                return None
            if dry:
                self.log("dry %s: again step %s: the tip %d is within %d of %s: it would be built afresh" % (rsid, x, h, margin, bound))
                return None
            self.put_back(rsid, x, factor)
            return None
        r = self.peek(ch, "GET", "/transactions/unconfirmed/byTransactionId/" + txid, rsid)
        if r is None:
            return None
        if r[0] == 200:
            self.log("%s: again step %s: %s is in the main node's pool; waiting" % (rsid, x, txid))
            return None
        r = self.peek(ch, "GET", "/utxo/byId/" + first, rsid)
        if r is None or r[0] != 200:
            self.log("%s: again step %s: its first input %s is not yet in the main node's UTXO set; no decision" % (rsid, x, first))
            return None
        if dry:
            self.log("dry %s: again step %s: unspent and not in the pool; it would be posted again" % (rsid, x))
            return None
        with open(t["txFile"]) as fh:
            signed = json.load(fh)
        self.check_bytes(x, signed, txid)
        r = self.peek(ch, "POST", "/transactions", rsid, body=signed["tx"], allow=(200, 400))
        if r is not None and r[0] == 200:
            self.log("%s: again step %s: not in the pool, first input unspent: the same signed transaction %s posted again" % (rsid, x, txid))
        else:
            self.log("%s: again step %s: posting %s again was refused or not answered (%s); the chain decides" % (rsid, x, txid, self.scrub(str(r and r[1]))[:200]))
        return None

    def held_fate(self, rsid, ch, live, dead, need, margin, factor, tip, dry, ctx=None):
        """ifHeld "again", the live locks posted through send-held: who spent the held lock's first input on the main
        node decides. "normal": the held lock, with its confirmations (the fates are read as without ifHeld). "lost":
        the dead step or one of its attempts, with its confirmations, in another block than the dead step's from before
        the reorganisation: the live locks are DROPPED (lost to it), their payer boxes freed, and the dead step is taken
        as an again step. "wait": nothing yet, or no usable answer (an unspent input: the dead step is taken by the again
        rules meanwhile, but not built afresh while the held lock can still be accepted)."""
        steps = self.state["steps"]
        lt = steps[live[0]]
        first, own = lt["firstInput"], lt["txId"]
        dt = steps[dead[0]] if dead else {}
        dead_ids = ({dt.get("txId")} | {a.get("txId") for a in dt.get("attempts", [])}) - {None}
        f = self.read_spend(ch, rsid, first)
        if f is None:
            self.log("%s: held lock %s: no usable answer about its first input %s; no decision" % (rsid, live[0], first))
            return "wait"
        sp = f["spent"]
        if sp is None:
            self.log("%s: held lock %s: its first input %s is unspent on the main node; no decision; %s" % (
                rsid, live[0], first, "the dead step %s is taken by the again rules meanwhile" % dead[0] if dead else "no dead step"))
            hb = self.land_bound(lt)
            hold_until = int(hb) if hb is not None else math.inf
            for x in dead:
                self.reorg_fate(rsid, ch, "again", x, need, margin, factor, dry, ctx, hold_until)
            return "wait"
        if f["incl"] is None or f["conf"] < need:
            self.log("%s: held lock %s: its first input %s is spent by %s, %s; no decision" % (
                rsid, live[0], first, sp, "not yet seen in a block" if f["incl"] is None else "%d of %d confirmations" % (f["conf"], need)))
            return "wait"
        if sp == own:
            return "normal"
        if sp not in dead_ids:
            raise Stop("%s: held lock %s: its first input %s was spent by another transaction %s, neither its own %s nor the dead step's"
                       % (rsid, live[0], first, sp, own))
        if self.still_before(rsid, dead[0], f, ctx):
            return "wait"
        if dry:
            for x in live:
                self.log("dry %s: %s would be DROPPED: lost to %s (its first input %s spent by %s)" % (rsid, x, dead[0], first, sp))
            return "lost"
        # every live lock DROPPED and its boxes freed in one save, then the records
        for x in live:
            t = steps[x]
            t.update({"status": "DROPPED", "droppedIn": rsid, "lostTo": dead[0], "lostToTx": sp, "released": tip})
            self.state["reserved"] = [b for b in self.state["reserved"] if b not in t.get("reservedByHold", [])]
        self.save()
        for x in live:
            t = steps[x]
            self.log("%s: %s lost to %s: its first input %s was spent by %s in block %d (%d confirmations): DROPPED; its payer box(es) %s are no longer reserved"
                     % (rsid, x, dead[0], first, sp, f["incl"], f["conf"], ", ".join(t.get("reservedByHold", [])) or "none"))
            self.record(x, "lock DROPPED: lost to %s (its first input spent by %s in block %d)" % (dead[0], sp, f["incl"]))
        return "lost"

    def reorg_settle(self, s, dry=False):
        """After the rejoin: the fates of the named steps on the main node, then the YOLO side put right in one save."""
        sid, ch, p = s["id"], s["chain"], s.get("params", {})
        steps = self.state["steps"]
        live, dead, again = list(p.get("live", [])), list(p.get("dead", [])), list(p.get("again", []))
        need = int(self.cfg["chains"][ch]["confirmations"])
        margin, factor = int(p.get("rebuildMargin", 10)), int(p.get("rebuildFeeFactor", 2))
        if_held = p.get("ifHeld") == "again"
        unposted = [x for x in live if steps.get(x, {}).get("status") in ("HELD", "DROPPED") and not steps[x].get("sentThrough")]
        lost = [x for x in live if steps.get(x, {}).get("status") == "DROPPED" and steps[x].get("lostTo")]
        dropping = if_held and live and (len(unposted) == len(live) or len(lost) == len(live))
        # 1. the driver's own records, no request
        if unposted and not dropping:
            raise Stop("%s: live step(s) %s were never posted through send-held%s" % (sid, ", ".join(unposted),
                       "" if p.get("ifHeld") else "; with ifHeld \"again\" they are dropped and the dead steps become again steps"))
        to_drop = []
        if dropping:
            again, dead, to_drop, live = again + dead, [], live, []
        posted = bool(if_held and live)      # every live step posted through send-held: decided by who spent its first input
        if posted:
            for x in live:
                by = steps[x].get("sentBy")
                if steps.get(by, {}).get("status") not in ("DONE", "LEFT"):
                    raise Stop("%s: live step %s was posted through %s, which is %s: witness it until DONE, or leave it, first"
                               % (sid, x, by, steps.get(by, {}).get("status")))
        for x in live:
            lt = steps.get(x, {})
            if lt.get("status") != "HELD" or not isinstance(lt.get("snapshot"), dict):
                raise Stop("%s: live step %s is %s, or has no snapshot of the YOLO side taken when it was held" % (sid, x, lt.get("status")))
        for x in dead:
            # (or, under ifHeld, put back by this reorg-settle for a rebuild while the held lock was unspent)
            put_back = posted and steps.get(x, {}).get("attempts") and steps[x].get("putBackIn") == sid and steps[x].get("status") != "SETTLED"
            if not put_back and (steps.get(x, {}).get("status") != "SETTLED" or not steps[x].get("booked")):
                raise Stop("%s: dead step %s is %s; only a SETTLED, booked step can be rolled back" % (sid, x, steps.get(x, {}).get("status")))
        for x in again:
            gt = steps.get(x, {})
            if not ((gt.get("status") == "SETTLED" and gt.get("booked")) or (gt.get("attempts") and gt.get("putBackIn") == sid)):
                raise Stop("%s: again step %s is %s; only a SETTLED, booked step can be settled again" % (sid, x, gt.get("status")))
        for x in live + dead + again:
            if steps[x].get("status") == "SETTLED" and not (is_hex64(steps[x].get("txId")) and is_hex64(steps[x].get("firstInput"))):
                raise Stop("%s: step %s has no transaction id or first input to look up" % (sid, x))
        held = [steps[x] for x in (live or p.get("live", []))]
        held_at = min(int(h["heldAt"]) for h in held) if held else None
        snap = held[0]["snapshot"] if live else None
        if live:
            # The Vault side now must be the snapshot plus the dead steps (runbook order); the live locks chain from it.
            want = json.loads(json.dumps(snap["vaultRecords"]))
            box = snap["vaultBox"]
            for r in self.runbook:
                if r["id"] in dead and steps[r["id"]].get("status") == "SETTLED":     # a dead step put back is un-booked already
                    dp = r["params"]
                    if r["action"] == "lock":
                        want["locks"].append([blake(bytes.fromhex(self.ref(dp["recipientTree"]))).hex(), int(dp["amount"])])
                    else:
                        rr, v = self.state["proofs"][dp["proof"]]["records"][int(dp["n"])]
                        want["paid"].append([int(dp["n"]), rr, v])
                    box = steps[r["id"]]["outputIds"][0]
            now = self.state["records"]["vault"]
            if now["locks"] != want["locks"] or now["paid"] != want["paid"] or self.state["boxes"].get("vault") != box:
                raise Stop("%s: the Vault's box and records are not the held snapshot plus the dead steps: a Vault step since the hold is not named in dead" % sid)
            prev = snap["vaultBox"]
            for x in live:
                if steps[x]["firstInput"] != prev:
                    raise Stop("%s: live step %s spends %s, not the Vault box %s it must follow" % (sid, x, steps[x]["firstInput"], prev))
                prev = steps[x]["outputIds"][0]
        # Every yolo step that settled above the fork (forkAfter, or else the hold) was on the main node's branch: it must
        # be named, or its fate after the reorganisation is not known.
        since = int(p["forkAfter"]) if "forkAfter" in p else held_at
        since_what = "the last common block %d" % since if "forkAfter" in p else "the hold at %s" % since
        if since is not None:
            listed = set(p.get("live", [])) | set(p.get("dead", [])) | set(again)
            for r in self.runbook:
                if r["chain"] != "yolo":
                    continue
                xs = [r["id"]] if r["action"] in TX_ACTIONS else list(steps.get(r["id"], {}).get("subs", [])) if r["action"] == "relay-feed" else []
                for x in xs:
                    u = steps.get(x, {})
                    if u.get("status") == "SETTLED" and type(u.get("block")) is int and u["block"] > since and x not in listed:
                        raise Stop("%s: %s settled on the main node in block %d, after %s, and is not named in dead or again: "
                                   "its fate after the reorganisation is not known" % (sid, x, u["block"], since_what))
        for x in to_drop:
            if steps[x]["status"] == "HELD":
                if dry:
                    self.log("dry %s: %s was never posted: it would be DROPPED" % (sid, x))
                    continue
                steps[x].update({"status": "DROPPED", "droppedIn": sid})
                self.save()
                self.log("%s: %s was never posted: DROPPED; its bytes are never sent; its payer box(es) stay reserved until the tip is past %s"
                         % (sid, x, self.land_bound(steps[x])))
                self.record(x, "lock DROPPED: never posted, never to be sent")
        # The block each named step had settled in before the reorganisation, kept from the first pass on: a spend by a
        # step's own transaction still in that block (above the fork) is the main node's chain from before, no decision.
        before = dict(steps.get(sid, {}).get("blocksBefore") or {})
        for x in list(p.get("live", [])) + list(p.get("dead", [])) + list(p.get("again", [])):
            if x not in before:
                before[x] = self.block_before(sid, x)
        if not dry and before != steps.get(sid, {}).get("blocksBefore"):
            self.st(sid)["blocksBefore"] = before
            self.save()
        ctx = (since, before)
        # 2. the chain; nothing below changes the state until every fate is known (a put-back, and a held lock lost to
        # the dead step, excepted)
        h0, _ = self.tip(ch, sid)
        self.release_dropped(ch, h0, dry)
        decided, waits = {}, []
        rebuilt = {x for x in dead if steps[x].get("status") != "SETTLED"}     # dead steps put back for a rebuild
        order = (("dead", dead), ("live", live), ("again", again))
        if posted:
            verdict = self.held_fate(sid, ch, live, dead, need, margin, factor, h0, dry, ctx)
            if verdict == "lost":
                again, dead, live, dropping = again + dead, [], [], True
                order = (("again", again),)
            elif verdict == "wait":
                order = ()
                waits.append("the held lock %s" % live[0])
        for kind, xs in order:
            for x in xs:
                d = self.reorg_fate(sid, ch, kind, x, need, margin, factor, dry, ctx)
                if d is None:
                    waits.append(x)
                else:
                    decided[x] = d
        vault_bytes = None
        if live and not waits:
            oid = steps[live[-1]]["outputIds"][0]
            r = self.peek(ch, "GET", "/utxo/byIdBinary/" + oid, sid)
            bs = r[1].get("bytes") if r is not None and r[0] == 200 else None
            if bs is None:
                waits.append("the Vault box %s" % oid)
            elif not isinstance(bs, str) or not re.fullmatch(r"(?:[0-9a-f]{2})+", bs) or blake(bytes.fromhex(bs)).hex() != oid:
                raise Stop("%s: the Vault box %s on the main node does not hash to its id" % (sid, oid))
            else:
                vault_bytes = bs
        if dry:
            self.log("dry %s: decided %s; no decision yet for %s; nothing changed" % (sid, ", ".join(sorted(decided)) or "none", ", ".join(waits) or "none"))
            return "DRY"
        if waits:
            raise Wait("%s: no decision yet for %s; run again later" % (sid, ", ".join(waits)))
        # 3. the YOLO side put right, in one save
        delta = 0
        if live:
            recs = json.loads(json.dumps(snap["vaultRecords"]))
            for x in live:
                lp = self.step(x)["params"]
                recs["locks"].append([blake(bytes.fromhex(self.ref(lp["recipientTree"]))).hex(), int(lp["amount"])])
            self.state["records"]["vault"] = recs
            self.state["boxes"]["vault"] = steps[live[-1]]["outputIds"][0]
        for x in dead:
            dt, d = steps[x], decided[x]
            delta -= max(int(dt.get("outflow", 0)), 0) + int(dt.get("credited") or 0)
            if x in rebuilt:
                # put back for a rebuild: none of its attempts can land now; their payer boxes are free as a dead step's
                for att in dt["attempts"]:
                    if att.get("reservedByAttempt") and "released" not in att:
                        self.state["reserved"] = [b for b in self.state["reserved"] if b not in att["reservedByAttempt"]]
                        att["released"] = h0
                dt.update({"firstInput": dt.get("firstInput") or dt["attempts"][-1]["firstInput"],
                           "notMined": sorted(({dt.get("txId")} | {a.get("txId") for a in dt["attempts"]}) - {None})})
            dt.update({"status": "ROLLED-BACK", "rolledBackBy": d["by"], "rolledBackByBlock": d["byBlock"], "rolledBackIn": sid})
            self.state["boxes"].pop("payment-" + x, None)
        for x in live:
            lt, d = steps[x], decided[x]
            out = int(lt["outflow"])
            delta += out
            lt.update({"status": "SETTLED", "block": d["block"], "blockId": d["blockId"], "credited": min(out, 0), "booked": True, "settledIn": sid})
            self.state["reserved"] = [b for b in self.state["reserved"] if b not in lt.get("reservedByHold", [])]
        for x in again:
            gt, d = steps[x], decided[x]
            before = (gt.get("attempts") or [gt])[0]
            gt.update({"blockBefore": before.get("block") if gt.get("attempts") else gt.get("blockBefore", gt.get("block")),
                       "blockIdBefore": before.get("blockId") if gt.get("attempts") else gt.get("blockIdBefore", gt.get("blockId")),
                       "block": d["block"], "blockId": d["blockId"], "settledAgainIn": sid})
        self.state["outflow"]["yolo"] += delta
        self.st(sid).update({"status": "DONE", "live": live, "dead": dead, "again": again, "dropped": list(p.get("live", [])) if dropping else [],
                             "yoloOutflowChange": delta, "vaultBox": self.state["boxes"].get("vault")})
        self.save()
        for x in dead:
            d = decided[x]
            self.record(x, "reorg-settle %s: ROLLED-BACK: its first input %s was spent by %s (block %d) on the final chain; it had settled in block %s%s"
                        % (sid, steps[x]["firstInput"], d["by"], d["byBlock"], steps[x].get("block", steps[x].get("attempts", [{}])[-1].get("block")),
                           "; not mined: %s" % ", ".join(steps[x]["notMined"]) if x in rebuilt else ""))
        for x in live:
            self.record(x, "reorg-settle %s: live: in the main node's chain in block %d; the Vault box is now %s" % (sid, decided[x]["block"], steps[x]["outputIds"][0]))
        for x in again:
            self.record(x, "reorg-settle %s: settled again in block %d (before the reorganisation: block %s)" % (sid, decided[x]["block"], steps[x].get("blockBefore")))
        self.log("%s: the YOLO side is the final chain's: Vault box %s, %d lock(s); yolo payer outflow changed by %d" %
                 (sid, self.state["boxes"].get("vault"), len(self.state["records"]["vault"]["locks"]), delta))
        return "DONE"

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
        if t["status"] == "SETTLED" and s["action"] == "send-held":
            return self.send_held(s)            # settled on the alt node, not yet marked DONE
        if t["status"] in PASSED:
            return t["status"]
        if t["status"] == "SUPERSEDED" and s["action"] in TX_ACTIONS:
            ho = self.held_over(s["id"])
            if ho and t.get("by") == ho[1]:
                self.log("%s is SUPERSEDED by the held lock %s: %s decides it" % (s["id"], t["by"], ho[0]))
                return LEFT_TO_REORG
        if t["status"] in ("SUPERSEDED", "EXPIRED") and not (t["status"] == "EXPIRED" and t.get("attempts") and s["action"] in TX_ACTIONS):
            raise Stop("%s is %s; the runbook cannot go on past it" % (s["id"], t["status"]))
        if s["chain"] == "ergo" and sha256_file(self.runbook_path) != self.state.get("runbookSha256", self.runbook_sha):
            raise Stop("ergo: the runbook changed since the run began; nothing more on the Ergo chain")
        a = s["action"]
        self.log("step %s (%s on %s, expect %s)%s" % (s["id"], a, s["chain"], s["expect"], " DRY" if dry else ""))
        if a in TX_ACTIONS:
            return self.tx_step(s, dry)
        if a == "send-held":
            return self.send_held(s, dry)
        if a == "reorg-settle":
            return self.reorg_settle(s, dry)
        if dry:
            raise Usage("dry is for a transaction step")
        return {"relay-feed": self.relay_feed, "fetch-proof": self.fetch_proof, "wait-depth": self.wait_depth, "pair-check": self.pair_check,
                "save-headers": self.save_headers}[a](s)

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
        alts = self.alt_nodes()
        for k in sorted(self.state["ergoRequests"]):
            print("%s requests %-60s %d" % ("alt" if k.split(" ")[0] in alts else "ergo", k, self.state["ergoRequests"][k]))
        for name, sv in sorted(self.state.get("saved", {}).items()):
            print("saved %s: %d %s headers, heights %s to %s" % (name, len(sv.get("headers", [])), sv.get("chain"), sv.get("from"), sv.get("to")))
        for sid in sorted(self.state["steps"]):
            u = self.state["steps"][sid]
            if u.get("attempts"):
                print("%s: earlier attempt(s) %s%s" % (sid, ", ".join(x["txId"] for x in u["attempts"]), "; landed %s" % u["landed"] if u.get("landed") else ""))
        if self.state.get("runbookHistory"):
            print("runbook amended: began as sha256 %s; now %s" % (", then ".join(self.state["runbookHistory"]), self.state.get("runbookSha256")))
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
            lt = self.st(last)
            fate = self.witness(s["chain"], sid, last) if lt["status"] in IN_FLIGHT or (lt["status"] == "EXPIRED" and lt.get("attempts")) else lt["status"]
            if fate == "SETTLED" and not self.st(last).get("booked"):
                self.relay_settled(s["params"]["role"], last)
            print("%s: %s" % (last, fate))
            return 0 if fate == "SETTLED" else 2
        if s["action"] == "send-held":
            fate = self.witness("yolo", sid, sid, node=s["params"]["node"]) if t["status"] in IN_FLIGHT else t["status"]
            if fate == "SETTLED":
                fate = self.send_held_fate(s, "SETTLED")
            print("%s: %s (on the alt node %s)" % (sid, fate, s["params"]["node"]))
            return 0 if fate == "DONE" else 2
        if s["action"] not in TX_ACTIONS:
            print("%s: %s (not a transaction step)" % (sid, t["status"]))
            return 0 if t["status"] == "DONE" else 2
        fate = self.witness(s["chain"], sid, sid) if t["status"] in IN_FLIGHT or (t["status"] == "EXPIRED" and t.get("attempts")) else t["status"]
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
    lv = sp.add_parser("leave")
    lv.add_argument("step")
    am = sp.add_parser("amend")
    am.add_argument("--from", dest="old", required=True)
    a = ap.parse_args(argv)
    run_dir = os.path.abspath(a.run_dir)
    lock = None
    if a.cmd in ("dry", "run", "witness", "leave", "amend"):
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
        elif a.cmd == "leave":
            return run.leave(a.step)
        elif a.cmd == "amend":
            return run.amend(a.old)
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
