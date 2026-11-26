# Fetch Ergo mainnet headers from a local node (read-only GETs) and write "height id hex" lines.
# The bytes are rebuilt from the JSON fields; each is checked to hash to the block id.
import sys, json, hashlib, urllib.request
import os
NODE = os.environ.get("NODE", "http://127.0.0.1:9053")
def get(p): return json.load(urllib.request.urlopen(NODE + p, timeout=10))
def vlq(n):
    out = bytearray()
    while True:
        b = n & 0x7f; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); return bytes(out)
def ser(h):
    b = bytes([h["version"]]) + bytes.fromhex(h["parentId"]) + bytes.fromhex(h["adProofsRoot"])
    b += bytes.fromhex(h["transactionsRoot"]) + bytes.fromhex(h["stateRoot"]) + vlq(h["timestamp"])
    b += bytes.fromhex(h["extensionHash"]) + h["nBits"].to_bytes(4, "big") + vlq(h["height"]) + bytes.fromhex(h["votes"])
    if h["version"] > 1: b += b"\x00"
    b += bytes.fromhex(h["powSolutions"]["pk"]) + bytes.fromhex(h["powSolutions"]["n"])
    return b
lo, hi = int(sys.argv[1]), int(sys.argv[2])
for ht in range(lo, hi + 1):
    ids = get("/blocks/at/%d" % ht)
    for i, bid in enumerate(ids):   # index 0 is the node's best chain; others are orphans
        h = get("/blocks/%s/header" % bid)
        b = ser(h)
        assert hashlib.blake2b(b, digest_size=32).hexdigest() == h["id"], "id mismatch at %d" % ht
        print(ht, h["id"], b.hex(), "main" if i == 0 else "orphan", h["parentId"][:12], h["nBits"])
