# yolo-peg

Draft contracts for a trustless peg between YOLO and Ergo. YOLO locked in a Vault on YOLO is paid out as wYOLO from a Pool on Ergo, and wYOLO returned to the Pool releases YOLO from the Vault. Each side checks the other through a header relay, a box that records the other chain's block headers and their proof of work. No signer or federation decides a transfer. Two of three keys can pause payouts for a limited time and nothing else.

Status: drafts, version 0. Not audited. Every constant that names an NFT or a signer key is a placeholder (zero ids, one repeated key) until deployment.

## Contracts

Each `.es` file opens with notes on what its box holds and how each transaction that spends it must look.

| File | Chain | What | Tree bytes | blake2b256 of the tree |
|---|---|---|---|---|
| `vault_v0.es` | YOLO | The Vault: holds all locked YOLO. Lock, release, pause | 1068 | `01bd3d8a9ad30fc03cf075fae02e9345aeba75ad9b84bedebc1fc50f161e7eb5` |
| `pool_v0.es` | Ergo | The Pool: holds all wYOLO not in circulation. Return, claim, pause | 1175 | `56200af663a8032d01f98b66cac41c213516341a29e34f19875d943811e74cc9` |
| `relay_y_v0.es` | YOLO | Relay Y: records Ergo headers, one per transaction | 565 | `f27d34297079ba806f55a3194983f9e0dddde5dd1202c566c8819553f6bdf6b5` |
| `relay_y_batch_v0.es` | YOLO | Relay Y taking N headers per transaction | 845 | `c177b16b6fdde63005f1961b6d0262b40d41d3ac152420c4556bc906d96bba21` |
| `relay_e_v0.es` | Ergo | Relay E stand-in: records YOLO headers, one per transaction | 692 | `dc7ddfc050e050eb31112b72b6d91deb3d5661e9ae8915767bcd969bb84a22f1` |
| `relay_e_batch_v0.es` | Ergo | Relay E stand-in taking N headers per transaction | 976 | `004c3f26aeede75ee5a6e9ab77d575c8fb477cc0e5d0e13d5f9f71e912f8efd8` |
| `relay_e_mainnet_v0.es` | Ergo | Relay E stand-in with reward 0 and a 0.01 ERG floor, as deployed for the mainnet test run | 680 | `57a3058640fe0df8b3178c6a7de68a8972e45b60a4e3de6e9b96b81d4f93d897` |
| `relay_read_v0.es` | either | The reading pattern on its own: a header is final on a relay, and a box was in that header's state | 222 | `58f010bdbdeae2164ba51e35f8b30f52c9e26e9f8f15d6cfd42c7ac9aa5d2827` |

Tree sizes and hashes are for ErgoTree version 3, compiled by a node's `/script/p2sAddress`. The `relay_e_mainnet_v0.es` hash equals the script of the Relay E box created on Ergo mainnet in `MAINNET-RUN-RECORD.md`. `Compile6.scala` compiles a file with Sigma 6.0 methods switched on:

```
scala-cli --power run --server=false --offline Compile6.scala -- --network=testnet relay_y_v0.es
```

The Relay E files are stand-ins built from Relay Y with YOLO's proof-of-work input (height / 4) and 64-block difficulty period, so the Pool could be tested end to end. A purpose-built Relay E can replace them; the Pool reads only the relay's NFT and registers R4, R5, R6 and R8.

## Records and notes

| File | What |
|---|---|
| `START-UP.md` | How the four boxes are created, and what anyone can check afterwards |
| `TEST-CHAIN-RECORD.md` | Runs on a private YOLO test chain, with transaction ids |
| `MAINNET-RUN-PLAN.md`, `MAINNET-RUN-RECORD.md` | A full round trip between Ergo mainnet and the YOLO test chain, with a test token in place of wYOLO; every transaction id |
| `BATCH-RELAY.md` | Batch relays: cases, and cost and size by batch size and relay age |
| `RELAYER-SKETCH.md` | Design sketch of a long-running relayer program. No code |

## Test results

| File | What |
|---|---|
| `results/harness.txt` | Every harness case, PASS or FAIL: relays (forks, bad work, difficulty bounds), Vault and Pool (double claims, cap, pause), batch relays, and batch cost and size tables |
| `results/chain.txt` | Runs on a private YOLO test chain: first run, a full round trip, relay throughput, batch relays. That chain is not public, so its transaction ids cannot be looked up |
| `results/mainnet.txt` | A full round trip between Ergo mainnet and the YOLO test chain, with a test token in place of wYOLO. The Ergo transaction ids can be checked on any Ergo explorer |

## Harness

`harness/` holds the Scala test harnesses (sigmastate interpreter, no chain) and the Python drivers used for the chain runs. Each harness file's first lines give its run command. The header files (`*-headers-*.txt`) are real Ergo and YOLO headers.

The chain drivers expect a local node and read keys from local files named in the scripts; adjust those paths before running them.
