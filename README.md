# yolo-peg

Draft contracts for a trustless peg between YOLO and Ergo. YOLO locked in a Vault on YOLO is paid out as wYOLO from a Pool on Ergo, and wYOLO returned to the Pool releases YOLO from the Vault. Each side checks the other through a header relay, a box that records the other chain's block headers and their proof of work. No signer or federation decides a transfer. Two of three keys can pause payouts for a limited time and nothing else; the pause is a box of its own (`pause_v0.es`) that the Vault and the Pool read.

Status: drafts, version 0. The contracts went through the EKB two-pass contract audit on 27 November 2026 and were changed in response; that is one auditor's tool-assisted review, not an independent engagement, and the changed contracts have been compiled but not run (see Before deployment). Every constant that names an NFT or a signer key is a placeholder (zero ids, one repeated key) until deployment.

## Contracts

Each `.es` file opens with notes on what its box holds and how each transaction that spends it must look.

| File | Chain | What | Tree bytes | blake2b256 of the tree |
|---|---|---|---|---|
| `vault_v0.es` | YOLO | The Vault: holds all locked YOLO. Lock, release | 1068 | `01bd3d8a9ad30fc03cf075fae02e9345aeba75ad9b84bedebc1fc50f161e7eb5` |
| `pool_v0.es` | Ergo | The Pool: holds all wYOLO not in circulation. Return, claim | 1175 | `56200af663a8032d01f98b66cac41c213516341a29e34f19875d943811e74cc9` |
| `pause_v0.es` | both | The pause switch: one box on each chain, read by the Vault before a release and by the Pool before a claim. Two of three keys set it | not yet measured | not yet measured |
| `relay_y_v0.es` | YOLO | Relay Y: records Ergo headers, one per transaction | 577 | `223dd654af14113078faba4021db85fc95e78448ec429873914d8e13c1771d70` |
| `relay_y_batch_v0.es` | YOLO | Relay Y taking N headers per transaction | 857 | `965df7a90b51eb4edd9759bc11ffa8a3e6491802a7b3583aed2b31fc981233d5` |
| `relay_e_v0.es` | Ergo | Relay E stand-in: records YOLO headers, one per transaction | 704 | `7ebb70e861a00c837ea3d91257554e9be6f8afa621d6d9799999722db1def767` |
| `relay_e_batch_v0.es` | Ergo | Relay E stand-in taking N headers per transaction | 988 | `734ba61b7d1af49ef42e6c80802332b9b82d728834d9e2eb620aea9021ac3076` |
| `relay_e_mainnet_v0.es` | Ergo | Relay E stand-in with reward 0 and a 5 ERG floor the successor must hold. It was the script deployed for the mainnet test run; it has been changed since and no longer matches that box | 680 | `57a3058640fe0df8b3178c6a7de68a8972e45b60a4e3de6e9b96b81d4f93d897` |
| `relay_read_v0.es` | either | The reading pattern on its own: a header is final on a relay, and a box was in that header's state | 222 | `58f010bdbdeae2164ba51e35f8b30f52c9e26e9f8f15d6cfd42c7ac9aa5d2827` |

The sizes and hashes in this table are those of the contracts before the audit fixes of 27 November 2026 (fixed window cap, separate pause box, no limit on how far below the tip a parent may be, table size schedule in Relay E, a difficulty floor for burial and for the relay reward). Every file has changed since, so the table has to be regenerated, and `relay_e_mainnet_v0.es` no longer matches the box created on Ergo mainnet. The harness and the results files also predate these changes: they still build the old box layouts (R8 pause height in the Vault and Pool) and have not been rerun.

Tree sizes and hashes are for ErgoTree version 3, compiled by a node's `/script/p2sAddress`. The `relay_e_mainnet_v0.es` hash in the table is that of the Relay E box created on Ergo mainnet in the run recorded in `results/mainnet.txt`, not of the file as it now stands. `Compile6.scala` compiles a file with Sigma 6.0 methods switched on:

```
scala-cli --power run --server=false --offline Compile6.scala -- --network=testnet relay_y_v0.es
```

The Relay E files are stand-ins built from Relay Y with YOLO's proof-of-work input (height / 4) and 64-block difficulty period, so the Pool could be tested end to end. A purpose-built Relay E can replace them; the Pool reads only the relay's NFT and registers R4, R5 and R8.

## Before deployment

The contracts do not check any of the following. Each has to be done, and shown to be done, before a box holds value.

**Constants to set**

| Constant | Where | Set to |
|---|---|---|
| `RELAY_NFT`, `POOL_NFT`, `VAULT_NFT`, `PAUSE_NFT` | Vault, Pool, `relay_read_v0.es` | Real token ids, each minted in exactly one unit, all different. They are zero now, and the equal zero ids compile to one shared constant, so substitute them in the source, not in a compiled tree. |
| `SIGNER_1` to `SIGNER_3` | `pause_v0.es` | Three different keys. The placeholder is one public test key three times (its private key is 1); two equal keys would let one signer pass. |
| `MAX_PAUSE_BLOCKS` | `pause_v0.es` | `20160L` for the box on YOLO, `5040L` for the box on Ergo: one week on each. The file does not compile until it is given, for example `Compile6.scala -- pause_v0.es MAX_PAUSE_BLOCKS=20160L`. |
| `MIN_DIFF` | Vault, Pool, `relay_read_v0.es`, four relays | A fraction of the other chain's difficulty at the relay's first header. It is 0 now, which switches off the burial floor and the reward floor. Too high a value delays every payout. |
| `LIMIT` | Vault, Pool | The same amount in both (20,088 YOLO a window). |
| `REWARD` | relays | The reward size; 0.01 is a placeholder. |

**Start state**

- The Vault and the Pool start with empty trees in R4 and R5, R6 at 0 and R7 as (the creation height, 0). Any row already in a tree is a claim someone can collect.
- The Pool holds the whole wYOLO supply. Mint the Pool NFT straight into the Pool box, or start Relay Y after the Pool box exists: the Vault accepts any box that ever held the Pool NFT in a state the relay covers.
- Each relay starts with one real header of the other chain and no other row. Publish the header and a way to check the creation box against it.
- Each pause box starts with R4 at 0, no register above R4, and at least 1 coin. Each Relay E box starts with more than its 5 ERG floor.

**What the design assumes**

- Most of the hashrate of the chain being read is honest. A relay checks a header's proof of work, not that its block is valid, so a majority can make a relay accept a false state and collect one window cap per window. The Pool reads YOLO, the smaller chain, so that side is the cheaper one to attack.
- An honest party keeps each relay at the other chain's tip. If nobody does, a minority of the hashrate is enough, given time. The relay reward stops at the box's floor, so someone has to be responsible for this.
- The signers can set a pause within one window (a day). A pause is the only brake; setting it to -1 removes it for good.
- A relay follows the difficulty rule only as a band (unchanged inside a period, between half and one and a half times at a boundary). If either chain changes its rule or header format, the relay stops and cannot be replaced: the Vault and the Pool name their relay by a fixed NFT.

**Keeping the boxes alive**

Storage rent falls due on a box left unspent for 1,051,200 blocks, one year on YOLO and four on Ergo. The Vault, the Pool and the relays restart that clock on every use. A pause box is rarely spent: anyone may refresh it once it is more than 525,600 blocks old, and if it were ever lost to rent no release or claim could pass again.

## Test results

| File | What |
|---|---|
| `results/harness.txt` | Every harness case, PASS or FAIL: relays (forks, bad work, difficulty bounds), Vault and Pool (double claims, cap, pause), batch relays, and batch cost and size tables |
| `results/chain.txt` | Runs on a private YOLO test chain: first run, a full round trip, relay throughput, batch relays. That chain is not public, so its transaction ids cannot be looked up |
| `results/mainnet.txt` | A full round trip between Ergo mainnet and the YOLO test chain, with a test token in place of wYOLO. The Ergo transaction ids can be checked on any Ergo explorer |

The chain and mainnet runs, and the last two tables in `results/harness.txt`, used the relays as they were before one check was added: a submitted chain tree must now have the same value length setting as the relay's own, as well as the same digest, flags and key length. `relay_e_mainnet_v0.es` was deployed without that check and now has it.

## Harness

`harness/` holds the Scala test harnesses (sigmastate interpreter, no chain) and the Python drivers used for the chain runs. Each harness file's first lines give its run command. The header files (`*-headers-*.txt`) are real Ergo and YOLO headers.

The chain drivers expect a local node and read keys from local files named in the scripts; adjust those paths before running them.
