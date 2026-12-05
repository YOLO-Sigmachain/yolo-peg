# yolo-peg

Draft contracts for a trustless peg between YOLO and Ergo. YOLO locked in a Vault on YOLO is paid out as wYOLO from a Pool on Ergo, and wYOLO returned to the Pool releases YOLO from the Vault. Each side checks the other through a header relay, a box that records the other chain's block headers and their proof of work. No signer or federation decides a transfer. Two of three keys can pause payouts for a limited time and nothing else; the pause is a box of its own (`pause_v0.es`) that the Vault and the Pool read.

Status: drafts, version 0. The contracts went through the EKB two-pass contract audit on 27 November 2026 and were changed in response; that is one auditor's tool-assisted review, not an independent engagement, and the changed contracts pass the harness (`results/harness.txt`) and ran one full round trip between the public YOLO testnet and Ergo mainnet on 5 December 2026 (see Test results). Every constant that names an NFT or a signer key is a placeholder (zero ids, one repeated key) until deployment.

## Contracts

Each `.es` file opens with notes on what its box holds and how each transaction that spends it must look.

| File | Chain | What | Tree bytes | blake2b256 of the tree |
|---|---|---|---|---|
| `vault_v0.es` | YOLO | The Vault: holds all locked YOLO. Lock, release | 789 | `e747a369e1d51eddce321307757870e7e958024286f9b144a86e3dfe052b5ec2` |
| `pool_v0.es` | Ergo | The Pool: holds all wYOLO not in circulation. Return, claim | 879 | `bec8f258a01729b8135793d4084fb172b77b7b729005ecf12361c7b24a57f6cb` |
| `pause_v0.es` | both | The pause switch: one box on each chain, read by the Vault before a release and by the Pool before a claim. Two of three keys set it | 201 (YOLO), 200 (Ergo) | `051ff9fc998ca0a2650c7a23f5e42a9c929924bb6bb7d14efc390bf51b3a6ae5` (YOLO, `MAX_PAUSE_BLOCKS=20160L`), `c8effeb2ae66632b2294d2c92b825c59e1815ecb980e9bea20f7ea01286059e5` (Ergo, `5040L`) |
| `relay_y_v0.es` | YOLO | Relay Y: records Ergo headers, one per transaction | 568 | `c260d360b7a6f81da9c96112c55787343accde44134503628d55d510c3c01230` |
| `relay_y_batch_v0.es` | YOLO | Relay Y taking N headers per transaction | 856 | `9b1ef11e8a149a9f1bac4a4f95a4abfa8be2bccfbf555e1ba562e7fc1000f099` |
| `relay_e_v0.es` | Ergo | Relay E stand-in: records YOLO headers, one per transaction | 1380 | `bc918b406aaa6187ccaf95949ae58808b67349cdd180b656f66cdd935beec4e2` |
| `relay_e_batch_v0.es` | Ergo | Relay E stand-in taking N headers per transaction | 1672 | `df5d34d053b955c4bfd43809e70c913fe9ea0568d87889b221bd489dd723f791` |
| `relay_e_mainnet_v0.es` | Ergo | Relay E stand-in with reward 0 and a 5 ERG floor the successor must hold. It was the script deployed for the mainnet test run; it has been changed since and no longer matches that box | 1373 | `6ac2f063807410166e9208669c00a83379650ea907c9b80105bd9002292271b2` |
| `relay_read_v0.es` | either | The reading pattern on its own: a header is final on a relay, and a box was in that header's state | 241 | `a473ed50b96cc1d201a51babed4d93f99793078213dc7b6bfbd7618063a4c8e4` |

The sizes and hashes are those of the files as they stand after the audit fixes of 27 November 2026 and, for the three Relay E files, after the change of YOLO's proof-of-work height on 1 December 2026, with every placeholder left in place (zero NFT ids, the repeated signer key, `MIN_DIFF` 0). They change when the real constants are set. The two Relay E trees roughly doubled in the audit fixes because they now carry YOLO's table size schedule.

Tree sizes and hashes are for ErgoTree version 3, compiled by `Compile6.scala`, which compiles a file with Sigma 6.0 methods switched on. `relay_e_mainnet_v0.es` has changed since the mainnet test run and no longer matches the Relay E box created in it (that box's tree hash was `57a3058640fe0df8b3178c6a7de68a8972e45b60a4e3de6e9b96b81d4f93d897`).

```
scala-cli --power run --server=false --offline Compile6.scala -- --network=testnet relay_y_v0.es
```

The Relay E files are stand-ins built from Relay Y with YOLO's proof-of-work input and 64-block difficulty period, so the Pool could be tested end to end. YOLO's proof-of-work height, the height Autolykos2 is given in place of the header's own, is 1,527,810 + height / 32, rounded down (the constants `POW_OFFSET` and `POW_DIVISOR` in each Relay E file). It selects the table size N from Ergo's schedule and is the 4-byte height in the hit. N is 161,503,965 from YOLO's first block and first grows, to 169,579,095, at height 262,080. A purpose-built Relay E can replace them; the Pool reads only the relay's NFT and registers R4, R5 and R8.

## Before deployment

The contracts do not check any of the following. Each has to be done, and shown to be done, before a box holds value.

**Constants to set**

| Constant | Where | Set to |
|---|---|---|
| `RELAY_NFT`, `POOL_NFT`, `VAULT_NFT`, `PAUSE_NFT` | Vault, Pool, `relay_read_v0.es` | Real token ids, each minted in exactly one unit, all different. They are zero now, and the equal zero ids compile to one shared constant, so substitute them in the source, not in a compiled tree. |
| `SIGNER_1` to `SIGNER_3` | `pause_v0.es` | Three different keys. The placeholder is one public test key three times (its private key is 1); two equal keys would let one signer pass. |
| `MAX_PAUSE_BLOCKS` | `pause_v0.es` | `20160L` for the box on YOLO, `5040L` for the box on Ergo: one week on each. The file does not compile until it is given, for example `Compile6.scala -- pause_v0.es MAX_PAUSE_BLOCKS=20160L`. |
| `MIN_DIFF` | Vault, Pool, `relay_read_v0.es`, four relays | A fraction of the other chain's difficulty at the relay's first header. It is 0 now, which switches off the burial floor and the reward floor. Too high a value delays every payout. |
| `LIMIT` | Vault, Pool | The same amount in both (10,044 YOLO a window, a tenth of a day's miner reward in the first year). |
| `REWARD` | relays | The reward size; 0.01 is a placeholder. |

**Start state**

- The Vault and the Pool start with empty trees in R4 and R5, R6 at 0 and R7 as (0, 0). Any row already in a tree is a claim someone can collect.
- The Pool holds the whole wYOLO supply. Mint the Pool NFT straight into the Pool box, or start Relay Y after the Pool box exists: the Vault accepts any box that ever held the Pool NFT in a state the relay covers. The same holds the other way: mint the Vault NFT straight into the Vault box, or start Relay E after the Vault box exists, because the Pool accepts any box that ever held the Vault NFT in a state its relay covers.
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
| `results/chain.txt` | Runs on a private YOLO test chain: first run, a full round trip, relay throughput, batch relays. That chain is not public, so its transaction ids cannot be looked up. Last section: a full round trip of the current contracts between the public YOLO testnet and Ergo mainnet on 5 December 2026, whose transaction ids can be looked up on both chains |
| `results/mainnet.txt` | A full round trip between Ergo mainnet and the YOLO test chain, with a test token in place of wYOLO. The Ergo transaction ids can be checked on any Ergo explorer |

`results/harness.txt` was regenerated on 1 December 2026 from the contracts as they stand: 376 cases, all passing, and the cost and size tables. It covers the separate pause box, the fixed window cap, the burial and reward floors (`MIN_DIFF`), the removed limit on how far below the tip a parent may be, the 5 ERG floor of Relay E, and YOLO's proof-of-work height. Every YOLO header of the test chain used is at table size entry 18 (N 161,503,965), as every YOLO header below height 262,080 will be. A change of N is tested on real headers of a second test chain, mined with an offset of 1,587,197 so that N changes at its block 96, through relays compiled with that offset for the test only: headers on both sides of the change are accepted, and a header checked against the entry next to the right one is refused. Only entries 18, 19 and 20 of the table have been evaluated on real headers; all 72 entries are checked against Ergo's formula by arithmetic.

`results/mainnet.txt` and every section of `results/chain.txt` but the last are runs of the contracts as they were before the audit fixes (pause height inside the Vault and the Pool, a cap that halved each year, a 720-block parent limit). They show that the design works end to end on real chains; they are not a test of the current files. They also predate the change of YOLO's proof-of-work height: they used height / 4, and the current Relay E files refuse every header of the chain they ran on.

The last section of `results/chain.txt` is the run of the current files: 100 transactions mined (36 on the YOLO testnet, 64 on Ergo mainnet) and 7 that must fail refused by a node (a claim and a release before the depth, a second claim and a second release of one record, a claim and a release under the pause, a claim over the window cap). It used a test token in place of wYOLO, a Relay E compiled with a 0.01 ERG floor in place of 5 ERG (a changed tree), and a pause box on Ergo holding 0.01 ERG. It did not include a reorganisation of either chain.

## Harness

`harness/` holds the Scala test harnesses (sigmastate interpreter, no chain) and the Python drivers used for the chain runs. Each harness file's first lines give its run command. The header files (`*-headers-*.txt`) are real Ergo mainnet headers and headers of private YOLO test chains; the two `*-headers-run.txt` files are 211 consecutive headers each, used for the cost and size tables. `yolo-headers-run.txt` (heights 30 to 240), `yolo-headers-boundary.txt` (122 to 133, across the difficulty change at 129) and `yolo-state-proofs.txt` (four boxes in the state at block 241, with the node's proofs from `POST /utxo/getBoxesBinaryProof`) come from a test chain mined under the proof-of-work height above. `yolo-headers-nstep.txt` (90 to 101) comes from the second test chain, the one mined with offset 1,587,197.

The chain drivers expect a local node and read keys from local files named in the scripts; adjust those paths before running them. The drivers compile the current .es files; run them only against a YOLO node mined with POW_OFFSET 1527810 and POW_DIVISOR 32.
