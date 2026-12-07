# yolo-peg

Draft contracts for a trustless peg between YOLO and Ergo. YOLO locked in a Vault on YOLO is paid out as wYOLO from a Pool on Ergo, and wYOLO returned to the Pool releases YOLO from the Vault. Each side checks the other through a header relay, a box that records the other chain's block headers and their proof of work. No signer or federation decides a transfer. Two of three keys can pause payouts and nothing else: each setting reaches at most `MAX_PAUSE_BLOCKS` blocks ahead, but nothing limits how often the keys set it. The pause is a box of its own (`pause_v0.es`) that the Vault and the Pool read.

Status: drafts, version 0. The contracts went through the EKB two-pass contract audit on 27 November 2026 and were changed in response; that is one auditor's tool-assisted review, not an independent engagement. The changed contracts, as they stood at commit 59123b5, ran one full round trip between the public YOLO testnet and Ergo mainnet on 5 December 2026. The contracts at that commit were then reviewed in December 2026 by [a-shannon](https://github.com/a-shannon), who found the faults fixed in this revision (see Review fixes under Test results). The files as they stand pass the harness (`results/harness.txt`) and have not been run on a chain. Every constant that names an NFT or a signer key is a placeholder (zero ids, one repeated key) until deployment.

## Contracts

Each `.es` file opens with notes on what its box holds and how each transaction that spends it must look.

| File | Chain | What | Tree bytes | blake2b256 of the tree |
|---|---|---|---|---|
| `vault_v0.es` | YOLO | The Vault: holds all locked YOLO. Lock, release | 835 | `772005e3c369a8ce879666bc1584eaf05faa7ed5d1ef72196247b36f98ff5856` |
| `pool_v0.es` | Ergo | The Pool: holds all wYOLO not in circulation. Return, claim | 925 | `f2faa05cd19acdd95474e02f9b7a92c3aad188aba707cc6cfbb85af1a4f17528` |
| `pause_v0.es` | both | The pause switch: one box on each chain, read by the Vault before a release and by the Pool before a claim. Two of three keys set it | 201 (YOLO), 200 (Ergo) | `051ff9fc998ca0a2650c7a23f5e42a9c929924bb6bb7d14efc390bf51b3a6ae5` (YOLO, `MAX_PAUSE_BLOCKS=20160L`), `c8effeb2ae66632b2294d2c92b825c59e1815ecb980e9bea20f7ea01286059e5` (Ergo, `5040L`) |
| `relay_y_v0.es` | YOLO | Relay Y: records Ergo headers, one per transaction | 596 | `98f814536a70f32545dd2e6d563a6ad9a3588ff2f77b9959dbb2ef4934e77a6f` |
| `relay_y_batch_v0.es` | YOLO | Relay Y taking N headers per transaction | 884 | `13744dc07771c2bece246065d05794436f77f3a59145bedc95a810d39c9eeffa` |
| `relay_e_v0.es` | Ergo | Relay E stand-in: records YOLO headers, one per transaction | 1408 | `7d787c3975d4ab1e640ad6e9ce64dbd53ddeafb83c00fae1edec86b813cd910c` |
| `relay_e_batch_v0.es` | Ergo | Relay E stand-in taking N headers per transaction | 1696 | `c242b0a4179ca9cf08984893f0e6e66fe19aefc5cab045f50f33f13948632008` |
| `relay_e_mainnet_v0.es` | Ergo | Relay E stand-in with reward 0 and a 5 ERG floor the successor must hold. It was the script deployed for the mainnet test run; it has been changed since and no longer matches that box | 1401 | `3680e93cc0edc4b42cecb2b1ee091c317da36e84677f783f07c708a560a21056` |
| `relay_read_v0.es` | either | The reading pattern on its own: a header is final on a relay, and a box was in that header's state | 241 | `a473ed50b96cc1d201a51babed4d93f99793078213dc7b6bfbd7618063a4c8e4` |

The sizes and hashes are those of the files as they stand after the review fixes of 5 December 2026, with every placeholder left in place (zero NFT ids, the repeated signer key, `MIN_DIFF` 0). The review fixes changed the Vault, the Pool and the five relay files; `pause_v0.es` and `relay_read_v0.es` are as they were. The sizes and hashes change when the real constants are set. The two Relay E trees roughly doubled in the audit fixes of 27 November 2026 because they now carry YOLO's table size schedule.

Tree sizes and hashes are for ErgoTree version 3, compiled by `Compile6.scala`, which compiles a file with Sigma 6.0 methods switched on. `relay_e_mainnet_v0.es` has changed since the mainnet test run and no longer matches the Relay E box created in it (that box's tree hash was `57a3058640fe0df8b3178c6a7de68a8972e45b60a4e3de6e9b96b81d4f93d897`). The Vault, Pool and relay boxes of the round trip of 5 December 2026 were made from the files before the review fixes, so they do not match the current trees either.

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
| `MIN_LOCK`, `MIN_RETURN` | Vault, Pool | The same amount in both. The Pool carries a copy of the Vault's `MIN_LOCK` and the Vault a copy of the Pool's `MIN_RETURN`, and each refuses to pay a row below its copy; keep each copy equal to the original (all four are 1 YOLO now). |
| `REWARD` | relays | The reward size; 0.01 is a placeholder. |

**Start state**

- The Vault and the Pool start with empty trees in R4 and R5, R6 at 0 and R7 as (0, 0). Any row already in a tree is a claim someone can collect.
- The Pool holds the whole wYOLO supply. Mint the Pool NFT straight into the Pool box, or start Relay Y after the Pool box exists: the Vault accepts any box that ever held the Pool NFT in a state the relay covers. The same holds the other way: mint the Vault NFT straight into the Vault box, or start Relay E after the Vault box exists, because the Pool accepts any box that ever held the Vault NFT in a state its relay covers.
- Each relay starts with one real header of the other chain and no other row. Publish the header and a way to check the creation box against it.
- Each pause box starts with R4 at 0, no register above R4, and at least 1 coin. Each Relay E box starts with more than its 5 ERG floor.

**What the design assumes**

- Most of the hashrate of the chain being read is honest. A relay checks a header's proof of work, not that its block is valid, so a majority can make a relay accept a false state and collect one window cap per window. The Pool reads YOLO, the smaller chain, so that side is the cheaper one to attack.
- A relay has no limit on how far below its tip a parent may be: its tip moves to any recorded branch with strictly more work, however deep the fork. A chain's own nodes may refuse a reorganisation that deep, and the relay and those nodes then disagree until someone intervenes.
- An honest party keeps each relay at the other chain's tip. If nobody does, a minority of the hashrate is enough, given time. The relay reward stops at the box's floor, so someone has to be responsible for this.
- The signers can set a pause within one window (a day). A pause is the only brake; setting it to -1 removes it for good.
- Two of the three signers can set the pause again and again. Each setting reaches at most `MAX_PAUSE_BLOCKS` ahead; nothing limits how often it is set.
- A lock and a return do not read the pause box, so a pause stops only releases and claims. There is no refund of a lock or a return: locked YOLO leaves the Vault only as a release of a return, and returned wYOLO leaves the Pool only as a claim of a lock.
- A release or a claim checks the payment box only for the recipient's script and the amount; nothing else in that box is checked. Recipients should be plain public keys.
- The cap: at most two caps can leave in any `WINDOW` blocks in a row, and two can leave on adjacent blocks, the last of one window and the first of the next. In the harness's steady-state cases the most out in any 2,880 blocks in a row of the Vault is 20,088 (paid on blocks 2,002,879 and 2,002,880), and the same in any 720 blocks in a row of the Pool (paid on 2,000,719 and 2,000,720).
- Paid records are keyed by the record's number and its row together. A record with the same number and a different row, which can come only from another history of the source chain, is a separate payable record: after a reorganisation of the source chain deeper than the burial depth, both can be paid.
- Relay E lets the difficulty fall to half at each 64-block boundary, and the Pool counts burial as `DEPTH` (720) times the larger of the header's own difficulty and `MIN_DIFF`. A majority that first walks the difficulty down on its own branch therefore needs far less work than 720 times the current difficulty D before a false header is buried: its branch needs at most 63 headers at D before the first boundary and 64 at each halved difficulty after it, less than 128 × D in all, and the burial then needs 720 times the lowered difficulty, or 720 × `MIN_DIFF` if that is more. With `MIN_DIFF` at 0 and six or more halvings, the whole is less than a fifth of 720 × D. A `MIN_DIFF` fixed at launch protects less as YOLO's difficulty grows.
- Autolykos2 leaves the miner's key out of the proof of work (Relay E hashes a header without its last 41 bytes, the key and the nonce), so a header with another valid key is a second header, with another id and the same work. A relay records it, and its tip moves only on strictly more work, so anyone can add such rows and compete for a relay update.
- A relay follows the difficulty rule only as a band (unchanged inside a period, between half and one and a half times at a boundary). It stops only on a header that fails a check it makes: the proof of work, the version (2 or above), the parse back to the same bytes, a parent it holds at exactly one height below, or the difficulty band. A change of the source chain's difficulty rule that keeps every header inside the band does not stop it; one that changes the difficulty inside a period (64 blocks on YOLO, 128 on Ergo), or by more than the band at a boundary, does. A later header version that only adds fields in the header's new-field slot parses back to the same bytes and is accepted. A relay that stops cannot be replaced: the Vault and the Pool name their relay by a fixed NFT.

**Keeping the boxes alive**

Storage rent falls due on a box left unspent for 1,051,200 blocks, one year on YOLO and four on Ergo. The Vault, the Pool and the relays restart that clock on every use. A pause box is rarely spent: anyone may refresh it once it is more than 525,600 blocks old, and if it were ever lost to rent no release or claim could pass again.

No register above R7 on the Vault and the Pool, above R8 on a relay or above R4 on a pause box can be set on the successor: each script requires the next register to be empty, and a box's registers leave no gap. A spender can still write R7, which holds a collection, in a longer encoding of the same value (one constant for each item), adding at most 33 bytes to a relay and 3 bytes to the Vault or the Pool; the builder reads registers by value.

## Test results

| File | What |
|---|---|
| `results/harness.txt` | Every harness case, PASS or FAIL: relays (forks, bad work, difficulty bounds), Vault and Pool (double claims, cap, pause), batch relays, and batch cost and size tables |
| `results/chain.txt` | Runs on a private YOLO test chain: first run, a full round trip, relay throughput, batch relays. That chain is not public, so its transaction ids cannot be looked up. Last two sections: runs of the contracts at commit 59123b5, before the review fixes, between the public YOLO testnet and Ergo mainnet: a full round trip on 5 December 2026 and a deliberate fork of the testnet on 7 December 2026. Their transaction ids can be looked up on both chains, except those mined only on the losing branch of the fork |
| `results/mainnet.txt` | A full round trip between Ergo mainnet and the YOLO test chain, with a test token in place of wYOLO. The Ergo transaction ids can be checked on any Ergo explorer |

`results/harness.txt` was regenerated on 5 December 2026 from the contracts as they stand: 600 cases, all passing, and the cost and size tables. It covers the separate pause box, the fixed window cap, the burial and reward floors (`MIN_DIFF`), the removed limit on how far below the tip a parent may be, the 5 ERG floor of Relay E, and YOLO's proof-of-work height. For the review fixes it adds: cumulative work bytes that are padded or carry an extra leading zero; a parent recorded under another encoding of the same difficulty, and headers mined with such an nBits inside a period and after a boundary; on Relay Y and its batch file, a parent and a child under two encodings of one difficulty, through a test-only relay without the proof-of-work check; a header with its ignored size byte changed, a miner key read as the point at infinity, and a version 1 header mined so the relay's slices find valid work, each refused by the relay and accepted by a test-only relay without the new check; a relay box started on a header that is not its own serialisation; rows the other side could not have written (1 unit, just outside the amount bounds, 41 bytes, 65,000 bytes) and two records with the same number; where a new cap window may start, including after a window whose start was set `SLACK` blocks back as the old rule allowed, a window cap starting at (0, 0) or at a creation height, and the most that can leave in `WINDOW` blocks in a row; a successor with R8 set on the Vault and the Pool (on each action) or with R9 set on each relay (tip moving and tip staying), to 1,000 bytes or to a Long. Every YOLO header of the test chain used is at table size entry 18 (N 161,503,965), as every YOLO header below height 262,080 will be. A change of N is tested on real headers of a second test chain, mined with an offset of 1,587,197 so that N changes at its block 96, through relays compiled with that offset for the test only: headers on both sides of the change are accepted, and a header checked against the entry next to the right one is refused. Only entries 18, 19 and 20 of the table have been evaluated on real headers; all 72 entries are checked against Ergo's formula by arithmetic.

`results/mainnet.txt` and every section of `results/chain.txt` but the last two are runs of the contracts as they were before the audit fixes (pause height inside the Vault and the Pool, a cap that halved each year, a 720-block parent limit). They show that the design works end to end on real chains; they are not a test of the current files. They also predate the change of YOLO's proof-of-work height: they used height / 4, and the current Relay E files refuse every header of the chain they ran on.

The last two sections of `results/chain.txt` are runs of the files at commit 59123b5, after the audit fixes and before the review fixes. The first is a full round trip: 100 transactions mined (36 on the YOLO testnet, 64 on Ergo mainnet) and 7 that must fail refused by a node (a claim and a release before the depth, a second claim and a second release of one record, a claim and a release under the pause, a claim over the window cap). It used a test token in place of wYOLO, a Relay E compiled with a 0.01 ERG floor in place of 5 ERG (a changed tree), and a pause box on Ergo holding 0.01 ERG. It did not include a reorganisation of either chain.

The second is a deliberate fork of the public YOLO testnet on 7 December 2026 (root 10885, 15 blocks dropped, 22 taken), with the same test changes: 89 transactions mined on the final chains (35 on the YOLO testnet, 54 on Ergo mainnet). A lock mined on the losing branch is not on the final chain, and a claim with its proof was refused by an Ergo node although Relay E holds that header and the depth was there. A lock signed before the cut and mined on the winning branch was claimed once, and its second claim was refused. A release mined on the losing branch was mined again on the final chain from the same signed bytes. Relay E's tip moved to the losing branch, stayed there through the first 5 headers of the winning branch, and moved to the winning branch with the rest. It did not show a second release of that record being refused (the round trip did), a fork that crosses a change of difficulty, or a reorganisation of Ergo.

Neither is a run of the current files: the review fixes below changed the Vault, the Pool and all five relays after them.

**Review fixes**

The review of the contracts at commit 59123b5 found these faults; this revision fixes them, and each has harness cases:

- Relay work bytes: a relay stored the cumulative work bytes it was given after checking only their value, so zero-padded bytes could make a row too long for any child of that header to be submitted. The bytes must now be the number's own (`toBytes`).
- Relay difficulty: inside a difficulty period a relay compared the raw nBits field, so a valid header that encodes the same difficulty another way stopped it. It now compares the decoded difficulty, as the node does.
- Relay header bytes: a header's bytes must be its own canonical serialisation and its version at least 2.
- Paid registry: the Vault and the Pool keyed paid records by the record number alone and checked only that the amount was above zero, so a forged source state could use up later numbers with tiny rows, and one over-long row could make later proofs too large for a transaction. The registry is now keyed by blake2b256 of the record's key and row; a row must be 40 bytes, with an amount within the bounds the other side enforces when it writes the record (its minimum to half of `LIMIT`).
- Cap window: a new window could start up to `SLACK` blocks back, so three caps could leave within `WINDOW` - `SLACK` + 2 blocks. A new window may not start before the old start plus `WINDOW`.
- Spare registers: the Vault and the Pool did not check R8 and R9 of their successor, nor a relay its R9, so anyone spending the box could fill them, enlarging the box and with it the storage rent it owes, and the builder in `harness/live/` refuses to use a box with such a register. No register above R7 on the Vault and the Pool, or above R8 on a relay, can now be set.

## Harness

`harness/` holds the Scala test harnesses (sigmastate interpreter, no chain) and the Python drivers used for the chain runs. Each harness file's first lines give its run command. The header files (`*-headers-*.txt`) are real Ergo mainnet headers and headers of private YOLO test chains; the two `*-headers-run.txt` files are 211 consecutive headers each, used for the cost and size tables. `yolo-headers-run.txt` (heights 30 to 240), `yolo-headers-boundary.txt` (122 to 133, across the difficulty change at 129) and `yolo-state-proofs.txt` (four boxes in the state at block 241, with the node's proofs from `POST /utxo/getBoxesBinaryProof`) come from a test chain mined under the proof-of-work height above. `yolo-headers-nstep.txt` (90 to 101) comes from the second test chain, the one mined with offset 1,587,197.

`ChainRun.scala`, `ChainRun2.scala`, `ChainRun3.scala`, the `chain_run*.py` drivers and `harness/mainnet/` are records of the earlier runs in `results/mainnet.txt` and the earlier sections of `results/chain.txt`. They were built for the trees of those runs and do not match the current files: `ChainRun2.scala`, for one, writes a pause height into the Vault's and the Pool's R8 and keys the paid tree by the record number alone. They expect a local node and read keys from local files named in the scripts.

`harness/live/` holds the driver (`peg_live.py`), the builder (`PegBuild.scala`) and the signer (`PegSign.scala`) of the round trip of 5 December 2026 and of the fork of 7 December 2026. All three have changed since those runs. The builder's pinned tree hashes and its paid-registry key are those of the current files. The driver calls a transaction expired only past the spent contract's own freshness and the chain's confirmations, where the runs' driver used the builder's 20-block simulation span. Its tests (`test_peg_live.py`) run against two mock nodes; three of them use the real builder and signer jars and pass against jars built from the current files. The current files have not been run on a chain.
