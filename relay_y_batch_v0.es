{
  //////////////////////////////////////////////////////////
  // relay_y_batch_v0.es — Ergo's block headers, recorded on YOLO N at a time
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // A box on YOLO that keeps a record of Ergo's block headers, so that a contract on
  // YOLO can check what happened on Ergo. One transaction hands it a run of N
  // consecutive Ergo headers; each must carry valid Ergo proof of work, link to the
  // one before it, and keep its difficulty within bounds. Every accepted header is
  // kept, and the box also tracks the best chain: the line of headers with the most
  // total work, ending at the tip. vault_v0.es reads a box with this layout as a data
  // input to prove an Ergo header is on the best chain with enough work on top.
  // relay_y_v0.es is the one-header version, with the same box layout and the same
  // rules for each header.
  //
  // A chain tree, below, is an AVL tree (an authenticated key-value tree, held on
  // chain as a 33-byte digest of its contents) mapping header id -> height (8 bytes)
  // for a header and its ancestors. Each header's chain tree is its parent's with
  // that one header added.
  //
  // Box:
  //   value          nanoYOLO that pays the reward. May fall by REWARD on a transaction
  //                  that moves the tip, never below FLOOR that way; anyone may add.
  //   tokens         carried unchanged. vault_v0.es recognises the relay by tokens(0)
  //                  being its RELAY_NFT; this script does not check it.
  //   R4 AvlTree     the best chain: the tip header's chain tree. vault_v0.es looks a
  //                  header id up here to show it is on the best chain.
  //   R5 AvlTree     every accepted header: header id -> height (8) ++ nBits (8, as the
  //                  header carries it) ++ that header's chain-tree digest (33) ++
  //                  cumulative work (the rest: its BigInt.toBytes, at most 32 bytes).
  //                  vault_v0.es reads bytes 49 onward as the work.
  //   R6 Int         the tip's height.
  //   R7 Coll[Byte]  the tip's header id.
  //   R8 BigInt      the tip's cumulative work, the sum of difficulties along its
  //                  chain. vault_v0.es reads it as the tip's work.
  //   R9             must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //
  // Add headers (no signature; the only way to spend this box):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free, so whoever builds
  //                the transaction can take the reward in one of them.
  //   data inputs  none.
  //   context      1 Coll[Coll[Byte]] the N header bytes, oldest first,
  //                3 the proof looking up header 0's parent in R5,
  //                4 AvlTree the parent's chain tree,
  //                5 Coll[Coll[Byte]] N proofs, each inserting header i into the
  //                  chain tree as it stood after header i - 1 (the parent's, for 0),
  //                6 one proof inserting all N rows into R5,
  //                7 Coll[Coll[Byte]] the N cumulative works, each as BigInt.toBytes,
  //                8 Coll[Coll[Byte]] the N chain-tree digests, header i's after
  //                  its insert. Variable 2 is not used.
  //   Checked here: N is at least 1 and variables 5, 7 and 8 each hold N entries;
  //   header 0's parent is in R5, however far below the tip it is, and
  //   variable 4 has that parent's recorded digest and R4's settings; each header
  //   hashes to its id, passes Ergo's proof-of-work check, is given as its own
  //   serialisation with version at least 2, has the one before it as parent and is
  //   one higher, keeps its difficulty in bounds, and has its given work (exactly the
  //   work's toBytes) and digest right; R5 gains exactly the N rows; R4 and R6 to R8
  //   move to the last header if its work beats R8, else stay as they are; same script
  //   and tokens, value down by at most the reward, creation height within FRESH blocks
  //   of now, no register above R8.
  //
  // Nuance: a batch that does not beat the tip is still recorded in R5, so a competing
  // branch can be built up over several transactions until it overtakes. The old
  // branch's headers then leave the best chain but stay in R5. A header already in R5
  // cannot be added again: inserting a key already in a tree fails, and the whole
  // batch with it.
  //////////////////////////////////////////////////////////

  val EPOCH        = 128L   // Ergo's difficulty epoch, in blocks
  val REWARD       = 10000000L     // 0.01 YOLO, paid at most once per tip-moving transaction
  val FLOOR        = 1000000000L   // 1 YOLO; no reward is paid if it would leave less than this
  // No reward is paid for a header whose difficulty is below this, so a fork that has
  // walked its difficulty down cannot empty the box with cheap headers. The 0 shown is a
  // placeholder with no effect; the real value must be a fraction of the difficulty at
  // the first header the relay records.
  val MIN_DIFF     = bigInt("0")
  // The successor's creation height may be at most this many blocks below HEIGHT.
  val FRESH        = 80

  val bestChain  = SELF.R4[AvlTree].get
  val allHeaders = SELF.R5[AvlTree].get
  val tipHeight  = SELF.R6[Int].get
  val tipId      = SELF.R7[Coll[Byte]].get
  val tipWork    = SELF.R8[BigInt].get
  val out        = OUTPUTS(0)

  val hbs         = getVar[Coll[Coll[Byte]]](1).get
  val parentChain = getVar[AvlTree](4).get
  val chainProofs = getVar[Coll[Coll[Byte]]](5).get
  val works       = getVar[Coll[Coll[Byte]]](7).get
  val digests     = getVar[Coll[Coll[Byte]]](8).get
  val n           = hbs.size
  val hdrs        = hbs.map({ (b: Coll[Byte]) => Global.deserializeTo[Header](b) })
  val ids         = hbs.map({ (b: Coll[Byte]) => blake2b256(b) })

  // The parent of header 0 is a header this relay already holds.
  // There is no limit on how far below the tip a parent may be. A header on an old
  // branch still needs real proof of work, is recorded in R5 only, and moves the tip
  // only if its branch has strictly more work. A limit of any size would let a fork
  // that got that far ahead shut the heavier chain out for good.
  // The tree given in variable 4 must be that parent's chain tree: its digest is the one in
  // the parent's R5 row, and its enabled operations, key length and value length are R4's.
  val parentData        = allHeaders.get(hdrs(0).parentId, getVar[Coll[Byte]](3).get).get
  val parentHeight      = byteArrayToLong(parentData.slice(0, 8))
  val parentNbits       = byteArrayToLong(parentData.slice(8, 16))
  val parentCumWork     = byteArrayToBigInt(parentData.slice(49, parentData.size))
  val startOk = n > 0 && chainProofs.size == n && works.size == n && digests.size == n &&
                parentChain.digest == parentData.slice(16, 49) &&
                parentChain.enabledOperations == bestChain.enabledOperations &&
                parentChain.keyLength == bestChain.keyLength &&
                parentChain.valueLengthOpt == bestChain.valueLengthOpt

  // Every header in the batch, against the one before it (header 0 against the parent).
  // For header 0 the parent-id test below compares its parent id with itself; its link
  // to the parent is the R5 lookup above, which is keyed by that parent id.
  val eachOk = hbs.indices.forall({ (i: Int) =>
    val h        = hdrs(i)
    val prevId   = if (i == 0) h.parentId else ids(i - 1)
    val prevH    = if (i == 0) parentHeight else hdrs(i - 1).height.toLong
    val prevNb   = if (i == 0) parentNbits else hdrs(i - 1).nBits
    val prevWork = if (i == 0) parentCumWork else byteArrayToBigInt(works(i - 1))
    // After header 0 the tree to insert into is the parent's chain tree carrying the
    // previous header's digest, which the step before checked.
    val prevTree = if (i == 0) parentChain else parentChain.updateDigest(digests(i - 1))
    val diff     = Global.decodeNbits(h.nBits)
    val prevDiff = Global.decodeNbits(prevNb)
    // Inside an epoch the difficulty may not change, compared decoded as the node does:
    // several nBits encode the same difficulty and the node accepts any of them. When the
    // previous height is a multiple of EPOCH it may rise to at most 1.5x and fall to no
    // less than half (as rounded through nBits); the exact retarget is not recomputed.
    val diffOk   = if (prevH % EPOCH != 0L) diff == prevDiff
                   else diff * 2 <= prevDiff * 3 && diff >= Global.decodeNbits(Global.encodeNbits(prevDiff / 2))
    val inserted = prevTree.insert(Coll((ids(i), longToByteArray(h.height.toLong))), chainProofs(i)).get
    // In order: the header hashes to its id and passes Ergo's proof-of-work check; its
    // bytes are what it serialises back to and its version is at least 2 (for versions
    // 2 to 4 the parser skips a size byte the proof of work does not cover, so the same
    // work could otherwise be recorded under a second id); it links to the one before it
    // and is one higher; its difficulty is in bounds; its given cumulative work is
    // exactly the toBytes of the previous one plus its own difficulty (the bytes are
    // stored in the row, and padding could make the row too long to prove); and its
    // given digest is the chain tree after inserting it.
    h.id == ids(i) && h.checkPow &&
      Global.serialize(h) == hbs(i) && h.version >= 2.toByte &&
      h.parentId == prevId && h.height.toLong == prevH + 1L &&
      diffOk &&
      works(i) == (prevWork + diff).toBytes &&
      inserted.digest == digests(i)
  })

  // All N rows go into the all-headers tree with one proof, built from the digests and
  // works checked above.
  val rows = hbs.indices.map({ (i: Int) =>
    (ids(i), longToByteArray(hdrs(i).height.toLong) ++ longToByteArray(hdrs(i).nBits) ++ digests(i) ++ works(i)) })
  val newAll   = allHeaders.insert(rows, getVar[Coll[Byte]](6).get).get
  val last     = hdrs(n - 1)
  val lastWork = byteArrayToBigInt(works(n - 1))
  val recordOk = out.R5[AvlTree].get == newAll

  // The tip moves once, to the last header, and only on strictly more work. R4 then
  // becomes the last header's chain tree; otherwise R4 and R6 to R8 are copied.
  val moved = lastWork > tipWork
  val tipOk = if (moved) {
    out.R4[AvlTree].get == parentChain.updateDigest(digests(n - 1)) &&
    out.R6[Int].get == last.height && out.R7[Coll[Byte]].get == ids(n - 1) && out.R8[BigInt].get == lastWork
  } else {
    out.R4[AvlTree].get == bestChain && out.R6[Int].get == tipHeight &&
    out.R7[Coll[Byte]].get == tipId && out.R8[BigInt].get == tipWork
  }

  // The box stays itself: same script, same tokens. Its value may drop by one REWARD,
  // only when the tip moves, the last header's difficulty is at least MIN_DIFF and the
  // value stays at or above FLOOR. The creation height
  // must be recent, so every update restarts the storage-rent clock. R9 must be empty: no
  // register above R8 may be set, so nobody can enlarge the box and with it the rent it owes.
  val reward = if (moved && Global.decodeNbits(last.nBits) >= MIN_DIFF && SELF.value - REWARD >= FLOOR) REWARD else 0L
  val selfOk = out.propositionBytes == SELF.propositionBytes && out.tokens == SELF.tokens &&
               out.value >= SELF.value - reward && out.creationInfo._1 >= HEIGHT - FRESH &&
               out.R9[Coll[Byte]].isEmpty

  sigmaProp(startOk && eachOk && recordOk && tipOk && selfOk)
}
