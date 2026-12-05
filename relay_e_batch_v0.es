{
  //////////////////////////////////////////////////////////
  // relay_e_batch_v0.es — YOLO block headers recorded on Ergo, N at a time
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // A box on Ergo that keeps a record of YOLO's block headers, so that a contract on Ergo
  // can check that a YOLO block exists and how much work has been done on top of it.
  // pool_v0.es, the Ergo side of the YOLO/Ergo peg, reads this box as a data input to
  // prove that a YOLO header is final. Anyone may extend the record, with no signature,
  // by submitting N consecutive YOLO headers in one transaction. Each must carry valid
  // YOLO proof of work and link to the one before it, and the first must link to a
  // header the box already holds. Every header submitted is recorded, whether or not it
  // is on the best chain; the tip moves, to the last header of the batch, only when that
  // header has strictly more cumulative work than the current tip. relay_e_v0.es is the
  // one-header-at-a-time version, with the same box layout and the same rules.
  //
  // Box:
  //   value          nanoERG. May fall by at most REWARD, and only when a batch moves
  //                  the tip and the box would still hold at least FLOOR; anyone may
  //                  add to it.
  //   tokens         carried unchanged. pool_v0.es recognises this box by tokens(0)
  //                  being its RELAY_NFT; this script does not check which tokens.
  //   R4 AvlTree     the best chain: the tip's chain tree, header id -> height (8 bytes),
  //                  for every header the box holds on the tip's line of ancestors.
  //   R5 AvlTree     all headers: header id -> height (8) ++ nBits (8, as the header
  //                  carries it) ++ that header's chain-tree digest (33) ++ its cumulative
  //                  work (the remaining bytes: its BigInt.toBytes, at most 32 bytes).
  //   R6 Int         the tip's height.
  //   R7 Coll[Byte]  the tip's header id.
  //   R8 BigInt      the tip's cumulative work.
  //   R9             must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //   A header's chain tree is its parent's chain tree with the header added; R5 keeps
  //   only its digest. A header's cumulative work is its parent's plus its own
  //   difficulty. pool_v0.es reads R4 to see a header is on the best chain, R5 from
  //   byte 49 for that header's work, and R8 for the tip's work.
  //
  // Extend, N headers (no signature):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   data inputs  none.
  //   context      1 the N header bytes, oldest first,
  //                3 proof of the row in R5 of header 0's parent,
  //                4 that parent's chain tree,
  //                5 N proofs: proof i inserts header i into the chain tree as it stood
  //                  after header i - 1 (for header 0, the parent's tree),
  //                6 one proof inserting all N rows into R5,
  //                7 N cumulative works, each as BigInt.toBytes,
  //                8 N chain-tree digests: digest i is the tree after header i.
  //   Checked here: N is at least 1 and variables 5, 7 and 8 hold N entries each; header
  //   0's parent is in R5, however far below the tip it is; the given parent tree has
  //   the parent's digest and R4's flags, key length and value length; every header
  //   hashes to its id, passes YOLO's proof of work, is given as its own serialisation
  //   with version at least 2, is the child of the header before it at one height
  //   above, keeps the difficulty bound, and has the work (exactly the work's toBytes)
  //   and digest given for it; R5 gains exactly the N rows; R4 and R6 to R8 move to
  //   the last header if its work beats R8, and are unchanged otherwise; same script and
  //   tokens, value no lower than this box's less any reward, creation height no more
  //   than FRESH blocks below HEIGHT, no register above R8.
  //
  // Nuance: inserting a key already in an AvlTree fails, so a header the box holds
  // cannot be submitted again, nor appear twice in a batch. A batch earns one REWARD
  // however many headers it holds; this script does not say which output receives it.
  //////////////////////////////////////////////////////////
  val EPOCH        = 64L    // YOLO's difficulty period
  // The order of the secp256k1 group. A header's target is q divided by its difficulty.
  val q            = unsignedBigInt("115792089237316195423570985008687907852837564279074904382605163141518161494337")
  // nanoERG the box may give up when a batch moves the tip (0.01 ERG).
  val REWARD       = 10000000L
  // No reward is paid if it would leave the box below this (5 ERG). A box that holds
  // less than this to begin with is never paid a reward.
  val FLOOR        = 5000000000L
  // No reward is paid when the batch's last header has a difficulty below this, so a
  // fork that has walked its difficulty down cannot empty the box with cheap headers.
  // 0 is a placeholder with no effect; the real value must be a difficulty.
  val MIN_DIFF     = bigInt("0")
  // YOLO's proof-of-work height, the height Autolykos2 is given in place of the
  // header's own: POW_OFFSET + height / POW_DIVISOR, integer division. It picks N from
  // N_TABLE and goes into the hit as 4 bytes. At height 0 it is 1,527,810, entry 18
  // (N = 161,503,965); the next entry starts at height 262,080.
  val POW_OFFSET   = 1527810
  val POW_DIVISOR  = 32
  // Autolykos2's table size N at each step of its schedule, by proof-of-work height:
  // 2^26 below 614,400, then 5% more (the previous N / 100 * 105) at 614,400 and at
  // every 51,200 after it, up to 4,198,400. Entry 0 is 2^26 and entry 71, the last, is
  // 2,143,944,600.
  val N_TABLE = Coll(
    67108864, 70464240, 73987410, 77686770, 81571035, 85649550,
    89931975, 94428495, 99149820, 104107290, 109312560, 114778125,
    120517005, 126542850, 132869940, 139513395, 146488965, 153813345,
    161503965, 169579095, 178057950, 186960795, 196308735, 206124135,
    216430305, 227251815, 238614390, 250545015, 263072250, 276225810,
    290037090, 304538850, 319765740, 335753985, 352541595, 370168575,
    388676925, 408110745, 428516235, 449942010, 472439100, 496061055,
    520864050, 546907200, 574252560, 602965125, 633113355, 664768965,
    698007345, 732907665, 769552980, 808030545, 848432025, 890853600,
    935396280, 982166010, 1031274300, 1082838015, 1136979900, 1193828895,
    1253520240, 1316196210, 1382006010, 1451106300, 1523661615, 1599844680,
    1679836830, 1763828640, 1852020030, 1944621000, 2041852050, 2143944600)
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

  // The parent of header 0 is a header this box already holds.
  // There is no limit on how far below the tip a parent may be. A header on an old
  // branch still needs real proof of work, and moves the tip only if its branch has
  // strictly more work. A limit of any size would let a fork that got that far ahead
  // shut a heavier chain out for good.
  // The given parent tree must have the digest stored in the parent's row, and R4's flags,
  // key length and value length: the digest alone does not fix a tree's settings.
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
  // For i above 0 the tree before header i is rebuilt from digest i - 1, which was
  // itself checked as the result of inserting header i - 1.
  val eachOk = hbs.indices.forall({ (i: Int) =>
    val h        = hdrs(i)
    val prevId   = if (i == 0) h.parentId else ids(i - 1)
    val prevH    = if (i == 0) parentHeight else hdrs(i - 1).height.toLong
    val prevNb   = if (i == 0) parentNbits else hdrs(i - 1).nBits
    val prevWork = if (i == 0) parentCumWork else byteArrayToBigInt(works(i - 1))
    val prevTree = if (i == 0) parentChain else parentChain.updateDigest(digests(i - 1))
    val diff     = Global.decodeNbits(h.nBits)
    val prevDiff = Global.decodeNbits(prevNb)
    // Inside a difficulty period the difficulty may not change, compared decoded as the
    // node does: several nBits encode the same difficulty and the node accepts any of
    // them. On the header after a period
    // boundary (the one before it at a multiple of EPOCH) difficulty may rise at most
    // 1.5x and fall at most to half, the half rounded as nBits would carry it. The
    // exact retarget is not recomputed; this is only a bound.
    val diffOk   = if (prevH % EPOCH != 0L) diff == prevDiff
                   else diff * 2 <= prevDiff * 3 && diff >= Global.decodeNbits(Global.encodeNbits(prevDiff / 2))
    val inserted = prevTree.insert(Coll((ids(i), longToByteArray(h.height.toLong))), chainProofs(i)).get
    // YOLO's proof of work is Autolykos2 with the proof-of-work height ph as its height
    // input. The message is the header without its last 41 bytes (the miner's 33-byte
    // key and the 8-byte nonce), the nonce is the last 8 bytes, and ph goes in as 4
    // bytes. The table size N is read from N_TABLE at the step ph has reached.
    val ph       = POW_OFFSET + h.height / POW_DIVISOR
    val hb       = hbs(i)
    val nStep    = if (ph < 614400) 0 else ((if (ph < 4198400) ph else 4198400) - 614400) / 51200 + 1
    val hit      = Global.powHit(32, blake2b256(hb.slice(0, hb.size - 41)), hb.slice(hb.size - 8, hb.size), longToByteArray(ph.toLong).slice(4, 8), N_TABLE(nStep))
    // The parsed header's id must be the hash of the bytes given, and its hit within
    // the target. The bytes must be what the header serialises back to and its version
    // at least 2: only then are the slices above the message and nonce the node checks.
    // The cumulative work must be exactly its toBytes: the bytes are stored in the row,
    // and padding could make the row too long to prove, so no child could be added.
    h.id == ids(i) && hit < q / diff.toUnsigned &&
      Global.serialize(h) == hb && h.version >= 2.toByte &&      // canonical bytes, version
      h.parentId == prevId && h.height.toLong == prevH + 1L &&  // links to the header before it
      diffOk &&                                                  // difficulty bound
      works(i) == (prevWork + diff).toBytes &&                   // cumulative work
      inserted.digest == digests(i)                              // chain tree after this header
  })

  // All N rows into the all-headers tree with one batch proof. Each row carries the
  // digest and work just checked for its header.
  val rows = hbs.indices.map({ (i: Int) =>
    (ids(i), longToByteArray(hdrs(i).height.toLong) ++ longToByteArray(hdrs(i).nBits) ++ digests(i) ++ works(i)) })
  val newAll   = allHeaders.insert(rows, getVar[Coll[Byte]](6).get).get
  val last     = hdrs(n - 1)
  val lastWork = byteArrayToBigInt(works(n - 1))
  val recordOk = out.R5[AvlTree].get == newAll

  // The tip moves once, at the end, and only on strictly more work. Work rises with
  // every header, so the last header has the most. When it moves, R4 becomes the last
  // header's chain tree; otherwise every tip register stays as it was.
  val moved = lastWork > tipWork
  val tipOk = if (moved) {
    out.R4[AvlTree].get == parentChain.updateDigest(digests(n - 1)) &&
    out.R6[Int].get == last.height && out.R7[Coll[Byte]].get == ids(n - 1) && out.R8[BigInt].get == lastWork
  } else {
    out.R4[AvlTree].get == bestChain && out.R6[Int].get == tipHeight &&
    out.R7[Coll[Byte]].get == tipId && out.R8[BigInt].get == tipWork
  }

  // The box stays itself: same script, same tokens, value down by at most the reward.
  // The creation height must be recent, so every update restarts the storage-rent
  // clock. R9 must be empty: no register above R8 may be set, so nobody can enlarge the box.
  val reward = if (moved && Global.decodeNbits(last.nBits) >= MIN_DIFF && SELF.value - REWARD >= FLOOR) REWARD else 0L
  val selfOk = out.propositionBytes == SELF.propositionBytes && out.tokens == SELF.tokens &&
               out.value >= SELF.value - reward && out.creationInfo._1 >= HEIGHT - FRESH &&
               out.R9[Coll[Byte]].isEmpty

  sigmaProp(startOk && eachOk && recordOk && tipOk && selfOk)
}
