{
  //////////////////////////////////////////////////////////
  // relay_e_v0.es — the relay on Ergo that records YOLO block headers
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  // Based on kushti's Bitcoin relay, BtcRelay.es in ross-weir/ergohack-sidechain (CC0).
  //
  // A box on Ergo that keeps a record of YOLO's block headers, so that a contract on
  // Ergo can ask whether a YOLO block is on YOLO's best chain and buried deep enough.
  // Anyone may hand it one new YOLO header at a time. The script checks the header's
  // proof of work, that its parent is already recorded, and that its difficulty moved
  // within bounds, then records it. The tip (the end of the recorded chain with the
  // most work) moves to the new header only when that gives strictly more total work.
  // pool_v0.es reads this box as a data input, never spending it, to prove that a YOLO
  // header is on the best chain with enough work on top of it.
  //
  // Each recorded header has a chain tree: its parent's chain tree with the header
  // itself added, so it holds that header and every recorded ancestor. R4 is the tip's
  // chain tree; R5 keeps every header's chain-tree digest so a child can extend it.
  //
  // Box:
  //   value          nanoERG. May fall by REWARD when a header moves the tip, but never
  //                  below FLOOR; otherwise it may not fall. Anyone may add to it.
  //                  Create the box with more than FLOOR, which is meant to cover
  //                  Ergo's storage rent.
  //   tokens         carried unchanged. pool_v0.es recognises this box by tokens(0)
  //                  being its RELAY_NFT; this script does not check it.
  //   R4 AvlTree     the best chain: header id -> height (8 bytes), for each recorded
  //                  header on the chain that ends at the tip.
  //   R5 AvlTree     every recorded header, on the best chain or not: header id ->
  //                  height (8) ++ nBits (8, as the header carries it) ++ digest of that
  //                  header's chain tree (33) ++ its cumulative work (the remaining bytes,
  //                  its BigInt.toBytes, at most 32 bytes).
  //   R6 Int         the tip's height.
  //   R7 Coll[Byte]  the tip's header id.
  //   R8 BigInt      the tip's cumulative work: the sum of the difficulties on its chain.
  //   R9             must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //   pool_v0.es reads R4, R5 (cumulative work from byte 49 on) and R8.
  //
  // Submit a header (no signature; the only way to spend this box):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   data inputs  none.
  //   context      1 the new header's bytes, 3 proof of the parent's row in R5,
  //                4 the parent's chain tree, 5 proof for inserting the new header into
  //                that tree, 6 proof for inserting its row into R5, 7 its cumulative
  //                work as BigInt.toBytes. Variable 2 is not read.
  //   Checked here: the header's id is blake2b256 of its bytes and its proof of work
  //   holds; the bytes are the header's own serialisation and its version is at least
  //   2; its parent is in R5, exactly one height below it, however far below the
  //   tip that parent is; its difficulty is within bounds of the parent's; variable 7
  //   is exactly its cumulative work's toBytes; R5 gains
  //   exactly its row; R4, R6, R7 and R8 move to it if its cumulative work beats R8,
  //   else stay unchanged; the successor keeps the script and tokens, holds no less
  //   than this box's value less any reward, has a creation height within FRESH blocks
  //   of HEIGHT, and has no register above R8.
  //
  // Nuance: forks are recorded as well, so a heavier fork can later take the tip and
  // replace R4 with its own chain tree; a header can leave R4 that way. An AVL insert
  // fails on a key already present, so no header is recorded twice.
  //////////////////////////////////////////////////////////

  val EPOCH        = 64L    // blocks in one difficulty period
  // Paid out of the box when a header moves the tip; the script does not say to whom.
  // 10000000 nanoERG is 0.01 ERG; the value shown is a placeholder, not the intended size.
  val REWARD       = 10000000L
  // The box never pays a reward that would take it below this, so a reward alone
  // never drains it. 5 ERG here. It protects a box created with more than this; it
  // adds nothing to a box created with less.
  val FLOOR        = 5000000000L
  // No reward is paid for a header whose difficulty is below this, so a fork that has
  // walked its difficulty down cannot empty the box with cheap headers. 0 is a
  // placeholder with no effect; the real value must be a fraction of the difficulty at
  // the first header recorded.
  val MIN_DIFF     = bigInt("0")
  // YOLO's proof-of-work height, the height Autolykos2 is given in place of the
  // header's own: POW_OFFSET + height / POW_DIVISOR, integer division. It picks N from
  // N_TABLE and goes into the hit as 4 bytes. At height 0 it is 1,527,810, entry 18
  // (N = 161,503,965); the next entry starts at height 262,080.
  val POW_OFFSET   = 1527810
  val POW_DIVISOR  = 32
  // Autolykos2's table size N for each step of its schedule, by proof-of-work height:
  // 2^26 below 614,400, then 5% more (N / 100 * 105) at 614,400 and at every 51,200
  // after it, up to 4,198,400. Entry 0 is 2^26 and entry 71, the last, is 2,143,944,600.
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
  val FRESH        = 80            // blocks the successor's creation height may lag HEIGHT

  val bestChain  = SELF.R4[AvlTree].get
  val allHeaders = SELF.R5[AvlTree].get
  val tipHeight  = SELF.R6[Int].get
  val tipId      = SELF.R7[Coll[Byte]].get
  val tipWork    = SELF.R8[BigInt].get
  val out        = OUTPUTS(0)

  // 1. The header parses, its id is blake2b256 of the bytes given, and its proof of
  //    work meets its difficulty. The hit is Autolykos2's, computed here with
  //    Global.powHit rather than Header.checkPow, because the height input used is
  //    the proof-of-work height ph, not the height itself. N, the Autolykos2 table
  //    size, is read from N_TABLE at the step that ph has reached. q is the order of
  //    the secp256k1 group; the hit must be below q divided by the difficulty.
  val hb       = getVar[Coll[Byte]](1).get
  val hdr      = Global.deserializeTo[Header](hb)
  val id       = blake2b256(hb)
  val ph       = POW_OFFSET + hdr.height / POW_DIVISOR
  // The message is the header without its last 41 bytes, the 33-byte key and the
  // 8-byte nonce; the nonce is the last 8 bytes.
  val msg      = blake2b256(hb.slice(0, hb.size - 41))
  val nStep    = if (ph < 614400) 0 else ((if (ph < 4198400) ph else 4198400) - 614400) / 51200 + 1
  val hit      = Global.powHit(32, msg, hb.slice(hb.size - 8, hb.size), longToByteArray(ph.toLong).slice(4, 8), N_TABLE(nStep))
  val q        = unsignedBigInt("115792089237316195423570985008687907852837564279074904382605163141518161494337")
  val validPow = hdr.id == id && hit < q / Global.decodeNbits(hdr.nBits).toUnsigned
  val diff     = Global.decodeNbits(hdr.nBits)       // difficulty, used as this header's work
  // The bytes must be exactly what the parsed header serialises back to, and the version
  // at least 2. Only then are the slices above the message and nonce the node checks:
  // a skipped size byte or a version 1 solution would let work the node rejects pass.
  val canonical = Global.serialize(hdr) == hb && hdr.version >= 2.toByte

  // 2. The parent is a header this relay already holds; its R5 row is unpacked.
  val parentData        = allHeaders.get(hdr.parentId, getVar[Coll[Byte]](3).get).get
  val parentHeight      = byteArrayToLong(parentData.slice(0, 8))
  val parentNbits       = byteArrayToLong(parentData.slice(8, 16))
  val parentChainDigest = parentData.slice(16, 49)
  val parentCumWork     = byteArrayToBigInt(parentData.slice(49, parentData.size))
  val parentDiff        = Global.decodeNbits(parentNbits)

  // The header sits one above its parent.
  // There is no limit on how far below the tip a parent may be. A header on an old
  // branch still needs real proof of work, is recorded in R5 only, and moves the tip
  // only if its branch has strictly more work. A limit of any size would let a fork
  // that got that far ahead shut the heavier chain out for good.
  val heightOk = hdr.height.toLong == parentHeight + 1L

  // 3. Difficulty bound. When the parent's height is not a multiple of EPOCH, the
  //    difficulty must equal the parent's, compared decoded, as the node does: several
  //    nBits encode the same difficulty, and the node accepts any of them. When the
  //    parent's height is a multiple of EPOCH, the difficulty may rise to at most 1.5
  //    times the parent's and fall to no less than half of it, the half rounded
  //    through the nBits encoding. The exact retarget is not recomputed; only the
  //    bound is checked.
  val diffOk = if (parentHeight % EPOCH != 0L) {
    diff == parentDiff
  } else {
    diff * 2 <= parentDiff * 3 && diff >= Global.decodeNbits(Global.encodeNbits(parentDiff / 2))
  }

  // 4. Record the header: extend the parent's chain tree, and add a row to the
  //    all-headers tree. The tree in context 4 must be the parent's (its digest is the
  //    one in the parent's row) with R4's flags, key length and value length. The bytes
  //    in context 7 must be exactly cumWork.toBytes: they are stored in the row, and
  //    padded bytes could make the row too long to prove, so no child could be added.
  val cumWork       = parentCumWork + diff
  val cumWorkBytes  = getVar[Coll[Byte]](7).get
  val heightBytes   = longToByteArray(hdr.height.toLong)
  val parentChain   = getVar[AvlTree](4).get
  val newChain      = parentChain.insert(Coll((id, heightBytes)), getVar[Coll[Byte]](5).get).get
  val allRow        = (id, heightBytes ++ longToByteArray(hdr.nBits) ++ newChain.digest ++ cumWorkBytes)
  val newAllHeaders = allHeaders.insert(Coll(allRow), getVar[Coll[Byte]](6).get).get

  val recordOk = parentChain.digest == parentChainDigest &&
                 parentChain.enabledOperations == bestChain.enabledOperations &&
                 parentChain.keyLength == bestChain.keyLength &&
                 parentChain.valueLengthOpt == bestChain.valueLengthOpt &&
                 cumWorkBytes == cumWork.toBytes &&
                 out.R5[AvlTree].get == newAllHeaders

  // 5. The tip moves only on strictly more work. Otherwise every tip field stays as it
  //    was, and the header is recorded in R5 alone.
  val tipOk = if (cumWork > tipWork) {
    out.R4[AvlTree].get == newChain &&
    out.R6[Int].get == hdr.height &&
    out.R7[Coll[Byte]].get == id &&
    out.R8[BigInt].get == cumWork
  } else {
    out.R4[AvlTree].get == bestChain &&
    out.R6[Int].get == tipHeight &&
    out.R7[Coll[Byte]].get == tipId &&
    out.R8[BigInt].get == tipWork
  }

  // 6. The box stays itself: same script, same tokens. Its value may drop by one
  //    REWARD, and only when this header moves the tip, its difficulty is at least
  //    MIN_DIFF and the box stays at or above FLOOR. Anyone may add value while
  //    submitting. The creation height must be current: every update then restarts the
  //    storage-rent clock, and nobody can keep the box looking old so that rent falls due.
  //    R9 must be empty: no register above R8 may be set, so nobody can enlarge the box.
  val reward = if (cumWork > tipWork && diff >= MIN_DIFF && SELF.value - REWARD >= FLOOR) REWARD else 0L
  val selfOk = out.propositionBytes == SELF.propositionBytes &&
               out.tokens == SELF.tokens &&
               out.value >= SELF.value - reward &&
               out.creationInfo._1 >= HEIGHT - FRESH &&
               out.R9[Coll[Byte]].isEmpty

  sigmaProp(validPow && canonical && heightOk && diffOk && recordOk && tipOk && selfOk)
}
