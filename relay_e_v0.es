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
  //   tokens         carried unchanged. pool_v0.es recognises this box by tokens(0)
  //                  being its RELAY_NFT; this script does not check it.
  //   R4 AvlTree     the best chain: header id -> height (8 bytes), for each recorded
  //                  header on the chain that ends at the tip.
  //   R5 AvlTree     every recorded header, on the best chain or not: header id ->
  //                  height (8) ++ nBits (8) ++ digest of that header's chain tree (33)
  //                  ++ its cumulative work (the remaining bytes).
  //   R6 Int         the tip's height.
  //   R7 Coll[Byte]  the tip's header id.
  //   R8 BigInt      the tip's cumulative work: the sum of the difficulties on its chain.
  //   pool_v0.es reads R4, R5 (cumulative work from byte 49 on), R6 and R8.
  //
  // Submit a header (no signature; the only way to spend this box):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   data inputs  none.
  //   context      1 the new header's bytes, 3 proof of the parent's row in R5,
  //                4 the parent's chain tree, 5 proof for inserting the new header into
  //                that tree, 6 proof for inserting its row into R5, 7 its cumulative
  //                work as bytes. Variable 2 is not read.
  //   Checked here: the header's id is blake2b256 of its bytes and its proof of work
  //   holds; its height is below 2,457,600; its parent is in R5, exactly one height
  //   below it and at most PARENT_DEPTH below the tip; its difficulty is within bounds
  //   of the parent's; R5 gains exactly its row; R4, R6, R7 and R8 move to it if its
  //   cumulative work beats R8, else stay unchanged; the successor keeps the script
  //   and tokens, holds no less than this box's value less any reward, and has a
  //   creation height within FRESH blocks of HEIGHT.
  //
  // Nuance: forks are recorded as well, so a heavier fork can later take the tip and
  // replace R4 with its own chain tree; a header can leave R4 that way. An AVL insert
  // fails on a key already present, so no header is recorded twice.
  //////////////////////////////////////////////////////////

  val EPOCH        = 64L    // blocks in one difficulty period
  val PARENT_DEPTH = 720L   // a parent may be at most this far below the tip
  // Paid out of the box when a header moves the tip; the script does not say to whom.
  // 10000000 nanoERG is 0.01 ERG, a placeholder; the size is set at deployment.
  val REWARD       = 10000000L
  // The box never pays a reward that would take it below this, so a reward alone
  // never drains it.
  val FLOOR        = 1000000000L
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
  //    height / 4, not the height itself. N, the Autolykos2 table size, is fixed at
  //    2^26 (67108864), the right value only while that input is below 614,400, so
  //    taller headers are refused. q is the order of the secp256k1 group; the hit must
  //    be at most q divided by the difficulty.
  val hb       = getVar[Coll[Byte]](1).get
  val hdr      = Global.deserializeTo[Header](hb)
  val id       = blake2b256(hb)
  val ph       = hdr.height / 4
  // The message is the header without its last 41 bytes, the 33-byte key and the
  // 8-byte nonce; the nonce is the last 8 bytes.
  val msg      = blake2b256(hb.slice(0, hb.size - 41))
  val hit      = Global.powHit(32, msg, hb.slice(hb.size - 8, hb.size), longToByteArray(ph.toLong).slice(4, 8), 67108864)
  val q        = unsignedBigInt("115792089237316195423570985008687907852837564279074904382605163141518161494337")
  val validPow = hdr.id == id && ph < 614400 && hit <= q / Global.decodeNbits(hdr.nBits).toUnsigned
  val diff     = Global.decodeNbits(hdr.nBits)       // difficulty, used as this header's work

  // 2. The parent is a header this relay already holds; its R5 row is unpacked.
  val parentData        = allHeaders.get(hdr.parentId, getVar[Coll[Byte]](3).get).get
  val parentHeight      = byteArrayToLong(parentData.slice(0, 8))
  val parentNbits       = byteArrayToLong(parentData.slice(8, 16))
  val parentChainDigest = parentData.slice(16, 49)
  val parentCumWork     = byteArrayToBigInt(parentData.slice(49, parentData.size))
  val parentDiff        = Global.decodeNbits(parentNbits)

  // The header sits one above its parent, and the parent is at most PARENT_DEPTH below
  // the tip, so a fork cannot be started from deep in the record.
  val heightOk = hdr.height.toLong == parentHeight + 1L && parentHeight + PARENT_DEPTH >= tipHeight.toLong

  // 3. Difficulty bound. When the parent's height is not a multiple of EPOCH, nBits
  //    must equal the parent's. When it is, the difficulty may rise to at most 1.5
  //    times the parent's and fall to no less than half of it, the half rounded
  //    through the nBits encoding. The exact retarget is not recomputed; only the
  //    bound is checked.
  val diffOk = if (parentHeight % EPOCH != 0L) {
    hdr.nBits == parentNbits
  } else {
    diff * 2 <= parentDiff * 3 && diff >= Global.decodeNbits(Global.encodeNbits(parentDiff / 2))
  }

  // 4. Record the header: extend the parent's chain tree, and add a row to the
  //    all-headers tree. The tree in context 4 must be the parent's (its digest is the
  //    one in the parent's row) with R4's flags, key length and value length. The bytes
  //    in context 7 need only decode to the parent's cumulative work plus this header's
  //    difficulty.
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
                 byteArrayToBigInt(cumWorkBytes) == cumWork &&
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
  //    REWARD, and only when this header moves the tip and the box stays at or above
  //    FLOOR. Anyone may add value while submitting. The creation height must be
  //    current: every update then restarts the storage-rent clock, and nobody can keep
  //    the box looking old so that rent falls due.
  val reward = if (cumWork > tipWork && SELF.value - REWARD >= FLOOR) REWARD else 0L
  val selfOk = out.propositionBytes == SELF.propositionBytes &&
               out.tokens == SELF.tokens &&
               out.value >= SELF.value - reward &&
               out.creationInfo._1 >= HEIGHT - FRESH

  sigmaProp(validPow && heightOk && diffOk && recordOk && tipOk && selfOk)
}
