{
  //////////////////////////////////////////////////////////
  // relay_e_mainnet_v0.es — YOLO's block headers, recorded on Ergo
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  // Based on kushti's Bitcoin relay, BtcRelay.es in ross-weir/ergohack-sidechain (CC0).
  //
  // A box on Ergo that keeps a record of YOLO block headers, so that a contract on Ergo
  // can learn that a YOLO block exists and how much work sits on top of it. Anyone may
  // submit a YOLO header whose parent is already recorded here. The script checks the
  // header's proof of work and difficulty, adds it to the record, and moves the tip to
  // it when it brings strictly more total work than the current tip. pool_v0.es reads
  // this box as a data input to prove that the Vault on YOLO recorded a lock.
  //
  // Box:
  //   value          nanoERG. May fall by REWARD on a header that moves the tip, and only
  //                  if the box keeps at least FLOOR; otherwise it may not fall. REWARD is
  //                  0, so the value never falls. Anyone may add to it.
  //   tokens         carried unchanged. pool_v0.es recognises this box by tokens(0) being
  //                  its RELAY_NFT; this script does not check it.
  //   R4 AvlTree     best chain: header id -> height (8 bytes), for the headers on the
  //                  tip's branch. pool_v0.es looks a header up here.
  //   R5 AvlTree     all headers, on every branch: header id -> height (8) ++ nBits (8)
  //                  ++ digest of that header's chain tree (33) ++ cumulative work.
  //                  pool_v0.es reads bytes 49 onward as the header's cumulative work.
  //   R6 Int         tip height. pool_v0.es sizes its claim cap from it.
  //   R7 Coll[Byte]  tip id.
  //   R8 BigInt      tip cumulative work: the sum of the difficulties of the headers on
  //                  the tip's branch. pool_v0.es subtracts a header's own from it.
  //
  // Submit a header (no signature; the only path):
  //   inputs       this box, plus whatever pays the fee or adds value.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   data inputs  none.
  //   context      1 the new header's bytes, 3 proof of the parent's row in R5,
  //                4 the parent's chain tree, 5 proof for inserting the new header into
  //                that tree, 6 proof for inserting its row into R5, 7 its cumulative
  //                work as bytes. Variable 2 is not read.
  //   Checked here: the header's id is the hash of its bytes and its proof of work meets
  //   its own nBits; height / 4 is below 614,400; its height is one above the parent's,
  //   and the parent is at most PARENT_DEPTH below the tip; nBits is unchanged inside a
  //   difficulty period and moves within the bound after one; the given tree is the
  //   parent's chain tree; R5 gains exactly the new row; the tip fields move to this
  //   header on strictly more work and are otherwise unchanged; same script and tokens;
  //   creation height within FRESH blocks of HEIGHT.
  //
  // Nuance: each header's chain tree is its parent's plus itself, so it holds exactly
  // that header's branch. Only the tip's tree sits in R4; every other branch is kept as
  // a digest in R5, and whoever extends it supplies the full tree. When a branch
  // overtakes the tip, R4 becomes that branch's tree, so a header that fell off the best
  // chain drops out of R4. The box's starting rows are not checked by this script.
  //////////////////////////////////////////////////////////

  val EPOCH        = 64L    // YOLO's difficulty period, in blocks
  val PARENT_DEPTH = 720L   // a parent may be at most this far below the tip
  val REWARD       = 0L            // nanoERG the box may give up per tip move
  val FLOOR        = 10000000L     // 0.01 ERG, the least the box may keep after a reward
  val FRESH        = 80            // how far the successor's creation height may lag

  val bestChain  = SELF.R4[AvlTree].get
  val allHeaders = SELF.R5[AvlTree].get
  val tipHeight  = SELF.R6[Int].get
  val tipId      = SELF.R7[Coll[Byte]].get
  val tipWork    = SELF.R8[BigInt].get
  val out        = OUTPUTS(0)

  // 1. The header parses, its id is the hash of the bytes given, and its proof of work is
  //    valid under YOLO's rule: Autolykos2 with height / 4 as the height input. That is
  //    why the hit is computed here with Global.powHit rather than by Header.checkPow,
  //    which applies Ergo's own rule.
  val hb       = getVar[Coll[Byte]](1).get
  val hdr      = Global.deserializeTo[Header](hb)
  val id       = blake2b256(hb)
  val ph       = hdr.height / 4
  // The message is the header without its last 41 bytes, the 33-byte key and 8-byte nonce.
  val msg      = blake2b256(hb.slice(0, hb.size - 41))
  // powHit arguments: k = 32, the message, the nonce (last 8 bytes), height / 4 as 4
  // bytes, and the table size N fixed at 2^26 (67,108,864).
  val hit      = Global.powHit(32, msg, hb.slice(hb.size - 8, hb.size), longToByteArray(ph.toLong).slice(4, 8), 67108864)
  // q is the order of the secp256k1 group; the hit must be at most q / difficulty.
  val q        = unsignedBigInt("115792089237316195423570985008687907852837564279074904382605163141518161494337")
  // ph < 614400 keeps the relay to the heights where N is still 2^26; any header at
  // height / 4 of 614,400 or more is refused.
  val validPow = hdr.id == id && ph < 614400 && hit <= q / Global.decodeNbits(hdr.nBits).toUnsigned
  val diff     = Global.decodeNbits(hdr.nBits)       // difficulty, used as this header's work

  // 2. The parent is a header this relay already holds: its row in R5 gives its height,
  //    nBits, chain-tree digest and cumulative work.
  val parentData        = allHeaders.get(hdr.parentId, getVar[Coll[Byte]](3).get).get
  val parentHeight      = byteArrayToLong(parentData.slice(0, 8))
  val parentNbits       = byteArrayToLong(parentData.slice(8, 16))
  val parentChainDigest = parentData.slice(16, 49)
  val parentCumWork     = byteArrayToBigInt(parentData.slice(49, parentData.size))
  val parentDiff        = Global.decodeNbits(parentNbits)

  // One block above the parent, and the parent no more than PARENT_DEPTH below the tip,
  // so a branch that far behind can no longer be extended.
  val heightOk = hdr.height.toLong == parentHeight + 1L && parentHeight + PARENT_DEPTH >= tipHeight.toLong

  // 3. Difficulty bound. Inside a period the difficulty may not change. On the block after
  //    a period boundary (a parent height that is a multiple of EPOCH) it may rise to at
  //    most 1.5 times and fall to no less than half the parent's. The exact retarget is
  //    not recomputed, and an unchanged difficulty is always inside the bound. The half
  //    is passed through the nBits encoding so it is compared at nBits precision.
  val diffOk = if (parentHeight % EPOCH != 0L) {
    hdr.nBits == parentNbits
  } else {
    diff * 2 <= parentDiff * 3 && diff >= Global.decodeNbits(Global.encodeNbits(parentDiff / 2))
  }

  // 4. Record the header: extend the parent's chain tree, and add a row to the
  //    all-headers tree. The supplied tree must match the digest in the parent's row and
  //    have the same flags and key length as R4. Inserting an id already in R5 fails, so
  //    no header is recorded twice.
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
                 byteArrayToBigInt(cumWorkBytes) == cumWork &&
                 out.R5[AvlTree].get == newAllHeaders

  // 5. The tip moves only on strictly more work. Otherwise every tip field stays as it was.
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

  // 6. The box stays itself: same script, same tokens. Its value may drop by one reward,
  //    and only when this header moves the tip and the box keeps at least FLOOR. Anyone
  //    may add value while submitting. The creation height must be recent, so every
  //    update restarts the storage-rent clock and nobody can keep the box looking old
  //    so that rent falls due.
  val reward = if (cumWork > tipWork && SELF.value - REWARD >= FLOOR) REWARD else 0L
  val selfOk = out.propositionBytes == SELF.propositionBytes &&
               out.tokens == SELF.tokens &&
               out.value >= SELF.value - reward &&
               out.creationInfo._1 >= HEIGHT - FRESH

  sigmaProp(validPow && heightOk && diffOk && recordOk && tipOk && selfOk)
}
