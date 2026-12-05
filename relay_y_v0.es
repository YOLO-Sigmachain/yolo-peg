{
  //////////////////////////////////////////////////////////
  // relay_y_v0.es — the record of Ergo block headers kept on YOLO
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  // Based on kushti's Bitcoin relay, BtcRelay.es in ross-weir/ergohack-sidechain (CC0).
  //
  // The box on YOLO that follows Ergo's chain. Anyone may hand it one Ergo block header
  // at a time; the script checks the header's proof of work, that its parent is already
  // recorded here and that its difficulty moved within a bound, then records it. Every
  // accepted header gets a row in R5, forks included. Each header also has a chain tree:
  // a tree of the ids of that header and its recorded ancestors. The best chain is the
  // one with the most cumulative work (the sum of each header's difficulty); its tip is
  // kept in R6 to R8 and its chain tree in R4. vault_v0.es reads this box as a data input
  // to prove an Ergo header is on the best chain with enough work on top of it, and from
  // there that a box was in Ergo's state at that header. A small reward is paid out of
  // the box to whoever moves the tip.
  //
  // Box:
  //   value          nanoYOLO. May fall by REWARD on an update that moves the tip, and
  //                  only while it stays at or above FLOOR; otherwise it may not fall.
  //   tokens         carried unchanged. vault_v0.es recognises this box by tokens(0)
  //                  being its RELAY_NFT; this script does not check it.
  //   R4 AvlTree     the tip's chain tree: header id -> height (8 bytes), for the tip and
  //                  each recorded ancestor. vault_v0.es looks a header up here.
  //   R5 AvlTree     every header recorded: header id -> height (8) ++ nBits (8, as the
  //                  header carries it) ++ the digest of that header's chain tree (33) ++
  //                  cumulative work (its BigInt.toBytes, at most 32 bytes).
  //                  vault_v0.es reads bytes 49 onward as the header's cumulative work.
  //   R6 Int         the tip's height.
  //   R7 Coll[Byte]  the tip's header id.
  //   R8 BigInt      the tip's cumulative work. vault_v0.es subtracts a header's own
  //                  cumulative work from it to measure the work on top of that header.
  //   R9             must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //
  // Add a header (no signature):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free. The reward is simply
  //                value the transaction may take out of this box.
  //   data inputs  none.
  //   context      1 the Ergo header bytes, 3 proof of the parent's row in R5, 4 the
  //                parent's chain tree, 5 proof for inserting the header into that tree,
  //                6 proof for inserting the header's row into R5, 7 the header's
  //                cumulative work as BigInt.toBytes. Variable 2 is not read.
  //   Checked here: the header's id is the blake2b256 of its bytes and its proof of
  //   work is valid; the bytes are the header's own serialisation and its version is at
  //   least 2; its parent has a row in R5, its height is the parent's plus one,
  //   however far below the tip the parent is; its difficulty keeps to the
  //   bound in step 3; variable 7 is exactly the new cumulative work's toBytes; the
  //   successor's R5 is R5 plus the new row; if the new cumulative
  //   work beats R8, R4 becomes the header's chain tree and R6 to R8 its height, id and
  //   work, otherwise R4 and R6 to R8 are unchanged; same script and tokens, value no
  //   lower than allowed, creation height within FRESH blocks of now, no register above
  //   R8.
  //
  // Nuance: a header on a losing fork is still recorded in R5 with its own chain digest,
  // so if that fork later has the most work, one update replaces R4 with the fork's
  // whole chain tree. Every header needs its parent in R5, so the box has to be created
  // with at least one header already recorded.
  //////////////////////////////////////////////////////////

  val EPOCH        = 128L   // the length of Ergo's difficulty epoch, in blocks
  // REWARD: nanoYOLO paid to whoever moves the tip. The value shown is a placeholder; the
  // real one is whatever reward is meant to be paid per tip move.
  // FLOOR: nanoYOLO. The reward is never paid if it would take the box below this, so the box
  // always keeps value of its own to cover storage rent.
  val REWARD       = 10000000L
  val FLOOR        = 1000000000L
  // No reward is paid for a header whose difficulty is below this, so a fork that has
  // walked its difficulty down cannot empty the box with cheap headers. 0 is a
  // placeholder with no effect; the real value must be a fraction of the difficulty at
  // the first header.
  val MIN_DIFF     = bigInt("0")
  val FRESH        = 80            // successor's creation height: within this many blocks of now

  val bestChain  = SELF.R4[AvlTree].get
  val allHeaders = SELF.R5[AvlTree].get
  val tipHeight  = SELF.R6[Int].get
  val tipId      = SELF.R7[Coll[Byte]].get
  val tipWork    = SELF.R8[BigInt].get
  val out        = OUTPUTS(0)

  // 1. The header parses, its id is the hash of the bytes given, and its proof of work is
  //    valid.
  val hb       = getVar[Coll[Byte]](1).get
  val hdr      = Global.deserializeTo[Header](hb)
  val id       = blake2b256(hb)
  val validPow = hdr.id == id && hdr.checkPow
  val diff     = Global.decodeNbits(hdr.nBits)       // difficulty, counted as this header's work
  // The bytes must be exactly what the parsed header serialises back to, and the version
  // at least 2. For versions 2 to 4 the parser skips one size byte that the proof of work
  // does not cover; without this check the same work could be recorded under a second id.
  val canonical = Global.serialize(hdr) == hb && hdr.version >= 2.toByte

  // 2. The parent is a header this relay already holds; its row in R5 gives its height,
  //    nBits, chain digest and cumulative work.
  val parentData        = allHeaders.get(hdr.parentId, getVar[Coll[Byte]](3).get).get
  val parentHeight      = byteArrayToLong(parentData.slice(0, 8))
  val parentNbits       = byteArrayToLong(parentData.slice(8, 16))
  val parentChainDigest = parentData.slice(16, 49)
  val parentCumWork     = byteArrayToBigInt(parentData.slice(49, parentData.size))
  val parentDiff        = Global.decodeNbits(parentNbits)

  // One above the parent.
  // There is no limit on how far below the tip a parent may be. A header on an old
  // branch still needs real proof of work, is recorded in R5 only, and moves the tip
  // only if its branch has strictly more work. A limit of any size would let a fork
  // that got that far ahead shut the heavier chain out for good.
  val heightOk = hdr.height.toLong == parentHeight + 1L

  // 3. Difficulty bound. Unless the parent's height is a multiple of EPOCH, the difficulty
  //    must equal the parent's. The decoded values are compared, as the node does: several
  //    nBits encode the same difficulty, and the node accepts any of them. On the header
  //    after such a parent, the difficulty may be at most 1.5
  //    times the parent's and at least half of it. The half goes through encodeNbits and
  //    back, so it is compared at the precision nBits can hold. Only this band is checked;
  //    the exact retarget is not recomputed.
  val diffOk = if (parentHeight % EPOCH != 0L) {
    diff == parentDiff
  } else {
    diff * 2 <= parentDiff * 3 && diff >= Global.decodeNbits(Global.encodeNbits(parentDiff / 2))
  }

  // 4. Record the header: extend the parent's chain tree, and add a row to the all-headers
  //    tree. Inserting an id already in R5 fails, so a header is recorded only once.
  val cumWork       = parentCumWork + diff
  val cumWorkBytes  = getVar[Coll[Byte]](7).get
  val heightBytes   = longToByteArray(hdr.height.toLong)
  val parentChain   = getVar[AvlTree](4).get
  val newChain      = parentChain.insert(Coll((id, heightBytes)), getVar[Coll[Byte]](5).get).get
  val allRow        = (id, heightBytes ++ longToByteArray(hdr.nBits) ++ newChain.digest ++ cumWorkBytes)
  val newAllHeaders = allHeaders.insert(Coll(allRow), getVar[Coll[Byte]](6).get).get

  // The supplied tree must be the parent's own chain tree: its digest is the one in the
  // parent's row, and its flags, key length and value length match R4's. The cumulative
  // work bytes must be exactly cumWork.toBytes: they are stored in the row, and padded
  // bytes could make the row too long to prove, so no child could ever be added.
  val recordOk = parentChain.digest == parentChainDigest &&
                 parentChain.enabledOperations == bestChain.enabledOperations &&
                 parentChain.keyLength == bestChain.keyLength &&
                 parentChain.valueLengthOpt == bestChain.valueLengthOpt &&
                 cumWorkBytes == cumWork.toBytes &&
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

  // 6. The box stays itself: same script, same tokens. Its value may drop by one REWARD,
  //    and only when this header moves the tip, its difficulty is at least MIN_DIFF and
  //    the box stays at or above FLOOR.
  //    Anyone may add value while submitting. The creation height must be recent: every
  //    update then restarts the storage-rent clock, and nobody can keep the box looking
  //    old so that rent falls due. R9 must be empty: no register above R8 may be set, so
  //    nobody can enlarge the box and with it the rent it owes.
  val reward = if (cumWork > tipWork && diff >= MIN_DIFF && SELF.value - REWARD >= FLOOR) REWARD else 0L
  val selfOk = out.propositionBytes == SELF.propositionBytes &&
               out.tokens == SELF.tokens &&
               out.value >= SELF.value - reward &&
               out.creationInfo._1 >= HEIGHT - FRESH &&
               out.R9[Coll[Byte]].isEmpty

  sigmaProp(validPow && canonical && heightOk && diffOk && recordOk && tipOk && selfOk)
}
