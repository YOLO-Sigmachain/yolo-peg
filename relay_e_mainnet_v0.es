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
  //   value          nanoERG. The successor must hold at least FLOOR, which is sized to
  //                  cover Ergo's storage rent, and may fall below this box's value only
  //                  by the reward paid out. REWARD is 0, so in practice the value never
  //                  falls. Anyone may add to it. A box holding less than FLOOR has to be
  //                  topped up by whoever submits the next header.
  //   tokens         carried unchanged. pool_v0.es recognises this box by tokens(0) being
  //                  its RELAY_NFT; this script does not check it.
  //   R4 AvlTree     best chain: header id -> height (8 bytes), for the headers on the
  //                  tip's branch. pool_v0.es looks a header up here.
  //   R5 AvlTree     all headers, on every branch: header id -> height (8) ++ nBits (8,
  //                  as the header carries it) ++ digest of that header's chain tree (33)
  //                  ++ cumulative work (its BigInt.toBytes, at most 32 bytes).
  //                  pool_v0.es reads bytes 49 onward as the header's cumulative work.
  //   R6 Int         tip height.
  //   R7 Coll[Byte]  tip id.
  //   R8 BigInt      tip cumulative work: the sum of the difficulties of the headers on
  //                  the tip's branch. pool_v0.es subtracts a header's own from it.
  //   R9             must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //
  // Submit a header (no signature; the only path):
  //   inputs       this box, plus whatever pays the fee or adds value.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   data inputs  none.
  //   context      1 the new header's bytes, 3 proof of the parent's row in R5,
  //                4 the parent's chain tree, 5 proof for inserting the new header into
  //                that tree, 6 proof for inserting its row into R5, 7 its cumulative
  //                work as BigInt.toBytes. Variable 2 is not read.
  //   Checked here: the header's id is the hash of its bytes and its proof of work meets
  //   its own nBits; the bytes are the header's own serialisation and its version is at
  //   least 2; its height is one above the parent's, however far below the tip
  //   the parent is; the difficulty is unchanged inside a difficulty period and moves
  //   within the bound after one; the given tree is the
  //   parent's chain tree; variable 7 is exactly the new cumulative work's toBytes;
  //   R5 gains exactly the new row; the tip fields move to this
  //   header on strictly more work and are otherwise unchanged; same script and tokens;
  //   value falls by no more than the reward and is at least FLOOR; creation height within
  //   FRESH blocks of HEIGHT; no register above R8.
  //
  // Nuance: each header's chain tree is its parent's plus itself, so it holds exactly
  // that header's branch. Only the tip's tree sits in R4; every other branch is kept as
  // a digest in R5, and whoever extends it supplies the full tree. When a branch
  // overtakes the tip, R4 becomes that branch's tree, so a header that fell off the best
  // chain drops out of R4. The box's starting rows are not checked by this script.
  //////////////////////////////////////////////////////////

  val EPOCH        = 64L    // YOLO's difficulty period, in blocks
  val REWARD       = 0L            // nanoERG the box may give up per tip move
  // 5 ERG, the least the successor may hold: storage rent on a box of this size is
  // about 2 ERG for each four years it is left unspent.
  val FLOOR        = 5000000000L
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
  val FRESH        = 80            // how far the successor's creation height may lag

  val bestChain  = SELF.R4[AvlTree].get
  val allHeaders = SELF.R5[AvlTree].get
  val tipHeight  = SELF.R6[Int].get
  val tipId      = SELF.R7[Coll[Byte]].get
  val tipWork    = SELF.R8[BigInt].get
  val out        = OUTPUTS(0)

  // 1. The header parses, its id is the hash of the bytes given, and its proof of work is
  //    valid under YOLO's rule: Autolykos2 with the proof-of-work height ph as the height
  //    input. That is why the hit is computed here with Global.powHit rather than by
  //    Header.checkPow, which applies Ergo's own rule.
  val hb       = getVar[Coll[Byte]](1).get
  val hdr      = Global.deserializeTo[Header](hb)
  val id       = blake2b256(hb)
  val ph       = POW_OFFSET + hdr.height / POW_DIVISOR
  // The message is the header without its last 41 bytes, the 33-byte key and 8-byte nonce.
  val msg      = blake2b256(hb.slice(0, hb.size - 41))
  // powHit arguments: k = 32, the message, the nonce (last 8 bytes), ph as 4 bytes, and
  // the table size N, read from N_TABLE at the step ph has reached.
  val nStep    = if (ph < 614400) 0 else ((if (ph < 4198400) ph else 4198400) - 614400) / 51200 + 1
  val hit      = Global.powHit(32, msg, hb.slice(hb.size - 8, hb.size), longToByteArray(ph.toLong).slice(4, 8), N_TABLE(nStep))
  // q is the order of the secp256k1 group; the hit must be below q / difficulty.
  val q        = unsignedBigInt("115792089237316195423570985008687907852837564279074904382605163141518161494337")
  val validPow = hdr.id == id && hit < q / Global.decodeNbits(hdr.nBits).toUnsigned
  val diff     = Global.decodeNbits(hdr.nBits)       // difficulty, used as this header's work
  // The bytes must be exactly what the parsed header serialises back to, and the version
  // at least 2. Only then are the slices above the message and nonce the node checks:
  // a skipped size byte or a version 1 solution would let work the node rejects pass.
  val canonical = Global.serialize(hdr) == hb && hdr.version >= 2.toByte

  // 2. The parent is a header this relay already holds: its row in R5 gives its height,
  //    nBits, chain-tree digest and cumulative work.
  val parentData        = allHeaders.get(hdr.parentId, getVar[Coll[Byte]](3).get).get
  val parentHeight      = byteArrayToLong(parentData.slice(0, 8))
  val parentNbits       = byteArrayToLong(parentData.slice(8, 16))
  val parentChainDigest = parentData.slice(16, 49)
  val parentCumWork     = byteArrayToBigInt(parentData.slice(49, parentData.size))
  val parentDiff        = Global.decodeNbits(parentNbits)

  // One block above the parent.
  // There is no limit on how far below the tip a parent may be. A header on an old
  // branch still needs real proof of work, is recorded in R5 only, and moves the tip
  // only if its branch has strictly more work. A limit of any size would let a fork
  // that got that far ahead shut the heavier chain out for good.
  val heightOk = hdr.height.toLong == parentHeight + 1L

  // 3. Difficulty bound. Inside a period the difficulty may not change; the decoded values
  //    are compared, as the node does, since several nBits encode the same difficulty and
  //    the node accepts any of them. On the block after
  //    a period boundary (a parent height that is a multiple of EPOCH) it may rise to at
  //    most 1.5 times and fall to no less than half the parent's. The exact retarget is
  //    not recomputed, and an unchanged difficulty is always inside the bound. The half
  //    is passed through the nBits encoding so it is compared at nBits precision.
  val diffOk = if (parentHeight % EPOCH != 0L) {
    diff == parentDiff
  } else {
    diff * 2 <= parentDiff * 3 && diff >= Global.decodeNbits(Global.encodeNbits(parentDiff / 2))
  }

  // 4. Record the header: extend the parent's chain tree, and add a row to the
  //    all-headers tree. The supplied tree must match the digest in the parent's row and
  //    have the same flags, key length and value length as R4. Inserting an id already
  //    in R5 fails, so no header is recorded twice. The cumulative work bytes must be
  //    exactly cumWork.toBytes: they are stored in the row, and padded bytes could make
  //    the row too long to prove, so no child could be added.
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
  //    and only when this header moves the tip and the box keeps at least FLOOR; the
  //    successor must hold at least FLOOR in every case. Anyone may add value while
  //    submitting. The creation height must be recent, so every
  //    update restarts the storage-rent clock and nobody can keep the box looking old
  //    so that rent falls due. R9 must be empty: no register above R8 may be set, so
  //    nobody can enlarge the box and with it the rent it owes.
  val reward = if (cumWork > tipWork && SELF.value - REWARD >= FLOOR) REWARD else 0L
  val selfOk = out.propositionBytes == SELF.propositionBytes &&
               out.tokens == SELF.tokens &&
               out.value >= SELF.value - reward && out.value >= FLOOR &&
               out.creationInfo._1 >= HEIGHT - FRESH &&
               out.R9[Coll[Byte]].isEmpty

  sigmaProp(validPow && canonical && heightOk && diffOk && recordOk && tipOk && selfOk)
}
