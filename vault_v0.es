{
  //////////////////////////////////////////////////////////
  // vault_v0.es — the YOLO side of the YOLO/Ergo peg (singleton)
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // The one box on YOLO that holds every locked YOLO. Anyone may lock YOLO into it and
  // name who should receive wYOLO (the wrapped token held by pool_v0.es on Ergo); the
  // lock becomes a row in this box's R4 tree, which pool_v0.es reads to pay out on Ergo.
  // In the other direction anyone may release YOLO from it by proving that pool_v0.es
  // recorded a return (wYOLO put back on Ergo). The proof runs through relay_y_v0.es,
  // the box on YOLO that records Ergo block headers: an Ergo header on the relay's best
  // chain with enough work on top, the Pool box in that header's state, and the return
  // row in that Pool box's R5 tree. The Vault then pays the row's amount to the row's
  // recipient. Two of three signer keys can stop releases for a while, and nothing else.
  //
  // Box:
  //   value          nanoYOLO, the locked YOLO. Rises by exactly the deposit on a lock,
  //                  falls by exactly the amount on a release, unchanged on a pause.
  //   tokens         carried unchanged on every path. pool_v0.es recognises this box
  //                  by tokens(0) being the Vault NFT; this script does not check it.
  //   R4 AvlTree     locks: blake2b256(8-byte lock number) -> recipient script hash on
  //                  Ergo (32 bytes) ++ amount (8 bytes). Only ever inserted into.
  //   R5 AvlTree     returns already paid: the Pool's return key -> the Pool's row.
  //   R6 Long        the number the next lock will take.
  //   R7 Coll[Long]  release cap: (YOLO height the current window started, amount
  //                  released in that window).
  //   R8 Long        releases are stopped up to and including this height. 0 means not
  //                  paused; -1 means the pause has been switched off for good.
  //
  // Every path: OUTPUTS(0) is this box's successor. Context variable 0 is the action
  // byte; any value other than 0, 1 or 2 leaves the box unspendable.
  //
  // Lock, action 0 (no signature):
  //   inputs       this box, plus whatever funds the deposit and the fee.
  //   outputs      OUTPUTS(0) the successor holding the deposit; other outputs free.
  //   data inputs  none.
  //   context      1 the recipient's script hash on Ergo (32 bytes),
  //                2 the proof for inserting the new row into R4.
  //   Checked here: the deposit (successor value minus this box's value) is at least
  //   MIN_LOCK and at most half the current window cap; R4 gains exactly the row keyed
  //   by R6's lock number; R6 rises by one; R5, R7 and R8 unchanged. A pause does not
  //   stop it.
  //
  // Release, action 1 (no signature):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor, short by the amount; OUTPUTS(1) the
  //                payment to the recipient; other outputs free.
  //   data inputs  0: relay_y_v0.es, recognised by tokens(0) being RELAY_NFT.
  //   context      1 Ergo header bytes, 2 proof the header is in the relay's R4 (best
  //                chain), 3 proof of its row in the relay's R5 (all headers), 4 the
  //                Pool box bytes, 5 proof the Pool box is in the header's state tree,
  //                6 the return key, 7 proof of the return in the Pool box's R5,
  //                8 the proof for inserting the return into this box's R5.
  //   Checked here: the header is on the relay's best chain and buried DEPTH deep; the
  //   Pool box, holding POOL_NFT at tokens(0), was in Ergo's state at that header; the
  //   return row is there and not yet paid here; OUTPUTS(1)'s script hashes to the
  //   row's recipient and holds at least the amount; the window cap allows it; HEIGHT
  //   is past R8; R4, R6 and R8 unchanged.
  //
  // Pause, action 2 (two of the three signer keys):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   data inputs  none.
  //   Checked here: R8 is not -1; the new R8 is -1, or a height from 0 up to MAX_PAUSE
  //   blocks ahead; value and R4 to R7 unchanged.
  //
  // Nuance: R4 only grows, so pool_v0.es can prove an old lock from any later Vault
  // box. pool_v0.es never removes a return from its R5 either, so a release may be
  // proven from any buried Pool box, not only the latest one.
  //////////////////////////////////////////////////////////

  // The zero hex in both NFT ids is a placeholder, set when the contract is deployed.
  // RELAY_NFT: relay_y_v0.es's NFT. POOL_NFT: pool_v0.es's NFT on Ergo.
  val RELAY_NFT = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val POOL_NFT  = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val DEPTH     = 30            // work needed on top of a header, as a multiple of its difficulty
  val WINDOW    = 2880          // YOLO blocks in one cap window; 365 windows make a reward year
  val SLACK     = 80L           // how far behind the current height a new window may start
  val MIN_LOCK  = 1000000000L   // 1 YOLO
  val MAX_PAUSE = 20160L        // YOLO blocks one pause may last, seven windows
  // The three pause keys. The repeated hex is a placeholder, set when the contract is deployed.
  val SIGNER_1 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
  val SIGNER_2 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
  val SIGNER_3 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))

  val action   = getVar[Byte](0).get
  val out      = OUTPUTS(0)
  val locks    = SELF.R4[AvlTree].get
  val paid     = SELF.R5[AvlTree].get
  val nextLock = SELF.R6[Long].get
  val cap      = SELF.R7[Coll[Long]].get
  val until    = SELF.R8[Long].get

  // The cap for one window: reward / 1000 * 2880 * 93, that is 9.3% of 2880 blocks at
  // the per-block reward this table gives for YOLO height h. A reward year is 1,051,200
  // blocks. Year 0 gives 20,088 YOLO a window; the reward halves each year to year 5,
  // and is 1.5 YOLO from year 6 on. pool_v0.es caps its claims with the same formula.
  val limitAt = { (h: Int) =>
    val year   = h / 1051200
    val reward = if (year == 0) 75000000000L else if (year == 1) 37500000000L else if (year == 2) 18750000000L
                 else if (year == 3) 9375000000L else if (year == 4) 4687500000L else if (year == 5) 2343750000L else 1500000000L
    reward / 1000L * 2880L * 93L
  }

  // The box stays itself on every path: same script and exactly the same tokens.
  // The creation height must be recent, so every use restarts the storage-rent clock.
  val selfOk = out.propositionBytes == SELF.propositionBytes && out.tokens == SELF.tokens &&
               out.creationInfo._1 >= HEIGHT - 80

  val ok = if (action == 0) {
    // The deposit is whatever the successor holds beyond this box's value.
    val amount    = out.value - SELF.value
    val recipient = getVar[Coll[Byte]](1).get
    val key       = blake2b256(longToByteArray(nextLock))
    val newLocks  = locks.insert(Coll((key, recipient ++ longToByteArray(amount))), getVar[Coll[Byte]](2).get).get
    // One lock may be at most half the cap, so it can still be claimed in one window
    // after the next halving.
    amount >= MIN_LOCK && amount <= limitAt(HEIGHT) / 2L && recipient.size == 32 &&
      out.R4[AvlTree].get == newLocks && out.R5[AvlTree].get == paid &&
      out.R6[Long].get == nextLock + 1L && out.R7[Coll[Long]].get == cap && out.R8[Long].get == until
  } else if (action == 1) {
    // 1. relay_y_v0.es, known by its token, read and not spent.
    val relay   = CONTEXT.dataInputs(0)
    val relayOk = relay.tokens(0)._1 == RELAY_NFT
    // 2. The Ergo header is on the relay's best chain with enough work on top. The relay's
    //    R5 row is height (8) ++ nBits (8) ++ chain digest (33) ++ cumulative work, so
    //    bytes 49 onward are the header's own cumulative work; R8 is the tip's. The gap
    //    must be at least DEPTH times the header's own difficulty.
    val hb      = getVar[Coll[Byte]](1).get
    val hdr     = Global.deserializeTo[Header](hb)
    val id      = blake2b256(hb)
    val onBest  = hdr.id == id && relay.R4[AvlTree].get.get(id, getVar[Coll[Byte]](2).get).isDefined
    val hRow    = relay.R5[AvlTree].get.get(id, getVar[Coll[Byte]](3).get).get
    val buried  = relay.R8[BigInt].get - byteArrayToBigInt(hRow.slice(49, hRow.size)) >= Global.decodeNbits(hdr.nBits) * DEPTH.toBigInt
    // 3. The Pool box was in Ergo's state after that block: the header's state tree
    //    maps the box's id to exactly the bytes given.
    val poolBytes = getVar[Coll[Byte]](4).get
    val pool      = Global.deserializeTo[Box](poolBytes)
    val poolOk    = hdr.stateRoot.get(pool.id, getVar[Coll[Byte]](5).get).get == poolBytes && pool.tokens(0)._1 == POOL_NFT
    // 4. The return is recorded in it, and has not been paid here before: inserting a
    //    key already in R5 fails, so no return is paid twice. The row is recipient
    //    script hash (32) ++ amount (8), as pool_v0.es writes it.
    val key     = getVar[Coll[Byte]](6).get
    val row     = pool.R5[AvlTree].get.get(key, getVar[Coll[Byte]](7).get).get
    val amount  = byteArrayToLong(row.slice(32, 40))
    val newPaid = paid.insert(Coll((key, row)), getVar[Coll[Byte]](8).get).get
    // 5. Pay the recipient named in the record. The Vault gives up exactly the amount;
    //    the payment box may hold more, topped up from other inputs.
    val pay   = OUTPUTS(1)
    val payOk = blake2b256(pay.propositionBytes) == row.slice(0, 32) && pay.value >= amount && out.value == SELF.value - amount
    // 6. Cap on what leaves in one window, at the current YOLO height. Once WINDOW
    //    blocks have passed since the window began, a new one must be opened and its
    //    count restarts; otherwise the start is kept and the amount is added.
    val limit    = limitAt(HEIGHT)
    val outCap   = out.R7[Coll[Long]].get
    val fresh    = HEIGHT.toLong >= cap(0) + WINDOW
    // A new window must start within SLACK blocks of now. Without that, the start could
    // be set far in the past, every later release would open a fresh window, and the cap
    // would never bind.
    val startOk  = if (fresh) outCap(0) <= HEIGHT.toLong && outCap(0) >= HEIGHT.toLong - SLACK else outCap(0) == cap(0)
    val used     = (if (fresh) 0L else cap(1)) + amount
    val capOk    = outCap.size == 2 && startOk && outCap(1) == used && used <= limit

    // Releases need HEIGHT strictly past R8, which is always so when R8 is 0 or -1.
    relayOk && onBest && buried && poolOk && payOk && capOk && amount > 0L &&
      out.R4[AvlTree].get == locks && out.R5[AvlTree].get == newPaid && out.R6[Long].get == nextLock &&
      HEIGHT.toLong > until && out.R8[Long].get == until
  } else { false }

  // Pause, action 2: two of the three signers set a height up to which releases stop.
  //   - It stops only releases. Locks still work, and no record is touched.
  //   - It ends by itself: the height can be at most MAX_PAUSE blocks ahead. Signers
  //     can renew it, or end it early by setting 0 or a height already passed.
  //   - It can be removed for good: setting -1 switches the pause off, and since this
  //     path needs R8 at 0 or more and the other paths copy R8, it never comes back.
  val newUntil = out.R8[Long].get
  val pauseOk  = until >= 0L && (newUntil == -1L || (newUntil >= 0L && newUntil <= HEIGHT.toLong + MAX_PAUSE)) &&
                 out.value == SELF.value &&
                 out.R4[AvlTree].get == SELF.R4[AvlTree].get && out.R5[AvlTree].get == SELF.R5[AvlTree].get &&
                 out.R6[Long].get == SELF.R6[Long].get && out.R7[Coll[Long]].get == SELF.R7[Coll[Long]].get

  // Lock and release need no signature; the pause needs two of the three keys.
  if (action == 2) atLeast(2, Coll(proveDlog(SIGNER_1), proveDlog(SIGNER_2), proveDlog(SIGNER_3))) && sigmaProp(selfOk && pauseOk)
  else sigmaProp(selfOk && ok)
}
