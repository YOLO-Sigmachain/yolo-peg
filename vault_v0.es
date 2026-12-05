{
  //////////////////////////////////////////////////////////
  // vault_v0.es — the YOLO side of the YOLO/Ergo peg (singleton)
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // The one box on YOLO that holds every locked YOLO. Anyone may lock YOLO into it and
  // name who should receive wYOLO (the token held by pool_v0.es on Ergo that stands for
  // YOLO locked here); the lock becomes a row in this box's R4 tree, which pool_v0.es
  // proves against to pay out wYOLO on Ergo. In the other direction anyone may release
  // YOLO from it by proving that pool_v0.es recorded a return (wYOLO handed back to the
  // Pool on Ergo). The proof runs through relay_y_v0.es, the box on YOLO that records
  // Ergo block headers: an Ergo header on the relay's best chain with enough work on
  // top, the Pool box in that header's state tree, and the return row in that Pool
  // box's R5 tree. The Vault then pays the row's amount to the row's recipient.
  // Releases can be stopped for a while through pause_v0.es, a separate box that two of
  // three signer keys control; this script holds no key.
  //
  // Box:
  //   value          nanoYOLO, the locked YOLO. Rises by exactly the deposit on a lock,
  //                  falls by exactly the amount on a release.
  //   tokens         carried unchanged on every path. pool_v0.es recognises this box
  //                  by tokens(0) being its VAULT_NFT; this script does not check it.
  //   R4 AvlTree     locks: blake2b256(8-byte lock number) -> recipient script hash on
  //                  Ergo (32 bytes) ++ amount (8 bytes). Only ever inserted into.
  //   R5 AvlTree     returns already paid: blake2b256(the Pool's return key ++ the
  //                  Pool's row) -> the row, copied as it stands (pool_v0.es keys a
  //                  return by blake2b256 of its 8-byte return number). Only ever
  //                  inserted into.
  //   R6 Long        the number the next lock will take.
  //   R7 Coll[Long]  release cap: (YOLO height the current window started, amount
  //                  released in that window).
  //   R8 and above   must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //
  // Every path: OUTPUTS(0) is this box's successor, at the same script with exactly
  // the same tokens, a creation height no more than 80 blocks behind HEIGHT, and no
  // register above R7.
  // Context variable 0 is the action byte; any value other than 0 or 1 fails.
  //
  // Lock, action 0 (no signature):
  //   inputs       this box, plus whatever funds the deposit and the fee.
  //   outputs      OUTPUTS(0) the successor holding the deposit; other outputs free.
  //   data inputs  none.
  //   context      1 the recipient's script hash on Ergo (32 bytes),
  //                2 the proof for inserting the new row into R4.
  //   Checked here: the deposit (successor value minus this box's value) is at least
  //   MIN_LOCK and at most half of LIMIT; the recipient is 32 bytes; R4 gains exactly
  //   the row keyed by R6's lock number; R6 rises by one; R5 and R7 unchanged. The
  //   pause box is not read, so a pause does not stop a lock.
  //
  // Release, action 1 (no signature):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor, short by the amount; OUTPUTS(1) the
  //                payment to the recipient; other outputs free.
  //   data inputs  0: relay_y_v0.es, recognised by tokens(0) being RELAY_NFT.
  //                1: pause_v0.es, recognised by tokens(0) being PAUSE_NFT.
  //   context      1 Ergo header bytes, 2 proof the header is in the relay's R4 (best
  //                chain), 3 proof of its row in the relay's R5 (all headers), 4 the
  //                Pool box bytes, 5 proof the Pool box is in the header's state tree,
  //                6 the return key, 7 proof of the return in the Pool box's R5,
  //                8 the proof for inserting the return into this box's R5.
  //   Checked here: the header is on the relay's best chain with DEPTH times its
  //   difficulty of work on top; the Pool box, holding POOL_NFT at tokens(0), was in
  //   Ergo's state at that header; the return row is there, is exactly 40 bytes, and
  //   its amount is within the bounds pool_v0.es puts on a return (MIN_RETURN to half of
  //   LIMIT); that key and row are not yet in R5 here; OUTPUTS(1)'s script hashes to the
  //   row's recipient and holds at least the amount in value; the window cap allows it;
  //   HEIGHT is past the pause box's R4; R5 gains the return; R4 and R6 unchanged.
  //
  // Nuance: R4 only grows, so pool_v0.es can prove a lock from any buried Vault box made
  // after it. pool_v0.es never removes a return from its R5 either, so a release may be
  // proven from any buried Pool box, not only the latest one. A row outside the Pool's
  // bounds is never paid, so every row paid fits as the first release of a new window,
  // whenever that comes.
  //
  // Paid records: R5 is keyed by the return key and the row together. Within one history
  // of Ergo a return number has one row and is paid once. A row with the same number but
  // other bytes can only come from another history of Ergo (a reorganisation deeper than
  // DEPTH, or a false state buried on the relay); it is a different record and may be
  // paid too. So a false state cannot use up the number of a later honest return, and a
  // row the Pool could not have written (another length, an amount out of bounds) is
  // never paid or put into R5.
  //
  // Windows: a new window starts no more than SLACK blocks behind HEIGHT and not before
  // the old start plus WINDOW, so windows never overlap. Each window pays at most LIMIT,
  // so any WINDOW blocks in a row pay out at most twice LIMIT (the end of one window and
  // the start of the next).
  //////////////////////////////////////////////////////////

  // The three NFT ids below are placeholders (all zeros). The real values must be the
  // NFT each box carries at tokens(0): RELAY_NFT the relay_y_v0.es box on YOLO,
  // POOL_NFT the pool_v0.es box on Ergo, PAUSE_NFT the pause_v0.es box on YOLO.
  val RELAY_NFT = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val POOL_NFT  = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val PAUSE_NFT = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  // Work needed on top of a header, as a multiple of its difficulty (or of MIN_DIFF,
  // whichever is larger).
  val DEPTH     = 30
  // The least difficulty DEPTH is counted at. A header below it still needs DEPTH times
  // this much work on top, so a fork that has walked its difficulty down gains nothing
  // below this point. 0 is a placeholder with no effect; the real value must be a
  // fraction of Ergo's difficulty at the relay's first header.
  val MIN_DIFF  = bigInt("0")
  val WINDOW    = 2880          // YOLO blocks in one cap window
  val SLACK     = 80L           // how far behind the current height a new window may start
  val MIN_LOCK  = 1000000000L   // 1 YOLO
  val MIN_RETURN = 1000000000L  // the Pool's return minimum (pool_v0.es MIN_RETURN); keep the two equal
  // The most that may be released in one window: 10,044 YOLO. It is a constant, so it
  // stays the same when the block reward falls. pool_v0.es caps its claims at the same
  // amount.
  val LIMIT     = 10044000000000L

  val action   = getVar[Byte](0).get
  val out      = OUTPUTS(0)
  val locks    = SELF.R4[AvlTree].get
  val paid     = SELF.R5[AvlTree].get
  val nextLock = SELF.R6[Long].get
  val cap      = SELF.R7[Coll[Long]].get

  // The box stays itself on every path: same script and exactly the same tokens.
  // The creation height must be recent, so every use restarts the storage-rent clock.
  // R8 must be empty, and so R9 (registers leave no gap): no register above R7 may be
  // set, so nobody can enlarge the box and with it the rent it owes.
  val selfOk = out.propositionBytes == SELF.propositionBytes && out.tokens == SELF.tokens &&
               out.creationInfo._1 >= HEIGHT - 80 &&
               out.R8[Coll[Byte]].isEmpty

  val ok = if (action == 0) {
    // The deposit is whatever the successor holds beyond this box's value.
    val amount    = out.value - SELF.value
    val recipient = getVar[Coll[Byte]](1).get
    // The row is keyed by the hash of the current lock number, and holds the
    // recipient's script hash followed by the amount; pool_v0.es reads it in that order.
    val key       = blake2b256(longToByteArray(nextLock))
    val newLocks  = locks.insert(Coll((key, recipient ++ longToByteArray(amount))), getVar[Coll[Byte]](2).get).get
    // One lock may be at most half the cap, so two of the largest fit in one window.
    amount >= MIN_LOCK && amount <= LIMIT / 2L && recipient.size == 32 &&
      out.R4[AvlTree].get == newLocks && out.R5[AvlTree].get == paid &&
      out.R6[Long].get == nextLock + 1L && out.R7[Coll[Long]].get == cap
  } else if (action == 1) {
    // 1. relay_y_v0.es, known by its token, read and not spent.
    val relay   = CONTEXT.dataInputs(0)
    val relayOk = relay.tokens(0)._1 == RELAY_NFT
    //    pause_v0.es, known by its token, read and not spent. Releases need HEIGHT
    //    strictly past its R4, which is always so when that is 0 or -1.
    val pause     = CONTEXT.dataInputs(1)
    val notPaused = pause.tokens(0)._1 == PAUSE_NFT && HEIGHT.toLong > pause.R4[Long].get
    // 2. The Ergo header is on the relay's best chain with enough work on top. The id is
    //    the hash of the bytes given, and must be a key in the relay's R4. The relay's
    //    R5 row is height (8) ++ nBits (8) ++ chain digest (33) ++ cumulative work, so
    //    bytes 49 onward are the header's own cumulative work; R8 is the tip's. The gap
    //    must be at least DEPTH times the header's own difficulty, or DEPTH times
    //    MIN_DIFF if that is more.
    val hb      = getVar[Coll[Byte]](1).get
    val hdr     = Global.deserializeTo[Header](hb)
    val id      = blake2b256(hb)
    val onBest  = hdr.id == id && relay.R4[AvlTree].get.get(id, getVar[Coll[Byte]](2).get).isDefined
    val hRow    = relay.R5[AvlTree].get.get(id, getVar[Coll[Byte]](3).get).get
    val hDiff   = Global.decodeNbits(hdr.nBits)
    val buried  = relay.R8[BigInt].get - byteArrayToBigInt(hRow.slice(49, hRow.size)) >= (if (hDiff > MIN_DIFF) hDiff else MIN_DIFF) * DEPTH.toBigInt
    // 3. The Pool box was in Ergo's state after that block: the header's state tree
    //    maps the box's id to exactly the bytes given.
    val poolBytes = getVar[Coll[Byte]](4).get
    val pool      = Global.deserializeTo[Box](poolBytes)
    val poolOk    = hdr.stateRoot.get(pool.id, getVar[Coll[Byte]](5).get).get == poolBytes && pool.tokens(0)._1 == POOL_NFT
    // 4. The return is recorded in it, and has not been paid here before. The row is
    //    looked up by the return key, and R5 is keyed by the hash of the return key and
    //    the row together: inserting a key already in R5 fails, so no record is paid
    //    twice. The row is recipient script hash (32) ++ amount (8), as pool_v0.es
    //    writes it.
    val key     = getVar[Coll[Byte]](6).get
    val row     = pool.R5[AvlTree].get.get(key, getVar[Coll[Byte]](7).get).get
    val amount  = byteArrayToLong(row.slice(32, 40))
    val newPaid = paid.insert(Coll((blake2b256(key ++ row), row)), getVar[Coll[Byte]](8).get).get
    // 5. Pay the recipient named in the record. The Vault gives up exactly the amount;
    //    the payment box may hold more, topped up from other inputs. Its tokens and
    //    registers are not checked.
    val pay   = OUTPUTS(1)
    val payOk = blake2b256(pay.propositionBytes) == row.slice(0, 32) && pay.value >= amount && out.value == SELF.value - amount
    // 6. Cap on what leaves in one window. Once WINDOW blocks have passed since the
    //    window began, a new one must be opened and its count restarts; otherwise the
    //    start is kept and the amount is added.
    val outCap   = out.R7[Coll[Long]].get
    val fresh    = HEIGHT.toLong >= cap(0) + WINDOW
    // A new window must start within SLACK blocks of now, and not before the old window
    // ends. Without the first, the start could be set far in the past, every later
    // release would open a fresh window, and the cap would never bind. Without the second,
    // a start set back into the old window would let the next window open SLACK blocks
    // early.
    val startOk  = if (fresh) outCap(0) <= HEIGHT.toLong && outCap(0) >= max(HEIGHT.toLong - SLACK, cap(0) + WINDOW) else outCap(0) == cap(0)
    val used     = (if (fresh) 0L else cap(1)) + amount
    val capOk    = outCap.size == 2 && startOk && outCap(1) == used && used <= LIMIT

    // The row must be exactly 40 bytes and its amount within the bounds pool_v0.es puts
    // on a return, so a row the Pool could not have written is never paid. The lock tree
    // and lock counter carry over; the paid tree gains this return.
    relayOk && notPaused && onBest && buried && poolOk && payOk && capOk &&
      row.size == 40 && amount >= MIN_RETURN && amount <= LIMIT / 2L &&
      out.R4[AvlTree].get == locks && out.R5[AvlTree].get == newPaid && out.R6[Long].get == nextLock
  } else { false }

  // Neither path needs a signature.
  sigmaProp(selfOk && ok)
}
