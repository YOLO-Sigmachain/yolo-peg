{
  //////////////////////////////////////////////////////////
  // pool_v0.es — the Ergo side of the YOLO/Ergo peg (singleton)
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // The one box on Ergo meant to hold every wYOLO not in circulation (wYOLO is the token
  // this box holds at tokens(1), standing for YOLO locked in vault_v0.es on YOLO). Anyone
  // may return wYOLO to it and name who should receive YOLO; the return becomes a row in
  // this box's R5 tree, which vault_v0.es proves against to release YOLO on YOLO. In the
  // other direction anyone may claim wYOLO from it by proving that vault_v0.es recorded
  // a lock. The proof runs through relay_e_v0.es, the box on Ergo that records YOLO block
  // headers: a YOLO header on the relay's best chain with enough work on top, the Vault
  // box in that header's state tree, and the lock row in that Vault box's R4 tree. The
  // Pool then pays the row's amount in wYOLO to the row's recipient. Claims can be
  // stopped for a while through pause_v0.es, a separate box that two of three signer
  // keys control; this script holds no key.
  //
  // Box:
  //   value          nanoERG. May rise but never fall, on every path; not otherwise used.
  //   tokens(0)      the Pool NFT, carried unchanged in id and quantity. vault_v0.es
  //                  recognises this box by it; this script does not check its id.
  //   tokens(1)      wYOLO. Rises by exactly the amount on a return, falls by exactly
  //                  the amount on a claim. No third token entry is allowed.
  //   R4 AvlTree     locks already paid: blake2b256(the Vault's lock key ++ the Vault's
  //                  row) -> the row, copied as it stands (vault_v0.es keys a lock by
  //                  blake2b256 of its 8-byte lock number). Only ever inserted into.
  //   R5 AvlTree     returns: blake2b256(8-byte return number) -> recipient script hash
  //                  on YOLO (32 bytes) ++ amount (8 bytes). Only ever inserted into.
  //   R6 Long        the number the next return will take.
  //   R7 Coll[Long]  claim cap: (Ergo height the current window started, amount paid
  //                  out in that window).
  //   R8 and above   must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //
  // Every path: OUTPUTS(0) is this box's successor, at the same script, with exactly two
  // tokens (the same NFT entry, then wYOLO), value no lower, a creation height no more
  // than 20 blocks behind HEIGHT, and no register above R7. Context variable 0 is the
  // action byte: 0 is a return, and any other value is taken as a claim.
  //
  // Return, action 0 (no signature):
  //   inputs       this box, plus whatever supplies the wYOLO and the fee.
  //   outputs      OUTPUTS(0) the successor holding the returned wYOLO; other outputs
  //                free.
  //   data inputs  none.
  //   context      1 the recipient's script hash on YOLO (32 bytes),
  //                2 the proof for inserting the new row into R5.
  //   Checked here: the returned amount (successor wYOLO minus this box's) is at least
  //   MIN_RETURN and at most half of LIMIT; the recipient is 32 bytes; R5 gains exactly
  //   the row keyed by R6's return number; R6 rises by one; R4 and R7 unchanged. The
  //   pause box is not read, so a pause does not stop a return.
  //
  // Claim, any action other than 0 (no signature):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor, short by the amount; OUTPUTS(1) the
  //                payment to the recipient; other outputs free.
  //   data inputs  0: relay_e_v0.es, recognised by tokens(0) being RELAY_NFT.
  //                1: pause_v0.es, recognised by tokens(0) being PAUSE_NFT.
  //   context      1 YOLO header bytes, 2 proof the header is in the relay's R4 (best
  //                chain), 3 proof of its row in the relay's R5 (all headers), 4 the
  //                Vault box bytes, 5 proof the Vault box is in the header's state
  //                tree, 6 the lock key, 7 proof of the lock in the Vault box's R4,
  //                8 the proof for inserting the lock into this box's R4.
  //   Checked here: the header is on the relay's best chain with DEPTH times its
  //   difficulty of work on top; the Vault box, holding VAULT_NFT at tokens(0), was in
  //   YOLO's state at that header; the lock row is there, is exactly 40 bytes, and its
  //   amount is within the bounds vault_v0.es puts on a lock (MIN_LOCK to half of LIMIT);
  //   that key and row are not yet in R4 here; OUTPUTS(1)'s script hashes to the row's
  //   recipient and its tokens(0) is wYOLO at exactly the amount; the window cap allows
  //   it; HEIGHT is past the pause box's R4; R4 gains the lock; R5 and R6 unchanged.
  //
  // Nuance: the Vault's R4 only grows, so a lock may be proven from any buried Vault box
  // made after it, not only the latest. The successor must still hold a wYOLO entry at
  // tokens(1), and a token entry cannot hold zero, so no claim can take out the last
  // unit. A row outside the Vault's bounds is never paid, so every row paid fits as the
  // first claim of a new window, whenever that comes.
  //
  // Paid records: R4 is keyed by the lock key and the row together. Within one history
  // of YOLO a lock number has one row and is paid once. A row with the same number but
  // other bytes can only come from another history of YOLO (a reorganisation deeper than
  // DEPTH, or a false state buried on the relay); it is a different record and may be
  // paid too. So a false state cannot use up the number of a later honest lock, and a
  // row the Vault could not have written (another length, an amount out of bounds) is
  // never paid or put into R4.
  //
  // Windows: a new window starts no more than SLACK blocks behind HEIGHT and not before
  // the old start plus WINDOW, so windows never overlap. Each window pays at most LIMIT,
  // so any WINDOW blocks in a row pay out at most twice LIMIT (the end of one window and
  // the start of the next).
  //////////////////////////////////////////////////////////

  // The three NFT ids below are placeholders (all zeros). The real values must be the
  // NFT each box carries at tokens(0): RELAY_NFT the relay_e_v0.es box on Ergo,
  // VAULT_NFT the vault_v0.es box on YOLO, PAUSE_NFT the pause_v0.es box on Ergo.
  val RELAY_NFT  = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val VAULT_NFT  = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val PAUSE_NFT  = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  // Work needed on top of a header, as a multiple of its difficulty (or of MIN_DIFF,
  // whichever is larger).
  val DEPTH      = 720
  // The least difficulty DEPTH is counted at. A header below it still needs DEPTH times
  // this much work on top, so a fork that has walked its difficulty down gains nothing
  // below this point. 0 is a placeholder with no effect; the real value must be a
  // fraction of YOLO's difficulty at the relay's first header.
  val MIN_DIFF   = bigInt("0")
  val WINDOW     = 720          // Ergo blocks in one cap window
  val SLACK      = 20L          // how far behind the current height a new window may start
  val MIN_RETURN = 1000000000L  // 1 YOLO's worth: wYOLO units match nanoYOLO one for one
  val MIN_LOCK   = 1000000000L  // the Vault's lock minimum (vault_v0.es MIN_LOCK); keep the two equal
  // The most that may be claimed in one window: 10,044 YOLO's worth of wYOLO. It is a
  // fixed constant. vault_v0.es caps its releases at the same amount.
  val LIMIT      = 10044000000000L

  val action     = getVar[Byte](0).get
  val out        = OUTPUTS(0)
  val paid       = SELF.R4[AvlTree].get
  val returns    = SELF.R5[AvlTree].get
  val nextReturn = SELF.R6[Long].get
  val cap        = SELF.R7[Coll[Long]].get
  val held       = SELF.tokens(1)._2
  val outHeld    = out.tokens(1)._2

  // The box stays itself on every path: same script, the same NFT entry, wYOLO still at
  // tokens(1) and nothing else, ERG not reduced. The creation height must be recent,
  // so every use restarts the storage-rent clock. R8 must be empty, and so R9 (registers
  // leave no gap): no register above R7 may be set, so nobody can enlarge the box.
  val selfOk = out.propositionBytes == SELF.propositionBytes && out.tokens.size == 2 &&
               out.tokens(0) == SELF.tokens(0) && out.tokens(1)._1 == SELF.tokens(1)._1 && out.value >= SELF.value &&
               out.creationInfo._1 >= HEIGHT - 20 &&
               out.R8[Coll[Byte]].isEmpty

  val ok = if (action == 0) {
    // The returned amount is whatever wYOLO the successor holds beyond this box's.
    val amount     = outHeld - held
    val recipient  = getVar[Coll[Byte]](1).get
    // The row is keyed by the hash of the current return number, and holds the
    // recipient's script hash followed by the amount; vault_v0.es reads it in that order.
    val key        = blake2b256(longToByteArray(nextReturn))
    val newReturns = returns.insert(Coll((key, recipient ++ longToByteArray(amount))), getVar[Coll[Byte]](2).get).get
    // One return may be at most half the cap, so two of the largest fit in one window.
    amount >= MIN_RETURN && amount <= LIMIT / 2L && recipient.size == 32 &&
      out.R4[AvlTree].get == paid && out.R5[AvlTree].get == newReturns &&
      out.R6[Long].get == nextReturn + 1L && out.R7[Coll[Long]].get == cap
  } else {
    // 1. relay_e_v0.es, known by its token, read and not spent. It is read only on this
    //    path, so a return needs no data input.
    val relay   = CONTEXT.dataInputs(0)
    val relayOk = relay.tokens(0)._1 == RELAY_NFT
    //    pause_v0.es, known by its token, read and not spent. Claims need HEIGHT
    //    strictly past its R4, which is always so when that is 0 or -1.
    val pause     = CONTEXT.dataInputs(1)
    val notPaused = pause.tokens(0)._1 == PAUSE_NFT && HEIGHT.toLong > pause.R4[Long].get
    // 2. The YOLO header is on the relay's best chain with enough work on top. The id is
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
    // 3. The Vault box was in YOLO's state after that block: the header's state tree
    //    maps the box's id to exactly the bytes given.
    val vaultBytes = getVar[Coll[Byte]](4).get
    val vault      = Global.deserializeTo[Box](vaultBytes)
    val vaultOk    = hdr.stateRoot.get(vault.id, getVar[Coll[Byte]](5).get).get == vaultBytes && vault.tokens(0)._1 == VAULT_NFT
    // 4. The lock is recorded in it, and has not been paid here before. The row is
    //    looked up by the lock key, and R4 is keyed by the hash of the lock key and the
    //    row together: inserting a key already in R4 fails, so no record is paid twice.
    //    The row is recipient script hash (32) ++ amount (8), as vault_v0.es writes it.
    val key     = getVar[Coll[Byte]](6).get
    val row     = vault.R4[AvlTree].get.get(key, getVar[Coll[Byte]](7).get).get
    val amount  = byteArrayToLong(row.slice(32, 40))
    val newPaid = paid.insert(Coll((blake2b256(key ++ row), row)), getVar[Coll[Byte]](8).get).get
    // 5. Pay the recipient named in the record. The Pool gives up exactly the amount,
    //    and the payment's tokens(0) is wYOLO at exactly that amount; its ERG, any other
    //    tokens and its registers are not checked.
    val pay   = OUTPUTS(1)
    val payOk = blake2b256(pay.propositionBytes) == row.slice(0, 32) &&
                pay.tokens(0)._1 == SELF.tokens(1)._1 && pay.tokens(0)._2 == amount && outHeld == held - amount
    // 6. Cap on what leaves in one window. Once WINDOW Ergo blocks have passed since the
    //    window began, a new one must be opened and its count restarts; otherwise the
    //    start is kept and the amount is added.
    val outCap   = out.R7[Coll[Long]].get
    val fresh    = HEIGHT.toLong >= cap(0) + WINDOW
    // A new window must start within SLACK blocks of now, and not before the old window
    // ends. Without the first, the start could be set far in the past, every later claim
    // would open a fresh window, and the cap would never bind. Without the second, a
    // start set back into the old window would let the next window open SLACK blocks early.
    val startOk  = if (fresh) outCap(0) <= HEIGHT.toLong && outCap(0) >= max(HEIGHT.toLong - SLACK, cap(0) + WINDOW) else outCap(0) == cap(0)
    val used     = (if (fresh) 0L else cap(1)) + amount
    val capOk    = outCap.size == 2 && startOk && outCap(1) == used && used <= LIMIT

    // The row must be exactly 40 bytes and its amount within the bounds vault_v0.es puts
    // on a lock, so a row the Vault could not have written is never paid. The paid tree
    // gains this lock; the return tree and return counter carry over.
    relayOk && notPaused && onBest && buried && vaultOk && payOk && capOk &&
      row.size == 40 && amount >= MIN_LOCK && amount <= LIMIT / 2L &&
      out.R4[AvlTree].get == newPaid && out.R5[AvlTree].get == returns && out.R6[Long].get == nextReturn
  }

  // Neither path needs a signature.
  sigmaProp(selfOk && ok)
}
