{
  //////////////////////////////////////////////////////////
  // pool_v0.es — the Ergo side of the YOLO/Ergo peg (singleton)
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // The one box on Ergo that holds every wYOLO not in circulation (wYOLO is the token
  // on Ergo that stands for YOLO locked in vault_v0.es on YOLO). Anyone may return
  // wYOLO to it and name who should receive YOLO; the return becomes a row in this
  // box's R5 tree, which vault_v0.es reads to release YOLO on YOLO. In the other
  // direction anyone may claim wYOLO from it by proving that vault_v0.es recorded a
  // lock. The proof runs through relay_e_v0.es, the box on Ergo that records YOLO block
  // headers: a YOLO header on the relay's best chain with enough work on top, the Vault
  // box in that header's state, and the lock row in that Vault box's R4 tree. The Pool
  // then pays the row's amount in wYOLO to the row's recipient. Two of three signer
  // keys can stop claims for a while, and nothing else.
  //
  // Box:
  //   value          nanoERG. May rise but never fall, on every path; not otherwise used.
  //   tokens(0)      the Pool NFT, carried unchanged in id and quantity. vault_v0.es
  //                  recognises this box by it; this script does not check its id.
  //   tokens(1)      wYOLO. Rises by the returned amount on a return, falls by exactly
  //                  the amount on a claim, unchanged on a pause.
  //   R4 AvlTree     locks already paid: the Vault's lock key -> the Vault's row.
  //                  Only ever inserted into.
  //   R5 AvlTree     returns: blake2b256(8-byte return number) -> recipient script hash
  //                  on YOLO (32 bytes) ++ amount (8 bytes). Only ever inserted into.
  //   R6 Long        the number the next return will take.
  //   R7 Coll[Long]  claim cap: (Ergo height the current window started, amount paid
  //                  out in that window).
  //   R8 Long        claims are stopped up to and including this height. 0 means not
  //                  paused; -1 means the pause has been switched off for good.
  //
  // Every path: OUTPUTS(0) is this box's successor. Context variable 0 is the action
  // byte: 0 is a return, 2 is a pause, and any other value is taken as a claim.
  //
  // Return, action 0 (no signature):
  //   inputs       this box, plus whatever supplies the wYOLO and the fee.
  //   outputs      OUTPUTS(0) the successor holding the returned wYOLO; other outputs
  //                free.
  //   data inputs  0: relay_e_v0.es, recognised by tokens(0) being RELAY_NFT.
  //   context      1 the recipient's script hash on YOLO (32 bytes),
  //                2 the proof for inserting the new row into R5.
  //   Checked here: the returned amount (successor wYOLO minus this box's) is at least
  //   MIN_RETURN and at most half the window cap at the relay's tip height; R5 gains
  //   exactly the row keyed by R6's return number; R6 rises by one; R4, R7 and R8
  //   unchanged. A pause does not stop it.
  //
  // Claim, action 1 (no signature):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor, short by the amount; OUTPUTS(1) the
  //                payment to the recipient; other outputs free.
  //   data inputs  0: relay_e_v0.es, recognised by tokens(0) being RELAY_NFT.
  //   context      1 YOLO header bytes, 2 proof the header is in the relay's R4 (best
  //                chain), 3 proof of its row in the relay's R5 (all headers), 4 the
  //                Vault box bytes, 5 proof the Vault box is in the header's state
  //                tree, 6 the lock key, 7 proof of the lock in the Vault box's R4,
  //                8 the proof for inserting the lock into this box's R4.
  //   Checked here: the header is on the relay's best chain and buried DEPTH deep; the
  //   Vault box, holding VAULT_NFT at tokens(0), was in YOLO's state at that header;
  //   the lock row is there and not yet paid here; OUTPUTS(1)'s script hashes to the
  //   row's recipient and its tokens(0) is wYOLO at exactly the amount; the window cap
  //   allows it; HEIGHT is past R8; R5, R6 and R8 unchanged.
  //
  // Pause, action 2 (two of the three signer keys):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   data inputs  none; the relay is read only on the other two paths.
  //   Checked here: R8 is 0 or more; the new R8 is -1, or a height from 0 up to
  //   MAX_PAUSE blocks ahead; wYOLO and R4 to R7 unchanged.
  //
  // Nuance: the Vault's R4 only grows, so a lock may be proven from any buried Vault
  // box, not only the latest. The successor must still carry a wYOLO entry at
  // tokens(1), so no claim can take out every unit.
  //////////////////////////////////////////////////////////

  // The zero hex in both NFT ids is a placeholder, set when the contract is deployed.
  // RELAY_NFT: relay_e_v0.es's NFT. VAULT_NFT: vault_v0.es's NFT on YOLO.
  val RELAY_NFT  = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val VAULT_NFT  = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val DEPTH      = 720          // work needed on top of a header, as a multiple of its difficulty
  val WINDOW     = 720          // Ergo blocks in one cap window
  val SLACK      = 20L          // how far behind the current height a new window may start
  val MIN_RETURN = 1000000000L  // 1 wYOLO
  val MAX_PAUSE  = 5040L        // Ergo blocks one pause may last, seven windows
  // The three pause keys. The repeated hex is a placeholder, set when the contract is deployed.
  val SIGNER_1 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
  val SIGNER_2 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
  val SIGNER_3 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))

  val action     = getVar[Byte](0).get
  val out        = OUTPUTS(0)
  val paid       = SELF.R4[AvlTree].get
  val returns    = SELF.R5[AvlTree].get
  val nextReturn = SELF.R6[Long].get
  val cap        = SELF.R7[Coll[Long]].get
  val until      = SELF.R8[Long].get
  val held       = SELF.tokens(1)._2
  val outHeld    = out.tokens(1)._2

  // The cap for one window: reward / 1000 * 2880 * 93, that is 9.3% of 2880 blocks at
  // the per-block reward this table gives for YOLO height h. A reward year is 1,051,200
  // blocks. Year 0 gives 20,088 wYOLO a window; the reward halves each year to year 5,
  // and is 1.5 YOLO from year 6 on. vault_v0.es caps its releases with the same formula.
  val limitAt = { (h: Int) =>
    val year   = h / 1051200
    val reward = if (year == 0) 75000000000L else if (year == 1) 37500000000L else if (year == 2) 18750000000L
                 else if (year == 3) 9375000000L else if (year == 4) 4687500000L else if (year == 5) 2343750000L else 1500000000L
    reward / 1000L * 2880L * 93L
  }

  // The box stays itself on every path: same script, the same NFT entry, wYOLO still at
  // tokens(1) and nothing else, ERG not reduced. The creation height must be recent,
  // so every use restarts the storage-rent clock.
  val selfOk = out.propositionBytes == SELF.propositionBytes && out.tokens.size == 2 &&
               out.tokens(0) == SELF.tokens(0) && out.tokens(1)._1 == SELF.tokens(1)._1 && out.value >= SELF.value &&
               out.creationInfo._1 >= HEIGHT - 20

  // relay_e_v0.es, known by its token, read and not spent. A claim reads it for the
  // header; a return reads only its tip height (R6), which sets the largest amount
  // allowed. The relay is read only inside this branch, not on the pause path.
  val ok = if (action == 2) { false } else {
  val relay   = CONTEXT.dataInputs(0)
  val relayOk = relay.tokens(0)._1 == RELAY_NFT
  val limit   = limitAt(relay.R6[Int].get)
  relayOk && (if (action == 0) {
    // The returned amount is whatever wYOLO the successor holds beyond this box's.
    val amount     = outHeld - held
    val recipient  = getVar[Coll[Byte]](1).get
    val key        = blake2b256(longToByteArray(nextReturn))
    val newReturns = returns.insert(Coll((key, recipient ++ longToByteArray(amount))), getVar[Coll[Byte]](2).get).get
    // One return may be at most half the cap, so it can still be released in one
    // window after the next halving.
    amount >= MIN_RETURN && amount <= limit / 2L && recipient.size == 32 &&
      out.R4[AvlTree].get == paid && out.R5[AvlTree].get == newReturns &&
      out.R6[Long].get == nextReturn + 1L && out.R7[Coll[Long]].get == cap && out.R8[Long].get == until
  } else {
    // The YOLO header is on the relay's best chain with enough work on top. The relay's
    // R5 row is height (8) ++ nBits (8) ++ chain digest (33) ++ cumulative work, so
    // bytes 49 onward are the header's own cumulative work; R8 is the tip's. The gap
    // must be at least DEPTH times the header's own difficulty.
    val hb      = getVar[Coll[Byte]](1).get
    val hdr     = Global.deserializeTo[Header](hb)
    val id      = blake2b256(hb)
    val onBest  = hdr.id == id && relay.R4[AvlTree].get.get(id, getVar[Coll[Byte]](2).get).isDefined
    val hRow    = relay.R5[AvlTree].get.get(id, getVar[Coll[Byte]](3).get).get
    val buried  = relay.R8[BigInt].get - byteArrayToBigInt(hRow.slice(49, hRow.size)) >= Global.decodeNbits(hdr.nBits) * DEPTH.toBigInt
    // The Vault box was in YOLO's state after that block: the header's state tree
    // maps the box's id to exactly the bytes given.
    val vaultBytes = getVar[Coll[Byte]](4).get
    val vault      = Global.deserializeTo[Box](vaultBytes)
    val vaultOk    = hdr.stateRoot.get(vault.id, getVar[Coll[Byte]](5).get).get == vaultBytes && vault.tokens(0)._1 == VAULT_NFT
    // The lock is recorded in it, and has not been paid here before: inserting a key
    // already in R4 fails, so no lock is paid twice. The row is recipient script hash
    // (32) ++ amount (8), as vault_v0.es writes it.
    val key     = getVar[Coll[Byte]](6).get
    val row     = vault.R4[AvlTree].get.get(key, getVar[Coll[Byte]](7).get).get
    val amount  = byteArrayToLong(row.slice(32, 40))
    val newPaid = paid.insert(Coll((key, row)), getVar[Coll[Byte]](8).get).get
    // Pay the recipient named in the record. The Pool gives up exactly the amount, and
    // the payment's tokens(0) is wYOLO at exactly that amount; its ERG and any other
    // tokens are not checked.
    val pay   = OUTPUTS(1)
    val payOk = blake2b256(pay.propositionBytes) == row.slice(0, 32) &&
                pay.tokens(0)._1 == SELF.tokens(1)._1 && pay.tokens(0)._2 == amount && outHeld == held - amount
    // Cap on what leaves in one window, at the YOLO height the relay has reached. Once
    // WINDOW Ergo blocks have passed since the window began, a new one must be opened
    // and its count restarts; otherwise the start is kept and the amount is added.
    val outCap   = out.R7[Coll[Long]].get
    val fresh    = HEIGHT.toLong >= cap(0) + WINDOW
    // A new window must start within SLACK blocks of now. Without that, the start could
    // be set far in the past, every later claim would open a fresh window, and the cap
    // would never bind.
    val startOk  = if (fresh) outCap(0) <= HEIGHT.toLong && outCap(0) >= HEIGHT.toLong - SLACK else outCap(0) == cap(0)
    val used     = (if (fresh) 0L else cap(1)) + amount
    val capOk    = outCap.size == 2 && startOk && outCap(1) == used && used <= limit

    // Claims need HEIGHT strictly past R8, which is always so when R8 is 0 or -1.
    onBest && buried && vaultOk && payOk && capOk && amount > 0L &&
      out.R4[AvlTree].get == newPaid && out.R5[AvlTree].get == returns && out.R6[Long].get == nextReturn &&
      HEIGHT.toLong > until && out.R8[Long].get == until
  })
  }

  // Pause, action 2: two of the three signers set a height up to which claims stop.
  //   - It stops only claims. Returns still work, and no record is touched.
  //   - It ends by itself: the height can be at most MAX_PAUSE blocks ahead. Signers
  //     can renew it, or end it early by setting 0 or a height already passed.
  //   - It can be removed for good: setting -1 switches the pause off, and since this
  //     path needs R8 at 0 or more and the other paths copy R8, it never comes back.
  val newUntil = out.R8[Long].get
  val pauseOk  = until >= 0L && (newUntil == -1L || (newUntil >= 0L && newUntil <= HEIGHT.toLong + MAX_PAUSE)) &&
                 outHeld == held &&
                 out.R4[AvlTree].get == SELF.R4[AvlTree].get && out.R5[AvlTree].get == SELF.R5[AvlTree].get &&
                 out.R6[Long].get == SELF.R6[Long].get && out.R7[Coll[Long]].get == SELF.R7[Coll[Long]].get

  // Return and claim need no signature; the pause needs two of the three keys.
  if (action == 2) atLeast(2, Coll(proveDlog(SIGNER_1), proveDlog(SIGNER_2), proveDlog(SIGNER_3))) && sigmaProp(selfOk && pauseOk)
  else sigmaProp(selfOk && ok)
}
