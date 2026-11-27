{
  //////////////////////////////////////////////////////////
  // pause_v0.es — the pause switch of the YOLO/Ergo peg (singleton, one per chain)
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // A small box that holds one number: the height up to which payouts are stopped.
  // vault_v0.es (on YOLO) reads one such box as a data input before a release, and
  // pool_v0.es (on Ergo) reads another before a claim. Two of three signer keys can
  // change the number, and nothing else. The switch is its own box so that setting it
  // does not have to spend the Vault or the Pool: a signed pause cannot be made void
  // by a lock, return, claim or release that lands first.
  //
  // Box:
  //   value          enough to pay storage rent (create it with at least 1 coin). May
  //                  rise, never fall.
  //   R5 and above   must stay empty, so nobody can enlarge the box and with it the
  //                  rent it owes.
  //   tokens         carried unchanged. vault_v0.es and pool_v0.es recognise this box
  //                  by tokens(0) being their PAUSE_NFT; this script does not check it.
  //   R4 Long        payouts are stopped up to and including this height. 0 means not
  //                  paused; -1 means the pause has been switched off for good.
  //
  // Every path: OUTPUTS(0) is this box's successor, with the same script and tokens,
  // value not reduced, and a creation height within FRESH blocks of now.
  //
  // Set (two of the three signer keys):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   Checked here: R4 is 0 or more; the new R4 is -1, or a height from 0 up to
  //   MAX_PAUSE blocks ahead.
  //
  // Refresh (no signature):
  //   inputs       this box, plus whatever pays the fee.
  //   outputs      OUTPUTS(0) the successor; other outputs free.
  //   Checked here: R4 unchanged, and this box was created more than REFRESH_AFTER
  //   blocks ago. This restarts the storage-rent clock when the signers are gone, for
  //   example after the pause was switched off for good. It is open only to an old box.
  //   A refresh replaces the box, so it voids a set signed for the old one; that can
  //   happen once each time the box passes REFRESH_AFTER blocks of age, and not before.
  //
  // Nuance: if this box were ever lost to storage rent, no release (or claim) could
  // pass again, because each one must read it. Rent falls due after 1,051,200 blocks
  // without a spend, on both chains; anyone can refresh once the box is more than
  // 525,600 blocks old.
  //////////////////////////////////////////////////////////

  // Blocks one pause may last, one week: 20160L on YOLO (30-second blocks), 5040L on
  // Ergo (2-minute blocks). MAX_PAUSE_BLOCKS is a placeholder, replaced when the file is
  // compiled (Compile6.scala takes MAX_PAUSE_BLOCKS=20160L as an argument), so the file
  // does not compile until the chain's value is chosen.
  val MAX_PAUSE     = MAX_PAUSE_BLOCKS
  val REFRESH_AFTER = 525600   // half the storage-rent period, the same count on both chains
  val FRESH         = 2880     // blocks the successor's creation height may lag HEIGHT
  // The three pause keys. The repeated hex is a placeholder, set when the contract is
  // deployed. The three keys must differ: two equal keys would let one signer pass.
  val SIGNER_1 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
  val SIGNER_2 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))
  val SIGNER_3 = decodePoint(fromBase16("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"))

  val out      = OUTPUTS(0)
  val until    = SELF.R4[Long].get
  val newUntil = out.R4[Long].get

  val selfOk = out.propositionBytes == SELF.propositionBytes && out.tokens == SELF.tokens &&
               out.value >= SELF.value && out.creationInfo._1 >= HEIGHT - FRESH &&
               out.R5[Coll[Byte]].isEmpty

  // Set: once R4 is -1 this path is closed, so a pause switched off never comes back.
  val setOk     = until >= 0L && (newUntil == -1L || (newUntil >= 0L && newUntil <= HEIGHT.toLong + MAX_PAUSE))
  // Refresh: nothing changes but the creation height.
  val refreshOk = newUntil == until && SELF.creationInfo._1 < HEIGHT - REFRESH_AFTER

  (atLeast(2, Coll(proveDlog(SIGNER_1), proveDlog(SIGNER_2), proveDlog(SIGNER_3))) && sigmaProp(selfOk && setOk)) ||
    sigmaProp(selfOk && refreshOk)
}
