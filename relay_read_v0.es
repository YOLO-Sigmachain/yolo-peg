{
  //////////////////////////////////////////////////////////
  // relay_read_v0.es — prove an Ergo header is buried and a box was in its state
  //////////////////////////////////////////////////////////
  // Author: cannonQ (2026)
  //
  // The reading half of a bridge between Ergo and YOLO. This script spends no state of
  // its own: it never looks at SELF, its registers, its value or its outputs. It reads
  // the relay box relay_y_v0.es as a data input and decides two things: that a given
  // Ergo block header is on the relay's best chain with enough work on top of it, and
  // that a given Ergo box was in Ergo's state at that header. A contract that releases
  // funds against a box on the other chain would carry these same checks and then act
  // on the box they have proven.
  //
  // Box:
  //   Nothing about SELF is read. The relay it reads is relay_y_v0.es, which holds the
  //   relay NFT at tokens(0) and keeps, in the registers read here:
  //   R4 AvlTree     best chain: header id -> height.
  //   R5 AvlTree     all headers: header id -> a row whose bytes from offset 49 onward
  //                  are that header's cumulative work.
  //   R8 BigInt      cumulative work of the relay's tip.
  //
  // Prove a box (no signature):
  //   inputs       whatever the surrounding contract spends; none of this script's own
  //                state is involved.
  //   outputs      not inspected here.
  //   data inputs  0: relay_y_v0.es, recognised by tokens(0) being RELAY_NFT. Read, not
  //                spent.
  //   context      1 the header bytes, 2 proof the header id is in the relay's R4,
  //                3 proof of its row in the relay's R5, 4 the box's bytes as stored
  //                in the other chain's state, 5 proof of that box in the header's
  //                state tree.
  //   Checked here: the data input holds RELAY_NFT; the header parses and its id is the
  //   hash of the bytes given; that id is in the relay's best-chain tree; the relay's
  //   tip work exceeds the header's cumulative work by at least DEPTH times the larger
  //   of the header's own difficulty and MIN_DIFF; the header's state tree maps the
  //   box's id to exactly the bytes given; and the script of that box hashes to
  //   SOURCE_HASH.
  //
  // Nuance: the script proves the box was in the state tree; it does not read the box's
  // contents. Reading a recipient or amount from it, and refusing a box already used,
  // is left to the contract that carries these checks.
  //////////////////////////////////////////////////////////

  // Both ids below are all-zero placeholders; the real values must be the relay's NFT id
  // and the hash of the script the proven box sits under.
  // RELAY_NFT: the NFT id held by the relay box.
  // SOURCE_HASH: blake2b256 of the script the proven box must be under.
  val RELAY_NFT   = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  val SOURCE_HASH = fromBase16("0000000000000000000000000000000000000000000000000000000000000000")
  // How many multiples of the header's own difficulty (or of MIN_DIFF, if that is
  // larger) must be on top of it, measured in cumulative work.
  val DEPTH       = 30
  // The least difficulty DEPTH is counted at. A header below it still needs DEPTH times
  // this much work on top. 0 is a placeholder with no effect; the real value should be
  // a fraction of the other chain's difficulty at the relay's first header.
  val MIN_DIFF    = bigInt("0")

  // 1. The data input is the relay, known by its token.
  val relay   = CONTEXT.dataInputs(0)
  val relayOk = relay.tokens(0)._1 == RELAY_NFT
  val best    = relay.R4[AvlTree].get
  val all     = relay.R5[AvlTree].get
  val tipWork = relay.R8[BigInt].get

  // 2. The header is on the relay's best chain.
  val hb     = getVar[Coll[Byte]](1).get
  val hdr    = Global.deserializeTo[Header](hb)
  val id     = blake2b256(hb)
  val onBest = hdr.id == id && best.get(id, getVar[Coll[Byte]](2).get).isDefined

  // 3. Enough work sits on top of it. Depth is counted in work at the header's own
  //    difficulty, or at MIN_DIFF if that is more, so a run of cheap low-difficulty
  //    blocks cannot stand in for it.
  val row     = all.get(id, getVar[Coll[Byte]](3).get).get
  val cumWork = byteArrayToBigInt(row.slice(49, row.size))
  val hDiff   = Global.decodeNbits(hdr.nBits)
  val buried  = tipWork - cumWork >= (if (hDiff > MIN_DIFF) hDiff else MIN_DIFF) * DEPTH.toBigInt

  // 4. The box is in the other chain's state tree at that header. The tree maps a box id
  //    to the box's bytes, so the lookup is exact: nothing has to be picked out of raw
  //    transaction bytes.
  val boxBytes = getVar[Coll[Byte]](4).get
  val box      = Global.deserializeTo[Box](boxBytes)
  val inState  = hdr.stateRoot.get(box.id, getVar[Coll[Byte]](5).get).get == boxBytes

  // 5. It is the kind of box this contract acts on: its script hashes to SOURCE_HASH.
  val rightKind = blake2b256(box.propositionBytes) == SOURCE_HASH

  sigmaProp(relayOk && onBest && buried && inState && rightKind)
}
