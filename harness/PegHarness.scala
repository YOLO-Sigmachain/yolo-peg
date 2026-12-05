// Test harness for vault_v0.es and pool_v0.es. Uses the helpers in RelayHarness.scala.
//
// The Vault and the Pool are each one box. A test builds the transaction that spends it and evaluates the
// compiled tree with the stock Sigma 6.0.7 interpreter. The other chain is stood in for by a relay box and a
// state tree made by the harness: the relay contracts are tested separately in RelayHarness. The pause switch
// (pause_v0.es) is a third box, read by a release or a claim as a second data input and tested on its own below.
//
// Run:  scala-cli --power run --server=false --offline --main-class PegHarness RelayHarness.scala PegHarness.scala -- <dir with the .es files> <fork headers> <yolo state proofs>

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8, R9}
import sigma.data.{CBigInt, CGroupElement, CTHRESHOLD, ProveDlog}
import scorex.crypto.hash.Blake2b256
import sigma.VersionContext
import sigma.ast._
import sigma.data.Digest32Coll
import sigma.Colls
import scala.io.Source
import RelayHarness._

object PegHarness {
  type Rows = Vector[(Array[Byte], Array[Byte])]
  type Regs = Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]
  val YOLO = 1000000000L
  val SUPPLY = 177291451L * YOLO
  val SEED = YOLO                      // YOLO the Vault box starts with, to exist at all
  val LIMIT = 10044L * YOLO            // the window cap, fixed for the life of the box

  val vaultNft = Blake2b256("vault nft".getBytes); val poolNft = Blake2b256("pool nft".getBytes)
  val relayYNft = Blake2b256("relay y nft".getBytes); val relayENft = Blake2b256("relay e nft".getBytes)
  val wyolo = Blake2b256("wyolo".getBytes); val pauseNft = Blake2b256("pause nft".getBytes)

  // One singleton box's state. "grow" is its own record tree (locks or returns); "paid" is its registry.
  // "until" is not in the box: it is R4 of the pause box a release or claim reads beside the relay.
  case class S(grow: Rows, paid: Rows, next: Long, capStart: Long, capUsed: Long, held: Long, until: Long = 0)
  def key(n: Long): Array[Byte] = Blake2b256(long8(n))
  // A registry is keyed by the record's key and row together: blake2b256(key ++ row) -> row.
  def paidKey(k: Array[Byte], row: Array[Byte]): Array[Byte] = Blake2b256(k ++ row)
  def regs(s: S): Regs = Map(
    R4 -> AvlTreeConstant(tree(prover(s.grow).digest)), R5 -> AvlTreeConstant(tree(prover(s.paid).digest)),
    R6 -> LongConstant(s.next), R7 -> LongArrayConstant(Array(s.capStart, s.capUsed)))
  // The Pool keeps its registry in R4 and its record tree in R5, the other way round from the Vault.
  def poolRegs(s: S): Regs = regs(s) ++ Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](
    R4 -> AvlTreeConstant(tree(prover(s.paid).digest)), R5 -> AvlTreeConstant(tree(prover(s.grow).digest)))
  def tok2(a: Array[Byte], n: Long, b: Array[Byte], m: Long) =
    Colls.fromArray(Array((Digest32Coll @@ coll(a), n), (Digest32Coll @@ coll(b), m)))
  def tok1(a: Array[Byte], n: Long) = Colls.fromArray(Array((Digest32Coll @@ coll(a), n)))

  var vaultTree: ErgoTree = _; var poolTree: ErgoTree = _; var otherTree: ErgoTree = _
  def vaultBox(s: S): ErgoBox = new ErgoBox(s.held, vaultTree, tokens(vaultNft), regs(s), txId, 0.toShort, 100)
  def poolBox(s: S): ErgoBox = new ErgoBox(YOLO, poolTree, tok2(poolNft, 1L, wyolo, s.held), poolRegs(s), txId, 0.toShort, 100)

  // What a transaction may deliberately get wrong.
  case class Bend(recorded: Long => Long = a => a, nextDelta: Long = 0, breakOther: Boolean = false, breakCap: Boolean = false,
                  moveScript: Boolean = false, dropNft: Boolean = false, heldDelta: Long = 0, valueDelta: Long = 0,
                  payHash: Boolean = true, payDelta: Long = 0, capStart: Option[Long] = None, short: BigInt = 0,
                  onBest: Boolean = true, inState: Boolean = true, relayToken: Boolean = true, fakeSource: Boolean = false,
                  keyOverride: Option[Array[Byte]] = None, swapToken: Boolean = false, recipientSize: Int = 32, staleBy: Int = 0,
                  pauseToken: Boolean = true, noPause: Boolean = false, swapData: Boolean = false, extraData: Boolean = false,
                  capUsed: Option[Long] = None, extraReg: Regs = Map())

  var curHeight = 0   // the height of the transaction being built; outputs are created at it
  def outBox(isVault: Boolean, s: S, b: Bend): ErgoBoxCandidate = {
    val ch = curHeight - b.staleBy
    var r: Regs = if (isVault) regs(s) else poolRegs(s)
    if (b.nextDelta != 0) r = r + (R6 -> LongConstant(s.next + b.nextDelta))
    if (b.breakCap) r = r + (R7 -> LongArrayConstant(Array(s.capStart, s.capUsed + 1)))
    b.capStart.foreach(cs => r = r + (R7 -> LongArrayConstant(Array(cs, b.capUsed.getOrElse(s.capUsed)))))
    r = r ++ b.extraReg
    val t = if (b.moveScript) otherTree else if (isVault) vaultTree else poolTree
    if (isVault) new ErgoBoxCandidate(s.held + b.heldDelta, t, ch, if (b.dropNft) tokens() else tokens(vaultNft), r)
    else new ErgoBoxCandidate(YOLO + b.valueDelta, t, ch,
      if (b.dropNft) tok1(wyolo, s.held + b.heldDelta) else tok2(poolNft, 1L, if (b.swapToken) Blake2b256("other".getBytes) else wyolo, s.held + b.heldDelta), r)
  }

  // LOCK on the Vault, or RETURN on the Pool: add an amount and record who receives it on the other chain.
  def add(isVault: Boolean, s: S, amount: Long, recipient: Array[Byte], b: Bend = Bend(), height: Int = 5000): (Result, S) = {
    curHeight = height
    val k = key(s.next); val row = recipient.take(b.recipientSize) ++ long8(b.recorded(amount))
    val proof = insertProof(prover(s.grow), k, row).get
    val honest = s.copy(grow = s.grow :+ ((k, row)), next = s.next + 1, held = s.held + amount)
    val claimed = if (b.breakOther) honest.copy(paid = honest.paid :+ ((key(999), long8(1L)))) else honest
    val self = if (isVault) vaultBox(s) else poolBox(s)
    val vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(0.toByte),
      1.toByte -> ByteArrayConstant(recipient.take(b.recipientSize)), 2.toByte -> ByteArrayConstant(proof))
    // Neither a lock nor a return reads a data input. extraData adds a stray one, which must change nothing.
    val stray = new ErgoBox(YOLO, otherTree, tokens(Blake2b256("stray".getBytes)), Map(), txId, 3.toShort, 100)
    (evaluateN(if (isVault) vaultTree else poolTree, self, IndexedSeq(outBox(isVault, claimed, b)), vars,
      if (b.extraData) IndexedSeq(stray) else IndexedSeq.empty, height), honest)
  }

  // RELEASE on the Vault, or CLAIM on the Pool: prove a record in the other chain's box and pay it out.
  // src / srcBox: the other chain's singleton as it stood at the proven header.
  def pay(isVault: Boolean, s: S, src: S, k0: Array[Byte], base: H, height: Int, relayTip: Int, b: Bend = Bend()): (Result, S) = {
    curHeight = height
    val k = b.keyOverride.getOrElse(k0)
    val realSrc = if (isVault) poolBox(src) else vaultBox(src)
    val srcBox = if (!b.fakeSource) realSrc   // a box with the same registers but without the other side's NFT
                 else new ErgoBox(realSrc.value, otherTree, tokens(Blake2b256("not the nft".getBytes)), realSrc.additionalRegisters, txId, 5.toShort, 100)
    val srcBytes = ErgoBox.sigmaSerializer.toBytes(srcBox)
    val neighbours = (1 to 12).map { i =>
      val nb = new ErgoBox(1000000L * i, otherTree, tokens(), Map(), scorex.util.bytesToId(Blake2b256(s"n$i".getBytes)), 0.toShort, 1)
      (nb.id.asInstanceOf[Array[Byte]], ErgoBox.sigmaSerializer.toBytes(nb)) }
    val stateEntries = if (b.inState) neighbours :+ ((srcBox.id.asInstanceOf[Array[Byte]], srcBytes)) else neighbours
    val stateRoot = prover(stateEntries).digest
    val hd = rebuilt(base, bs => { System.arraycopy(stateRoot, 0, bs, 97, 33); bs })
    val depth = if (isVault) 30 else 720
    val pauseBoxIn = pauseBox(s.until, if (b.pauseToken) pauseNft else Blake2b256("fake pause".getBytes))
    val cum = BigInt("987654321987654321")
    val pad = (1 to 4).map(i => (Blake2b256(s"p$i".getBytes).asInstanceOf[Array[Byte]], long8(i.toLong)))
    val bestEntries = if (b.onBest) pad :+ ((hd.id, long8(hd.height.toLong))) else pad
    val allEntries = Seq((hd.id, long8(hd.height.toLong) ++ long8(hd.nBits) ++ prover(bestEntries).digest ++ cum.toByteArray))
    val relayNft = if (isVault) relayYNft else relayENft
    val relay = new ErgoBox(YOLO, otherTree, tokens(if (b.relayToken) relayNft else Blake2b256("fake relay".getBytes)), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](
      R4 -> AvlTreeConstant(tree(prover(bestEntries).digest)), R5 -> AvlTreeConstant(tree(prover(allEntries).digest)), R6 -> IntConstant(relayTip),
      R7 -> ByteArrayConstant(Blake2b256("tip".getBytes)), R8 -> BigIntConstant((cum + hd.diff * depth - b.short).bigInteger)), txId, 3.toShort, 100)

    val rowOpt = src.grow.find(e => hex(e._1) == hex(k)).map(_._2)
    val row = rowOpt.getOrElse(new Array[Byte](40))
    val amount = java.nio.ByteBuffer.wrap(row.slice(32, 40)).getLong
    val pk = paidKey(k, row)   // the record's key in this side's registry
    val fresh = height.toLong >= s.capStart + (if (isVault) 2880 else 720)
    val honest = s.copy(paid = if (s.paid.exists(e => hex(e._1) == hex(pk))) s.paid else s.paid :+ ((pk, row)), held = s.held - amount,
      capStart = if (fresh) height.toLong else s.capStart, capUsed = (if (fresh) 0L else s.capUsed) + amount)
    val claimed = if (b.breakOther) honest.copy(grow = honest.grow :+ ((key(999), new Array[Byte](40)))) else honest
    val recipientTree = otherTree
    val wantHash = hex(Blake2b256(recipientTree.bytes)) == hex(row.slice(0, 32))
    val payTree = if (b.payHash && wantHash) recipientTree else compile("{ sigmaProp(HEIGHT > 99) }")
    val payOut = if (isVault) new ErgoBoxCandidate(amount + b.payDelta, payTree, 101, tokens(), Map())
                 else new ErgoBoxCandidate(1000000L, payTree, 101, tok1(wyolo, math.max(1L, amount + b.payDelta)), Map())
    val vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(1.toByte), 1.toByte -> ByteArrayConstant(hd.bytes),
      2.toByte -> ByteArrayConstant(lookupProof(prover(bestEntries), hd.id)), 3.toByte -> ByteArrayConstant(lookupProof(prover(allEntries), hd.id)),
      4.toByte -> ByteArrayConstant(srcBytes), 5.toByte -> ByteArrayConstant(lookupProof(prover(stateEntries), srcBox.id)),
      6.toByte -> ByteArrayConstant(k), 7.toByte -> ByteArrayConstant(lookupProof(prover(src.grow), k)),
      8.toByte -> ByteArrayConstant(insertProof(prover(s.paid), pk, row).getOrElse(Array[Byte]())))
    val self = if (isVault) vaultBox(s) else poolBox(s)
    val data = if (b.noPause) IndexedSeq(relay) else if (b.swapData) IndexedSeq(pauseBoxIn, relay) else IndexedSeq(relay, pauseBoxIn)
    (evaluateN(if (isVault) vaultTree else poolTree, self, IndexedSeq(outBox(isVault, claimed, b), payOut), vars, data, height), honest)
  }

  // ---------- the pause box (pause_v0.es) ----------
  val signers = Seq(5, 6, 7).map(k => G.groupGenerator.exp(CBigInt(java.math.BigInteger.valueOf(k))))
  var pauseTree: ErgoTree = _   // the pause script of the chain under test
  val COIN = YOLO               // the pause box's value: one coin of its chain
  def pauseRegs(until: Long): Regs = Map(R4 -> LongConstant(until))
  def pauseBox(until: Long, nft: Array[Byte] = pauseNft, created: Int = 100, t: ErgoTree = null): ErgoBox =
    new ErgoBox(COIN, if (t == null) pauseTree else t, tokens(nft), pauseRegs(until), txId, 7.toShort, created)
  // What a spend of the pause box may deliberately get wrong.
  case class PBend(valueDelta: Long = 0, dropNft: Boolean = false, moveScript: Boolean = false, r5: Boolean = false,
                   staleBy: Int = 0, noR4: Boolean = false, created: Option[Int] = None)
  // Spend the pause box at `height`, R4 going from until to newUntil. The box was created `age` blocks before.
  def pauseSpend(until: Long, newUntil: Long, height: Int, age: Int = 1000, b: PBend = PBend()): Result = {
    val self = pauseBox(until, created = height - age)
    var r: Regs = if (b.noR4) Map() else pauseRegs(newUntil)
    if (b.r5) r = r + (R5 -> ByteArrayConstant(Array[Byte](1)))
    val out = new ErgoBoxCandidate(COIN + b.valueDelta, if (b.moveScript) otherTree else pauseTree, b.created.getOrElse(height - b.staleBy),
      if (b.dropNft) tokens() else tokens(pauseNft), r)
    evaluateN(pauseTree, self, IndexedSeq(out), Map(), IndexedSeq.empty, height)
  }
  // A set is accepted when the script reduces to exactly "2 of these 3 keys". Checking the signatures themselves
  // is the stock threshold protocol and is not exercised here.
  def checkSig(name: String, expectAccept: Boolean, r: Result): Unit = {
    val want = CTHRESHOLD(2, signers.map(g => ProveDlog(g.asInstanceOf[CGroupElement].wrappedValue)))
    val got = r.prop == want
    check(name, expectAccept, r.copy(accepted = got, why = if (got) "reduces to 2 of the 3 signer keys" else r.why))
    if (!expectAccept && r.accepted) { fail += 1; println("FAIL | a set must never reduce to plain true: " + name) }
  }

  // ---------- start-up checks: what anyone can verify about a freshly made box, from its bytes alone ----------
  val emptyTree = tree(prover(Seq()).digest)
  def reg[T](b: ErgoBox, r: NonMandatoryRegisterId): Any = b.additionalRegisters.get(r).map(_.asInstanceOf[Constant[SType]].value).orNull
  def isTree(v: Any, want: sigma.data.AvlTreeData): Boolean = v match { case t: sigma.data.CAvlTree => t.treeData == want; case _ => false }
  def longs(v: Any): Seq[Long] = v match { case c: sigma.Coll[_] => c.toArray.toSeq.map(_.asInstanceOf[Long]); case _ => Seq() }
  def toks(b: ErgoBox): Seq[(String, Long)] = b.additionalTokens.toArray.toSeq.map(t => (hex(t._1.toArray), t._2))
  def startCheckSingle(bytes: Array[Byte], script: ErgoTree, wantTokens: Seq[(String, Long)], minValue: Long): Seq[(String, Boolean)] = {
    val b = ErgoBox.sigmaSerializer.fromBytes(bytes)
    Seq("script is the published one" -> (hex(b.ergoTree.bytes) == hex(script.bytes)),
      "tokens are exactly the expected ones" -> (toks(b) == wantTokens),
      "both trees are empty, insert-only, 32-byte keys" -> (isTree(reg(b, R4), emptyTree) && isTree(reg(b, R5), emptyTree)),
      "record number is 0" -> (reg(b, R6) == 0L),
      "cap state is (0, 0)" -> (longs(reg(b, R7)) == Seq(0L, 0L)),
      "no extra register" -> (b.additionalRegisters.size == 4),
      "value covers the minimum" -> (b.value >= minValue))
  }
  def startCheckPause(bytes: Array[Byte], script: ErgoTree): Seq[(String, Boolean)] = {
    val b = ErgoBox.sigmaSerializer.fromBytes(bytes)
    Seq("script is the published one" -> (hex(b.ergoTree.bytes) == hex(script.bytes)),
      "tokens are exactly the pause NFT" -> (toks(b) == Seq((hex(pauseNft), 1L))),
      "pause is 0 (not paused, not switched off)" -> (reg(b, R4) == 0L),
      "no extra register" -> (b.additionalRegisters.size == 1),
      "value is at least one coin" -> (b.value >= COIN))
  }
  def startCheckRelay(bytes: Array[Byte], script: ErgoTree, nft: Array[Byte], start: H): Seq[(String, Boolean)] = {
    val b = ErgoBox.sigmaSerializer.fromBytes(bytes)
    val best = prover(Seq((start.id, long8(start.height.toLong))))
    val work = reg(b, R8) match { case w: sigma.BigInt => BigInt(w.asInstanceOf[CBigInt].wrappedValue); case _ => BigInt(-1) }
    val all = prover(Seq((start.id, long8(start.height.toLong) ++ long8(start.nBits) ++ best.digest ++ work.toByteArray)))
    Seq("script is the published one" -> (hex(b.ergoTree.bytes) == hex(script.bytes)),
      "tokens are exactly the relay NFT" -> (toks(b) == Seq((hex(nft), 1L))),
      "start header bytes hash to the stated id" -> (hex(Blake2b256(start.bytes)) == hex(start.id) && hex(start.parsed.id.toArray) == hex(start.id)),
      "start header bytes are its canonical serialisation, version 2 or more" ->
        scala.util.Try(java.util.Arrays.equals(serialized(start), start.bytes) && start.parsed.version >= 2).getOrElse(false),
      "best-chain tree holds the start header and nothing else" -> isTree(reg(b, R4), tree(best.digest)),
      "all-headers tree holds the start header's row and nothing else" -> isTree(reg(b, R5), tree(all.digest)),
      "tip is the start header" -> (reg(b, R6) == start.height && (reg(b, R7) match { case c: sigma.Coll[_] => hex(c.toArray.map(_.asInstanceOf[Byte])) == hex(start.id); case _ => false })),
      "starting work is positive" -> (work > 0),
      "no extra register" -> (b.additionalRegisters.size == 5),
      "value is at least the floor" -> (b.value >= YOLO))
  }

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val dir = args(0)
    val ergoBase = load(args(1)).find(_.height == 1924817).get
    val yoloBase = { val a = Source.fromFile(args(2)).getLines().next().trim.split(" "); H(a(0).toInt, unhex(a(1)), unhex(a(2)), "yolo") }
    val zeros = "\"" + ("0" * 64) + "\""
    // The three NFT ids of vault_v0.es / pool_v0.es are zero placeholders, in the order relay, other side, pause.
    def fill(file: String, a: Array[Byte], b: Array[Byte], minDiff: BigInt = 0): ErgoTree = {
      val src = Source.fromFile(dir + "/" + file).mkString
      assert(zeros.r.findAllIn(src).length == 3 && src.contains(minDiffZero), file + ": placeholders are not as expected")
      compile(Seq(a, b, pauseNft).foldLeft(src)((x, id) => x.replaceFirst(zeros, "\"" + hex(id) + "\"")).replace(minDiffZero, "bigInt(\"" + minDiff + "\")"))
    }
    // pause_v0.es: three signer keys (the same placeholder hex three times) and the chain's MAX_PAUSE_BLOCKS.
    def fillPause(maxPause: Long): ErgoTree = {
      val gen = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
      val src = Source.fromFile(dir + "/pause_v0.es").mkString
      assert(gen.r.findAllIn(src).length == 3, "pause_v0.es: signer placeholders are not as expected")
      compile(signers.foldLeft(src.replace("MAX_PAUSE_BLOCKS", maxPause + "L"))((x, g) => x.replaceFirst(gen, hex(g.getEncoded.toArray))))
    }
    vaultTree = fill("vault_v0.es", relayYNft, poolNft); poolTree = fill("pool_v0.es", relayENft, vaultNft)
    otherTree = compile("{ sigmaProp(HEIGHT > 0) }")
    val pauseY = fillPause(20160L); val pauseE = fillPause(5040L)
    pauseTree = pauseE   // the Pool's claims come first
    println(s"vault_v0 tree: ${vaultTree.bytes.length} bytes; pool_v0 tree: ${poolTree.bytes.length} bytes; pause_v0 tree: ${pauseY.bytes.length} bytes")
    val rec = Blake2b256(otherTree.bytes)   // the recipient's script hash, same on both sides for the test
    val V = true; val P = false
    val E0 = 1925000   // an Ergo height
    val Y0 = 10000     // a YOLO height

    var vault = S(Vector(), Vector(), 0, 0, 0, SEED)
    var pool = S(Vector(), Vector(), 0, 0, 0, SUPPLY + 1)

    println("\n== Vault: lock ==")
    var r = add(V, vault, 5022 * YOLO, rec); check("lock 5,022 YOLO (the most allowed: half the cap)", true, r._1); vault = r._2
    r = add(V, vault, 3000 * YOLO, rec); check("lock 3,000 YOLO", true, r._1); vault = r._2
    r = add(V, vault, 5022 * YOLO, rec); check("lock 5,022 YOLO", true, r._1); vault = r._2
    check("lock one nano over half the cap", false, add(V, vault, 5022 * YOLO + 1, rec)._1)
    check("lock 5,022 in year two (the cap does not fall with the reward)", true, add(V, vault, 5022 * YOLO, rec, height = 1051200)._1)
    check("lock 5,022 in year eight", true, add(V, vault, 5022 * YOLO, rec, height = 1051200 * 7 + 5)._1)
    check("lock one nano over half the cap in year eight", false, add(V, vault, 5022 * YOLO + 1, rec, height = 1051200 * 7 + 5)._1)
    check("lock with a stray data input (none is read)", true, add(V, vault, 10 * YOLO, rec, Bend(extraData = true))._1)
    check("lock exactly 1 YOLO (the minimum)", true, add(V, vault, YOLO, rec)._1)
    check("lock below the minimum", false, add(V, vault, YOLO - 1, rec)._1)
    check("record more than was paid in", false, add(V, vault, 10 * YOLO, rec, Bend(recorded = _ + 1))._1)
    check("record less than was paid in", false, add(V, vault, 10 * YOLO, rec, Bend(recorded = _ - 1))._1)
    check("lock number not advanced", false, add(V, vault, 10 * YOLO, rec, Bend(nextDelta = -1))._1)
    check("lock touches the paid-returns registry", false, add(V, vault, 10 * YOLO, rec, Bend(breakOther = true))._1)
    check("lock touches the cap state", false, add(V, vault, 10 * YOLO, rec, Bend(breakCap = true))._1)
    check("lock moves the Vault to another script", false, add(V, vault, 10 * YOLO, rec, Bend(moveScript = true))._1)
    check("lock drops the Vault NFT", false, add(V, vault, 10 * YOLO, rec, Bend(dropNft = true))._1)
    check("recipient hash of the wrong length", false, add(V, vault, 10 * YOLO, rec, Bend(recipientSize = 31))._1)

    println("\n== Pool: claim (going out, YOLO to Ergo) ==")
    val vaultAtProof = vault   // the Vault as the Pool sees it at the proven YOLO header
    def claim(n: Long, height: Int = E0, tip: Int = 5000, b: Bend = Bend(), p: S = null): (Result, S) =
      pay(P, if (p == null) pool else p, vaultAtProof, key(n), yoloBase, height, tip, b)
    check("claim with the wYOLO sent to another script", false, claim(0, b = Bend(payHash = false))._1)
    check("claim paying one unit too many", false, claim(0, b = Bend(payDelta = 1))._1)
    check("claim paying one unit too few", false, claim(0, b = Bend(payDelta = -1))._1)
    check("claim taking one extra unit out of the Pool", false, claim(0, b = Bend(heldDelta = -1))._1)
    check("claim with work one unit short of 720 blocks", false, claim(0, b = Bend(short = 1))._1)
    check("claim at a header not on the relay's best chain", false, claim(0, b = Bend(onBest = false))._1)
    check("claim with a data input that is not Relay E", false, claim(0, b = Bend(relayToken = false))._1)
    check("claim with no pause box among the data inputs", false, claim(0, b = Bend(noPause = true))._1)
    check("claim with a second data input that is not the pause box", false, claim(0, b = Bend(pauseToken = false))._1)
    check("claim with the relay and the pause box in the wrong order", false, claim(0, b = Bend(swapData = true))._1)
    check("claim against a Vault box that is not in the state", false, claim(0, b = Bend(inState = false))._1)
    check("claim against a look-alike box without the Vault NFT", false, claim(0, b = Bend(fakeSource = true))._1)
    check("claim of a lock number that does not exist", false, claim(0, b = Bend(keyOverride = Some(key(77))))._1)
    check("claim that also changes the returns tree", false, claim(0, b = Bend(breakOther = true))._1)
    check("claim that changes the return number", false, claim(0, b = Bend(nextDelta = 1))._1)
    check("claim moves the Pool to another script", false, claim(0, b = Bend(moveScript = true))._1)
    check("claim drops the Pool NFT", false, claim(0, b = Bend(dropNft = true))._1)
    check("claim swaps the Pool's token for another", false, claim(0, b = Bend(swapToken = true))._1)
    check("claim reduces the Pool's ERG", false, claim(0, b = Bend(valueDelta = -1))._1)
    check("claim starts its cap window 21 blocks in the past", false, claim(0, b = Bend(capStart = Some(E0 - 21)))._1)
    r = claim(0); check("claim lock 0: 5,022 wYOLO", true, r._1); pool = r._2
    check("claim lock 0 a second time", false, claim(0)._1)
    check("claim lock 1 (3,000) with the relay in YOLO's year two: the cap is still 10,044", true, claim(1, height = E0 + 5, tip = 1051200)._1)
    r = claim(2, height = E0 + 5); check("claim lock 2 (5,022) in the same window: exactly 10,044", true, r._1); pool = r._2
    check("claim lock 1 (3,000) in the same window: 13,044 is over the 10,044 cap", false, claim(1, height = E0 + 6)._1)
    check("claim lock 1 on the last block of the window", false, claim(1, height = E0 + 719)._1)
    val idle = E0 + 720 * 5   // five windows later, nothing claimed in between
    check("after 5 idle days: window start set in the past, to take a missed day's cap", false,
      claim(1, height = idle, b = Bend(capStart = Some(E0 + 720)))._1)
    r = claim(1, height = E0 + 720); check("claim lock 1 on the first block of the next window", true, r._1); pool = r._2
    check("claim lock 2 again in a fresh window, where the cap would allow it", false, claim(2, height = E0 + 720 * 3)._1)
    check("claim lock 0 again in a fresh window, where the cap would allow it", false, claim(0, height = E0 + 720 * 3)._1)
    assert(SUPPLY + 1 - pool.held == 13044 * YOLO)

    println("\n== Pool: return ==")
    r = add(P, pool, 2000 * YOLO, rec); check("return 2,000 wYOLO", true, r._1); pool = r._2
    r = add(P, pool, 5022 * YOLO, rec); check("return 5,022 wYOLO (the most allowed), with no data input", true, r._1); pool = r._2
    check("return one unit over half the cap", false, add(P, pool, 5022 * YOLO + 1, rec)._1)
    check("return with a stray data input (none is read, so a stalled relay cannot block a return)", true, add(P, pool, 10 * YOLO, rec, Bend(extraData = true))._1)
    check("return below the minimum", false, add(P, pool, YOLO - 1, rec)._1)
    check("record more than was returned", false, add(P, pool, 10 * YOLO, rec, Bend(recorded = _ + 1))._1)
    check("return number not advanced", false, add(P, pool, 10 * YOLO, rec, Bend(nextDelta = -1))._1)
    check("return touches the paid-locks registry", false, add(P, pool, 10 * YOLO, rec, Bend(breakOther = true))._1)
    check("return touches the cap state", false, add(P, pool, 10 * YOLO, rec, Bend(breakCap = true))._1)
    check("return moves the Pool to another script", false, add(P, pool, 10 * YOLO, rec, Bend(moveScript = true))._1)
    check("return swaps the Pool's token for another", false, add(P, pool, 10 * YOLO, rec, Bend(swapToken = true))._1)
    check("return reduces the Pool's ERG", false, add(P, pool, 10 * YOLO, rec, Bend(valueDelta = -1))._1)

    println("\n== Vault: release (coming back, Ergo to YOLO) ==")
    val poolAtProof = pool
    pauseTree = pauseY
    def release(n: Long, height: Int = Y0, b: Bend = Bend()): (Result, S) = pay(V, vault, poolAtProof, key(n), ergoBase, height, 1925000, b)
    check("release paying another script", false, release(0, b = Bend(payHash = false))._1)
    check("release paying one nano too few", false, release(0, b = Bend(payDelta = -1))._1)
    check("release paying more out of the payer's own pocket (allowed)", true, release(0, b = Bend(payDelta = 1))._1)
    check("release taking one extra nano out of the Vault", false, release(0, b = Bend(heldDelta = -1))._1)
    check("release with work one unit short of 30 blocks", false, release(0, b = Bend(short = 1))._1)
    check("release at a header not on the relay's best chain", false, release(0, b = Bend(onBest = false))._1)
    check("release with a data input that is not Relay Y", false, release(0, b = Bend(relayToken = false))._1)
    check("release with no pause box among the data inputs", false, release(0, b = Bend(noPause = true))._1)
    check("release with a second data input that is not the pause box", false, release(0, b = Bend(pauseToken = false))._1)
    check("release with the relay and the pause box in the wrong order", false, release(0, b = Bend(swapData = true))._1)
    check("release against a Pool box that is not in the state", false, release(0, b = Bend(inState = false))._1)
    check("release against a look-alike box without the Pool NFT", false, release(0, b = Bend(fakeSource = true))._1)
    check("release of a return number that does not exist", false, release(0, b = Bend(keyOverride = Some(key(77))))._1)
    check("release that also changes the locks tree", false, release(0, b = Bend(breakOther = true))._1)
    check("release moves the Vault to another script", false, release(0, b = Bend(moveScript = true))._1)
    check("release drops the Vault NFT", false, release(0, b = Bend(dropNft = true))._1)
    check("release starts its cap window 81 blocks in the past", false, release(0, b = Bend(capStart = Some(Y0 - 81)))._1)
    r = release(0); check("release return 0: 2,000 YOLO", true, r._1); vault = r._2
    check("release return 0 a second time", false, release(0)._1)
    r = pay(V, vault, poolAtProof, key(1), ergoBase, Y0 + 3, 1925000); check("release return 1 (5,022) in the same window: 7,022 used", true, r._1); vault = r._2
    assert(vault.held - SEED == SUPPLY + 1 - pool.held, "YOLO in the Vault must equal wYOLO outside the Pool")
    println(s"      books after the round trip: Vault holds ${(vault.held - SEED) / YOLO} YOLO; wYOLO outside the Pool ${(SUPPLY + 1 - pool.held) / YOLO}")

    // One more payout that would be accepted now: return (or lock) number 50, 7 YOLO, not yet paid.
    def payNow(side: Boolean, s: S, height: Int, b: Bend = Bend()): Result =
      if (side == V) pay(V, s, poolAtProof.copy(grow = poolAtProof.grow :+ ((key(50), rec ++ long8(7 * YOLO)))), key(50), ergoBase, height, 1925000, b)._1
      else pay(P, s, vaultAtProof.copy(grow = vaultAtProof.grow :+ ((key(50), rec ++ long8(7 * YOLO)))), key(50), yoloBase, height, 5000, b)._1
    val sides = Seq((V, "Vault", Y0 + 100, pauseY, 20160L), (P, "Pool", E0 + 3000, pauseE, 5040L))

    println("\n== Pause, as the Vault and the Pool read it ==")
    for ((side, name, h, pt, _) <- sides) {
      pauseTree = pt
      val s0 = if (side == V) vault else pool
      val kind = if (side == V) "release" else "claim"; val in = if (side == V) "lock" else "return"
      check(s"$name: a $kind with the pause box at 0", true, payNow(side, s0, h))
      val paused = s0.copy(until = h + 100)
      check(s"$name: $kind while paused", false, payNow(side, paused, h + 50))
      check(s"$name: $kind on the last paused block", false, payNow(side, paused, h + 100))
      check(s"$name: $kind on the first block after the pause ends by itself", true, payNow(side, paused, h + 101))
      check(s"$name: $kind while paused, pause box left out", false, payNow(side, paused, h + 50, Bend(noPause = true)))
      check(s"$name: $kind while paused, reading an unpaused look-alike without the pause NFT", false, payNow(side, s0, h + 50, Bend(pauseToken = false)))
      check(s"$name: $kind with the pause switched off for good (-1)", true, payNow(side, s0.copy(until = -1), h))
      check(s"$name: $in while paused (no data input, still works)", true, add(side, paused, 10 * YOLO, rec)._1)
      val old = if (side == V) 80 else 20
      check(s"$name: $in with the output's creation height $old blocks old (allowed)", true, add(side, s0, 10 * YOLO, rec, Bend(staleBy = old), height = h)._1)
      check(s"$name: $in with the output's creation height ${old + 1} blocks old", false, add(side, s0, 10 * YOLO, rec, Bend(staleBy = old + 1), height = h)._1)
      check(s"$name: $kind with the output's creation height ${old + 1} blocks old", false, payNow(side, s0, h, Bend(staleBy = old + 1)))
    }

    // The successor of the Vault or the Pool may not set R8. The successor with R4 to R7 only is accepted in the section
    // above at the same state and height: "Vault: a release with the pause box at 0", "Pool: a claim with the pause box
    // at 0", and, with an older creation height, "Vault: lock with the output's creation height 80 blocks old (allowed)"
    // and "Pool: return with the output's creation height 20 blocks old (allowed)".
    // A successor with R9 set and R8 absent is not tried: registers are packed from R4 with no gap, and the box
    // serialiser refuses a gap (shown below), so no transaction can carry such a box.
    println("\n== No register above R7 on the successor ==")
    for ((side, name, h, pt, _) <- sides) {
      pauseTree = pt
      val s0 = if (side == V) vault else pool
      val kind = if (side == V) "release" else "claim"; val in = if (side == V) "lock" else "return"
      check(s"$name: $in with the successor's R8 set to 1,000 bytes", false, add(side, s0, 10 * YOLO, rec, Bend(extraReg = spareBytes(R8)), height = h)._1)
      check(s"$name: $in with the successor's R8 set to a Long", false, add(side, s0, 10 * YOLO, rec, Bend(extraReg = spareLong(R8)), height = h)._1)
      check(s"$name: $kind with the successor's R8 set to 1,000 bytes", false, payNow(side, s0, h, Bend(extraReg = spareBytes(R8))))
      check(s"$name: $kind with the successor's R8 set to a Long", false, payNow(side, s0, h, Bend(extraReg = spareLong(R8))))
    }
    val gap = new ErgoBoxCandidate(vault.held, vaultTree, Y0, tokens(vaultNft), regs(vault) ++ spareBytes(R9))
    println(s"      a Vault successor with R9 set and R8 absent: the box serialiser refuses it: ${scala.util.Try(ErgoBoxCandidate.serializer.toBytes(gap)).isFailure}")

    println("\n== Burial floor (MIN_DIFF) ==")
    for ((side, name, h, pt, _) <- sides) {
      pauseTree = pt
      val (keepV, keepP) = (vaultTree, poolTree)
      val base = if (side == V) ergoBase else yoloBase; val depth = if (side == V) 30 else 720
      val s0 = if (side == V) vault else pool
      // MIN_DIFF at twice the proven header's difficulty: it needs depth times MIN_DIFF on top, not depth times its own.
      vaultTree = fill("vault_v0.es", relayYNft, poolNft, base.diff * 2); poolTree = fill("pool_v0.es", relayENft, vaultNft, base.diff * 2)
      check(s"$name: MIN_DIFF twice the header's difficulty, $depth blocks of the header's own work on top", false, payNow(side, s0, h))
      check(s"$name:   $depth times MIN_DIFF on top", true, payNow(side, s0, h, Bend(short = -(base.diff * depth))))
      check(s"$name:   one unit short of that", false, payNow(side, s0, h, Bend(short = -(base.diff * depth) + 1)))
      // MIN_DIFF below the header's difficulty changes nothing.
      vaultTree = fill("vault_v0.es", relayYNft, poolNft, base.diff / 2); poolTree = fill("pool_v0.es", relayENft, vaultNft, base.diff / 2)
      check(s"$name: MIN_DIFF half the header's difficulty, $depth blocks of its own work on top", true, payNow(side, s0, h))
      check(s"$name:   one unit short", false, payNow(side, s0, h, Bend(short = 1)))
      vaultTree = keepV; poolTree = keepP
    }

    // The registry is keyed by blake2b256(key ++ row). A false state of the other side (a header buried on the relay by
    // whoever can) is stood in for by a source box holding the row given; it carries the other side's NFT, as such a
    // box would. Each payout comes on a fresh box, in a fresh window.
    println("\n== Paid registry: rows the other side could not write, and records with the same number ==")
    val ergoOther = load(args(1)).find(h => h.height == 1924818 && h.tag == "main").get
    for ((side, name, base, other, tip, minName) <- Seq((P, "Pool", yoloBase, yoloBase, 5000, "the Vault's MIN_LOCK"),
                                                          (V, "Vault", ergoBase, ergoOther, 1925000, "the Pool's MIN_RETURN"))) {
      pauseTree = if (side == V) pauseY else pauseE
      val kind = if (side == V) "release" else "claim"
      val h0 = if (side == V) Y0 + 50000 else E0 + 50000
      val s0 = S(Vector(), Vector(), 0, 0, 0, if (side == V) 40000 * YOLO else SUPPLY + 1)
      def src(rows: (Long, Array[Byte])*): S =
        S(rows.map { case (n, r) => (key(n), r) }.toVector, Vector(), rows.size.toLong, 0, 0, if (side == V) SUPPLY else 40000 * YOLO)
      def row(amount: Long): Array[Byte] = rec ++ long8(amount)
      def one(r: Array[Byte], s: S = s0, h: Int = h0): (Result, S) = pay(side, s, src((0L, r)), key(0), base, h, tip)
      check(s"$name: $kind of a forged row of 1 unit", false, one(row(1L))._1)
      check(s"$name: $kind of a forged row one unit under $minName (1 YOLO)", false, one(row(YOLO - 1))._1)
      check(s"$name: $kind of a forged row one unit over half the cap", false, one(row(LIMIT / 2 + 1))._1)
      check(s"$name: $kind of a row of exactly the minimum, 1 YOLO", true, one(row(YOLO))._1)
      check(s"$name: $kind of a row of exactly half the cap, 5,022 YOLO", true, one(row(LIMIT / 2))._1)
      check(s"$name: $kind of a forged 41-byte row (10 YOLO, one byte more)", false, one(row(10 * YOLO) ++ Array[Byte](0))._1)
      val big = row(10 * YOLO) ++ new Array[Byte](65000 - 40)
      check(s"$name: $kind of a forged ${big.length}-byte row (10 YOLO, then padding)", false, one(big)._1)
      // A forged in-bounds row takes number 0 first; the honest row with that number is a different record.
      val honestRow = row(7 * YOLO)
      val f1 = one(row(YOLO)); check(s"$name: forged in-bounds row (1 YOLO) paid at number 0", true, f1._1)
      val f2 = one(honestRow, f1._2, h0 + 1); check(s"$name:   then the honest row (7 YOLO) at number 0: a second record", true, f2._1)
      check(s"$name:   the same honest row a second time", false, one(honestRow, f2._2, h0 + 2)._1)
      // The same number and row, proven again through another header (a later box of the other side, one record on).
      val h1 = one(honestRow); check(s"$name: honest row (7 YOLO) at number 0 paid", true, h1._1)
      val later = src((0L, honestRow), (1L, row(3 * YOLO)))
      check(s"$name:   the same number and row proven from another header", false, pay(side, h1._2, later, key(0), other, h0 + 1, tip)._1)
      check(s"$name:   control: number 1 proven from that header", true, pay(side, h1._2, later, key(1), other, h0 + 1, tip)._1)
    }

    println("\n== The pause box itself (pause_v0.es) ==")
    for ((_, name, _, pt, week) <- sides) {
      pauseTree = pt
      val chain = if (name == "Vault") "YOLO" else "Ergo"
      val h = 2000000
      checkSig(s"$chain: pause for a week ($week blocks)", true, pauseSpend(0, h + week, h))
      checkSig(s"$chain: pause for a week and one block", false, pauseSpend(0, h + week + 1, h))
      checkSig(s"$chain: renew a running pause", true, pauseSpend(h + 100, h + 50 + week, h + 50))
      checkSig(s"$chain: end a pause early (set 0)", true, pauseSpend(h + 100, 0, h + 50))
      checkSig(s"$chain: switch the pause off for good (-1)", true, pauseSpend(h + 100, -1, h + 50))
      checkSig(s"$chain: set a negative height other than -1", false, pauseSpend(0, -2, h))
      checkSig(s"$chain: set after it was switched off for good", false, pauseSpend(-1, h + 100, h))
      checkSig(s"$chain: set back to 0 after it was switched off for good", false, pauseSpend(-1, 0, h))
      checkSig(s"$chain: set that takes one nano out of the box", false, pauseSpend(0, h + 100, h, b = PBend(valueDelta = -1)))
      checkSig(s"$chain: set that adds value (allowed)", true, pauseSpend(0, h + 100, h, b = PBend(valueDelta = 1)))
      checkSig(s"$chain: set that drops the pause NFT", false, pauseSpend(0, h + 100, h, b = PBend(dropNft = true)))
      checkSig(s"$chain: set that moves the box to another script", false, pauseSpend(0, h + 100, h, b = PBend(moveScript = true)))
      checkSig(s"$chain: set that writes an R5 (a larger box owes more rent)", false, pauseSpend(0, h + 100, h, b = PBend(r5 = true)))
      checkSig(s"$chain: set that leaves R4 out", false, pauseSpend(0, h + 100, h, b = PBend(noR4 = true)))
      checkSig(s"$chain: set with the output's creation height 2,880 blocks old (allowed)", true, pauseSpend(0, h + 100, h, b = PBend(staleBy = 2880)))
      checkSig(s"$chain: set with the output's creation height 2,881 blocks old", false, pauseSpend(0, h + 100, h, b = PBend(staleBy = 2881)))
      // Refresh: no signature, open only to an old box, R4 unchanged.
      val oldEnough = 525601
      check(s"$chain: refresh a box 525,601 blocks old, no signature", true, pauseSpend(0, 0, h, age = oldEnough))
      check(s"$chain: refresh a box 525,600 blocks old (needs the signers)", false, pauseSpend(0, 0, h, age = oldEnough - 1))
      checkSig(s"$chain:   the same spend with two signatures is a set", true, pauseSpend(0, 0, h, age = oldEnough - 1))
      check(s"$chain: refresh after the pause was switched off for good", true, pauseSpend(-1, -1, h, age = oldEnough))
      check(s"$chain: a young box at -1 cannot be spent at all", false, pauseSpend(-1, -1, h))
      checkSig(s"$chain:   not by the signers either", false, pauseSpend(-1, -1, h))
      check(s"$chain: refresh while a pause is running, R4 kept", true, pauseSpend(h + 100, h + 100, h, age = oldEnough))
      check(s"$chain: refresh that sets a pause (needs the signers)", false, pauseSpend(0, h + 100, h, age = oldEnough))
      check(s"$chain: refresh that ends a running pause (needs the signers)", false, pauseSpend(h + 100, 0, h, age = oldEnough))
      check(s"$chain: refresh that switches the pause off for good (needs the signers)", false, pauseSpend(0, -1, h, age = oldEnough))
      check(s"$chain: refresh that takes one nano out", false, pauseSpend(0, 0, h, age = oldEnough, b = PBend(valueDelta = -1)))
      check(s"$chain: refresh that writes an R5", false, pauseSpend(0, 0, h, age = oldEnough, b = PBend(r5 = true)))
      check(s"$chain: refresh that drops the pause NFT", false, pauseSpend(0, 0, h, age = oldEnough, b = PBend(dropNft = true)))
      check(s"$chain: refresh that moves the box to another script", false, pauseSpend(0, 0, h, age = oldEnough, b = PBend(moveScript = true)))
      check(s"$chain: refresh whose output is itself 2,881 blocks old", false, pauseSpend(0, 0, h, age = oldEnough, b = PBend(staleBy = 2881)))
      check(s"$chain: refresh whose output is dated one block ahead (not checked here; a node refuses such a box)", true, pauseSpend(0, 0, h, age = oldEnough, b = PBend(created = Some(h + 1))))
    }

    println("\n== Start-up checks ==")
    println(s"      empty tree digest: ${hex(prover(Seq()).digest)}  (flags: insert only; key length 32; value length open)")
    def verdict(name: String, expectGood: Boolean, items: Seq[(String, Boolean)]): Unit = {
      val bad = items.filterNot(_._2).map(_._1)
      check(name, expectGood, Result(bad.isEmpty, 0, if (bad.isEmpty) "all checks hold" else "caught: " + bad.mkString("; ")))
    }
    val v0 = S(Vector(), Vector(), 0, 0, 0, SEED); val p0 = S(Vector(), Vector(), 0, 0, 0, SUPPLY + 1)
    def vb(s: S): Array[Byte] = ErgoBox.sigmaSerializer.toBytes(vaultBox(s))
    def pb(s: S): Array[Byte] = ErgoBox.sigmaSerializer.toBytes(poolBox(s))
    val vTok = Seq((hex(vaultNft), 1L)); val pTok = Seq((hex(poolNft), 1L), (hex(wyolo), SUPPLY + 1))
    verdict("a correctly made Vault", true, startCheckSingle(vb(v0), vaultTree, vTok, SEED))
    verdict("Vault with one lock already written in", false, startCheckSingle(vb(v0.copy(grow = Vector((key(0), rec ++ long8(5 * YOLO))), next = 1)), vaultTree, vTok, SEED))
    verdict("Vault with a lock written in and the number left at 0", false, startCheckSingle(vb(v0.copy(grow = Vector((key(7), rec ++ long8(5 * YOLO))))), vaultTree, vTok, SEED))
    verdict("Vault with a return already marked paid", false, startCheckSingle(vb(v0.copy(paid = Vector((key(0), rec ++ long8(1L))))), vaultTree, vTok, SEED))
    verdict("Vault with a fifth register", false, startCheckSingle(ErgoBox.sigmaSerializer.toBytes(new ErgoBox(SEED, vaultTree, tokens(vaultNft), regs(v0) + (R8 -> LongConstant(0L)), txId, 0.toShort, 100)), vaultTree, vTok, SEED))
    verdict("Vault with the cap already used", false, startCheckSingle(vb(v0.copy(capUsed = 1)), vaultTree, vTok, SEED))
    verdict("Vault under a different script", false, startCheckSingle(ErgoBox.sigmaSerializer.toBytes(new ErgoBox(SEED, otherTree, tokens(vaultNft), regs(v0), txId, 0.toShort, 100)), vaultTree, vTok, SEED))
    verdict("a correctly made Pool", true, startCheckSingle(pb(p0), poolTree, pTok, YOLO))
    verdict("Pool holding one wYOLO unit less than was made", false, startCheckSingle(pb(p0.copy(held = SUPPLY)), poolTree, pTok, YOLO))
    verdict("Pool with a lock already marked paid", false, startCheckSingle(pb(p0.copy(paid = Vector((key(0), rec ++ long8(1L))))), poolTree, pTok, YOLO))
    verdict("Pool with a return already written in", false, startCheckSingle(pb(p0.copy(grow = Vector((key(0), rec ++ long8(1L))))), poolTree, pTok, YOLO))
    pauseTree = pauseY
    def qb(b: ErgoBox): Array[Byte] = ErgoBox.sigmaSerializer.toBytes(b)
    verdict("a correctly made pause box", true, startCheckPause(qb(pauseBox(0)), pauseY))
    verdict("pause box that starts paused", false, startCheckPause(qb(pauseBox(999999)), pauseY))
    verdict("pause box that starts switched off for good", false, startCheckPause(qb(pauseBox(-1)), pauseY))
    verdict("pause box compiled for the other chain's week", false, startCheckPause(qb(pauseBox(0, t = pauseE)), pauseY))
    verdict("pause box with another token", false, startCheckPause(qb(pauseBox(0, nft = Blake2b256("x".getBytes))), pauseY))
    verdict("pause box with an R5", false, startCheckPause(qb(new ErgoBox(COIN, pauseY, tokens(pauseNft), pauseRegs(0) + (R5 -> ByteArrayConstant(Array[Byte](1))), txId, 7.toShort, 100)), pauseY))
    val relayTree0 = compile(Source.fromFile(dir + "/relay_y_v0.es").mkString)
    def rb(st: State, t: ErgoTree = relayTree0): Array[Byte] = ErgoBox.sigmaSerializer.toBytes(new ErgoBox(YOLO, t, tokens(relayYNft), st.registers, txId, 0.toShort, 100))
    val startH = ergoBase
    verdict("a correctly made Relay Y", true, startCheckRelay(rb(startAt(startH)), relayTree0, relayYNft, startH))
    val two = submit(relayTree0, startAt(startH), load(args(1)).find(h => h.height == 1924818 && h.tag == "orphan").get)._2
    verdict("Relay Y that already holds a second header", false, startCheckRelay(rb(two), relayTree0, relayYNft, startH))
    verdict("Relay Y whose tip is not the start header", false, startCheckRelay(rb(startAt(startH).copy(tipId = Blake2b256("x".getBytes))), relayTree0, relayYNft, startH))
    verdict("Relay Y whose start header was edited (id no longer matches)", false,
      startCheckRelay(rb(startAt(startH)), relayTree0, relayYNft, startH.copy(bytes = { val x = startH.bytes.clone(); x(140) = (x(140) ^ 1).toByte; x })))
    // The ignored size byte set to 1: the id is the hash of the edited bytes, so the box matches it, but no child of this
    // header could ever be recorded (the relay refuses bytes that are not a header's own serialisation).
    val size1 = rebuilt(startH, bs => { bs(sizeByteAt(bs)) = 1; bs })
    verdict("Relay Y started on a header whose ignored size byte is 1 (id of the edited bytes)", false, startCheckRelay(rb(startAt(size1)), relayTree0, relayYNft, size1))
    verdict("Relay Y under a different script", false, startCheckRelay(rb(startAt(startH), otherTree), relayTree0, relayYNft, startH))

    // ---------- the cap pair R7 a new Vault or Pool starts with ----------
    // R7 starts as (0, 0), as startCheckSingle above demands; (the creation height, 0) is tried beside it. Each start value
    // is tried on a young chain (box made at 100, so payouts come below WINDOW) and on an old one (box made at 2,000,000),
    // on each side. The other side's box holds six records of 5,022 (half the cap each) and a seventh of 1 YOLO.
    println("\n== Start-up: R7 starts as (0, 0) or as (the creation height, 0) ==")
    val capSrcRows: Rows = (0 until 6).map(i => (key(i.toLong), rec ++ long8(5022 * YOLO))).toVector :+ ((key(6), rec ++ long8(YOLO)))
    for ((side, name, window) <- Seq((V, "Vault", 2880L), (P, "Pool", 720L)); (age, made) <- Seq(("young", 100L), ("old", 2000000L))) {
      pauseTree = if (side == V) pauseY else pauseE
      val src = S(capSrcRows, Vector(), 7, 0, 0, if (side == V) SUPPLY else 40000 * YOLO)   // the other side's box, as proven
      val base = if (side == V) ergoBase else yoloBase; val tip = if (side == V) 1925000 else 5000
      def p(s: S, n: Long, h: Long, b: Bend = Bend()): (Result, S) = pay(side, s, src, key(n), base, h.toInt, tip, b)
      for ((label, start) <- Seq(("(0, 0)", 0L), (s"($made, 0)", made))) {
        val tag = s"$name, $age chain, R7 $label:"
        val s0 = S(Vector(), Vector(), 0, start, 0, if (side == V) 40000 * YOLO else SUPPLY + 1)
        val h1 = made + 50
        val r1 = p(s0, 0, h1); val ws = r1._2.capStart; val end = ws + window
        check(s"$tag first payout (5,022) at $h1", true, r1._1, s"(window starts at $ws, the next at $end)")
        val alt = if (ws == h1) start else h1
        check(s"$tag   the same payout writing window start $alt instead", false, p(s0, 0, h1, Bend(capStart = Some(alt)))._1)
        val r2 = p(r1._2, 1, h1 + 1)
        check(s"$tag   second payout (5,022) at ${h1 + 1}: exactly 10,044", true, r2._1)
        check(s"$tag   third payout (1 YOLO) at ${h1 + 1}", false, p(r2._2, 6, h1 + 1)._1)
        check(s"$tag   third payout on the window's last block, ${end - 1}", false, p(r2._2, 6, end - 1)._1)
        check(s"$tag   third payout at $end, the first block of a new window", true, p(r2._2, 6, end)._1)
        println(s"      $tag 10,044 out from block $h1; the next payout may come at $end, ${end - h1} blocks after the first")
      }
    }
    // The steady state, whatever R7 started as: a new window starts no earlier than the old start + WINDOW and no more
    // than SLACK blocks back, so windows never overlap. Two caps can still leave on adjacent blocks (the last block of
    // one window and the first of the next), but a third needs another WINDOW blocks.
    for ((side, name, window, slack) <- Seq((V, "Vault", 2880L, 80L), (P, "Pool", 720L, 20L))) {
      pauseTree = if (side == V) pauseY else pauseE
      val src = S(capSrcRows, Vector(), 7, 0, 0, if (side == V) SUPPLY else 40000 * YOLO)
      val base = if (side == V) ergoBase else yoloBase; val tip = if (side == V) 1925000 else 5000
      def p(s: S, n: Long, h: Long, b: Bend = Bend()): (Result, S) = pay(side, s, src, key(n), base, h.toInt, tip, b)
      val c = 2000000L; val first = c + window - 1; val w2 = c + window; val w3 = w2 + window
      val tag = s"$name, steady state:"
      var s = S(Vector(), Vector(), 0, c, 0, if (side == V) 40000 * YOLO else SUPPLY + 1)
      var r = p(s, 0, first); check(s"$tag 5,022 on the last block of a window ($first)", true, r._1); s = r._2
      r = p(s, 1, first); check(s"$tag   5,022 more on that block: 10,044", true, r._1); s = r._2
      check(s"$tag   next block: new window, start set $slack back to ${w2 - slack}", false, p(s, 2, w2, Bend(capStart = Some(w2 - slack)))._1)
      r = p(s, 2, w2); check(s"$tag   next block: new window, start = HEIGHT ($w2)", true, r._1); s = r._2
      r = p(s, 3, w2); check(s"$tag   5,022 more in that window: 10,044", true, r._1); s = r._2
      check(s"$tag   reset at ${w2 + window - slack}, its start + WINDOW - SLACK, count restarted: follows from the unchanged not-fresh rule", false,
        p(s, 4, w2 + window - slack, Bend(capStart = Some(w2 + window - slack), capUsed = Some(5022 * YOLO)))._1)
      // The state the old rule allowed: this window's start set SLACK back, to w2 - SLACK. The next window may not start
      // before w2 - SLACK + WINDOW, so at that HEIGHT a start set SLACK back is refused (the old rule took it).
      val back = s.copy(capStart = w2 - slack); val hR = w2 - slack + window
      check(s"$tag   window started SLACK back (${w2 - slack}): reset at $hR, start set SLACK back (${hR - slack})", false,
        p(back, 4, hR, Bend(capStart = Some(hR - slack)))._1)
      check(s"$tag     the same reset, start = HEIGHT ($hR)", true, p(back, 4, hR)._1)
      r = p(s, 4, w3); check(s"$tag   at $w3, $w2 + WINDOW: a third window", true, r._1); s = r._2
      r = p(s, 5, w3); check(s"$tag   5,022 more in the third window: 10,044", true, r._1); s = r._2
      println(s"      $tag 30,132 out between blocks $first and $w3, ${w3 - first + 1} blocks (WINDOW is $window); the most out in any " +
        s"$window blocks in a row is 20,088, as in blocks $first to ${first + window - 1} (paid on $first and $w2)")
    }

    // Where a new window may start: within SLACK of HEIGHT and not before the old start + WINDOW.
    println("\n== Where a new window may start ==")
    for ((side, name, window, slack) <- Seq((V, "Vault", 2880L, 80L), (P, "Pool", 720L, 20L))) {
      pauseTree = if (side == V) pauseY else pauseE
      val src = S(capSrcRows, Vector(), 7, 0, 0, if (side == V) SUPPLY else 40000 * YOLO)
      val base = if (side == V) ergoBase else yoloBase; val tip = if (side == V) 1925000 else 5000
      def p(s: S, n: Long, h: Long, b: Bend = Bend()): Result = pay(side, s, src, key(n), base, h.toInt, tip, b)._1
      val c = 2000000L
      val s = S(Vector(), Vector(), 0, c, 5022 * YOLO, if (side == V) 40000 * YOLO else SUPPLY + 1)   // window from c, half used
      val hA = c + window + slack / 2   // the last window began less than WINDOW + SLACK ago
      val tag = s"$name, window from $c:"
      check(s"$tag new window at $hA, start set SLACK back (${hA - slack})", false, p(s, 0, hA, Bend(capStart = Some(hA - slack))))
      check(s"$tag   start = HEIGHT ($hA)", true, p(s, 0, hA))
      check(s"$tag   start = old start + WINDOW (${c + window}), the earliest allowed", true, p(s, 0, hA, Bend(capStart = Some(c + window))))
      check(s"$tag   start one block before that (${c + window - 1})", false, p(s, 0, hA, Bend(capStart = Some(c + window - 1))))
      check(s"$tag   start one block ahead of HEIGHT (${hA + 1})", false, p(s, 0, hA, Bend(capStart = Some(hA + 1))))
      check(s"$tag reset at ${c + window - slack}, old start + WINDOW - SLACK, start = HEIGHT: follows from the unchanged not-fresh rule", false,
        p(s, 0, c + window - slack, Bend(capStart = Some(c + window - slack), capUsed = Some(5022 * YOLO))))
      // The state the old rule allowed: the window started SLACK back, at c - SLACK. At c - SLACK + WINDOW a new start
      // set SLACK back would be before the old start + WINDOW.
      val back = s.copy(capStart = c - slack); val hR = c - slack + window
      check(s"$tag window started SLACK back (${c - slack}) instead: reset at $hR, start set SLACK back (${hR - slack})", false,
        p(back, 0, hR, Bend(capStart = Some(hR - slack))))
      check(s"$tag   the same reset, start = HEIGHT ($hR)", true, p(back, 0, hR))
      check(s"$tag reset at ${c + window}, old start + WINDOW, start = HEIGHT", true, p(s, 0, c + window))
      val hB = c + window + slack + 5   // idle for more than WINDOW + SLACK: a start SLACK back is still allowed
      check(s"$tag new window at $hB, start set SLACK back (${hB - slack}), after old start + WINDOW", true, p(s, 0, hB, Bend(capStart = Some(hB - slack))))
      check(s"$tag   start SLACK + 1 back (${hB - slack - 1})", false, p(s, 0, hB, Bend(capStart = Some(hB - slack - 1))))
    }

    println(s"\nTOTAL: $pass passed, $fail failed")
    if (fail > 0) sys.exit(1)
  }
}
