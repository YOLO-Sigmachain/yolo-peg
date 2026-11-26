// Test harness for vault_v0.es and pool_v0.es. Uses the helpers in RelayHarness.scala.
//
// The Vault and the Pool are each one box. A test builds the transaction that spends it and evaluates the
// compiled tree with the stock Sigma 6.0.7 interpreter. The other chain is stood in for by a relay box and a
// state tree made by the harness: the relay contracts are tested separately in RelayHarness.
//
// Run:  scala-cli --power run --server=false --offline --main-class PegHarness RelayHarness.scala PegHarness.scala -- <dir with the .es files> <fork headers> <yolo state proofs>

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8}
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
  val LIMIT_Y1 = 20088L * YOLO         // a tenth of a day's miner emission in year one

  val vaultNft = Blake2b256("vault nft".getBytes); val poolNft = Blake2b256("pool nft".getBytes)
  val relayYNft = Blake2b256("relay y nft".getBytes); val relayENft = Blake2b256("relay e nft".getBytes)
  val wyolo = Blake2b256("wyolo".getBytes)

  // One singleton box's state. "grow" is its own record tree (locks or returns); "paid" is its registry.
  case class S(grow: Rows, paid: Rows, next: Long, capStart: Long, capUsed: Long, held: Long, until: Long = 0)
  def key(n: Long): Array[Byte] = Blake2b256(long8(n))
  def regs(s: S): Regs = Map(
    R4 -> AvlTreeConstant(tree(prover(s.grow).digest)), R5 -> AvlTreeConstant(tree(prover(s.paid).digest)),
    R6 -> LongConstant(s.next), R7 -> LongArrayConstant(Array(s.capStart, s.capUsed)), R8 -> LongConstant(s.until))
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
                  payHash: Boolean = true, payDelta: Long = 0, capStart: Option[Long] = None, short: Int = 0,
                  onBest: Boolean = true, inState: Boolean = true, relayToken: Boolean = true, fakeSource: Boolean = false,
                  keyOverride: Option[Array[Byte]] = None, swapToken: Boolean = false, recipientSize: Int = 32, until: Option[Long] = None, staleBy: Int = 0)

  var curHeight = 0   // the height of the transaction being built; outputs are created at it
  def outBox(isVault: Boolean, s: S, b: Bend): ErgoBoxCandidate = {
    val ch = curHeight - b.staleBy
    var r: Regs = if (isVault) regs(s) else poolRegs(s)
    if (b.nextDelta != 0) r = r + (R6 -> LongConstant(s.next + b.nextDelta))
    if (b.breakCap) r = r + (R7 -> LongArrayConstant(Array(s.capStart, s.capUsed + 1)))
    b.capStart.foreach(cs => r = r + (R7 -> LongArrayConstant(Array(cs, s.capUsed))))
    b.until.foreach(u => r = r + (R8 -> LongConstant(u)))
    val t = if (b.moveScript) otherTree else if (isVault) vaultTree else poolTree
    if (isVault) new ErgoBoxCandidate(s.held + b.heldDelta, t, ch, if (b.dropNft) tokens() else tokens(vaultNft), r)
    else new ErgoBoxCandidate(YOLO + b.valueDelta, t, ch,
      if (b.dropNft) tok1(wyolo, s.held + b.heldDelta) else tok2(poolNft, 1L, if (b.swapToken) Blake2b256("other".getBytes) else wyolo, s.held + b.heldDelta), r)
  }

  // LOCK on the Vault, or RETURN on the Pool: add an amount and record who receives it on the other chain.
  def add(isVault: Boolean, s: S, amount: Long, recipient: Array[Byte], b: Bend = Bend(), height: Int = 5000, relayTip: Int = 5000): (Result, S) = {
    curHeight = height
    val k = key(s.next); val row = recipient.take(b.recipientSize) ++ long8(b.recorded(amount))
    val proof = insertProof(prover(s.grow), k, row).get
    val honest = s.copy(grow = s.grow :+ ((k, row)), next = s.next + 1, held = s.held + amount)
    val claimed = if (b.breakOther) honest.copy(paid = honest.paid :+ ((key(999), long8(1L)))) else honest
    val self = if (isVault) vaultBox(s) else poolBox(s)
    val vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(0.toByte),
      1.toByte -> ByteArrayConstant(recipient.take(b.recipientSize)), 2.toByte -> ByteArrayConstant(proof))
    val relay = new ErgoBox(YOLO, otherTree, tokens(if (b.relayToken) relayENft else Blake2b256("fake relay".getBytes)),
      Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> AvlTreeConstant(tree(prover(Seq()).digest)),
        R5 -> AvlTreeConstant(tree(prover(Seq()).digest)), R6 -> IntConstant(relayTip)), txId, 3.toShort, 100)
    (evaluateN(if (isVault) vaultTree else poolTree, self, IndexedSeq(outBox(isVault, claimed, b)), vars,
      if (isVault) IndexedSeq.empty else IndexedSeq(relay), height), honest)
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
    val fresh = height.toLong >= s.capStart + (if (isVault) 2880 else 720)
    val honest = s.copy(paid = if (s.paid.exists(e => hex(e._1) == hex(k))) s.paid else s.paid :+ ((k, row)), held = s.held - amount,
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
      8.toByte -> ByteArrayConstant(insertProof(prover(s.paid), k, row).getOrElse(Array[Byte]())))
    val self = if (isVault) vaultBox(s) else poolBox(s)
    (evaluateN(if (isVault) vaultTree else poolTree, self, IndexedSeq(outBox(isVault, claimed, b), payOut), vars, IndexedSeq(relay), height), honest)
  }

  // PAUSE: two of three signers set the height up to which paying out is stopped. No data inputs are given.
  val signers = Seq(5, 6, 7).map(k => G.groupGenerator.exp(CBigInt(java.math.BigInteger.valueOf(k))))
  def pause(isVault: Boolean, s: S, newUntil: Long, height: Int, b: Bend = Bend()): Result = {
    curHeight = height
    val claimed0 = s.copy(until = newUntil)
    val claimed = if (b.breakOther) claimed0.copy(paid = claimed0.paid :+ ((key(999), long8(1L)))) else claimed0
    val self = if (isVault) vaultBox(s) else poolBox(s)
    evaluateN(if (isVault) vaultTree else poolTree, self, IndexedSeq(outBox(isVault, claimed, b)),
      Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(2.toByte)), IndexedSeq.empty, height)
  }
  // A pause is accepted when the script reduces to exactly "2 of these 3 keys". Checking the signatures themselves
  // is the stock threshold protocol and is not exercised here.
  def checkSig(name: String, expectAccept: Boolean, r: Result): Unit = {
    val want = CTHRESHOLD(2, signers.map(g => ProveDlog(g.asInstanceOf[CGroupElement].wrappedValue)))
    val got = r.prop == want
    check(name, expectAccept, r.copy(accepted = got, why = if (got) "reduces to 2 of the 3 signer keys" else r.why))
    if (!expectAccept && r.accepted) { fail += 1; println("FAIL | a pause must never reduce to plain true: " + name) }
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
      "pause is 0 (not paused, not removed)" -> (reg(b, R8) == 0L),
      "no extra register" -> (b.additionalRegisters.size == 5),
      "value covers the minimum" -> (b.value >= minValue))
  }
  def startCheckRelay(bytes: Array[Byte], script: ErgoTree, nft: Array[Byte], start: H): Seq[(String, Boolean)] = {
    val b = ErgoBox.sigmaSerializer.fromBytes(bytes)
    val best = prover(Seq((start.id, long8(start.height.toLong))))
    val work = reg(b, R8) match { case w: sigma.BigInt => BigInt(w.asInstanceOf[CBigInt].wrappedValue); case _ => BigInt(-1) }
    val all = prover(Seq((start.id, long8(start.height.toLong) ++ long8(start.nBits) ++ best.digest ++ work.toByteArray)))
    Seq("script is the published one" -> (hex(b.ergoTree.bytes) == hex(script.bytes)),
      "tokens are exactly the relay NFT" -> (toks(b) == Seq((hex(nft), 1L))),
      "start header bytes hash to the stated id" -> (hex(Blake2b256(start.bytes)) == hex(start.id) && hex(start.parsed.id.toArray) == hex(start.id)),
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
    def fill(file: String, a: Array[Byte], b: Array[Byte]): ErgoTree =
      compile(signers.foldLeft(Source.fromFile(dir + "/" + file).mkString.replaceFirst(zeros, "\"" + hex(a) + "\"").replaceFirst(zeros, "\"" + hex(b) + "\""))(
        (src, g) => src.replaceFirst("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", hex(g.getEncoded.toArray))))
    vaultTree = fill("vault_v0.es", relayYNft, poolNft); poolTree = fill("pool_v0.es", relayENft, vaultNft)
    otherTree = compile("{ sigmaProp(HEIGHT > 0) }")
    println(s"vault_v0 tree: ${vaultTree.bytes.length} bytes; pool_v0 tree: ${poolTree.bytes.length} bytes")
    val rec = Blake2b256(otherTree.bytes)   // the recipient's script hash, same on both sides for the test
    val V = true; val P = false
    val E0 = 1925000   // an Ergo height
    val Y0 = 10000     // a YOLO height

    var vault = S(Vector(), Vector(), 0, 0, 0, SEED)
    var pool = S(Vector(), Vector(), 0, 0, 0, SUPPLY + 1)

    println("\n== Vault: lock ==")
    var r = add(V, vault, 10044 * YOLO, rec); check("lock 10,044 YOLO (the most allowed in year one: half the cap)", true, r._1); vault = r._2
    r = add(V, vault, 6000 * YOLO, rec); check("lock 6,000 YOLO", true, r._1); vault = r._2
    r = add(V, vault, 10044 * YOLO, rec); check("lock 10,044 YOLO", true, r._1); vault = r._2
    check("lock one nano over half the cap", false, add(V, vault, 10044 * YOLO + 1, rec)._1)
    check("lock 10,044 in year two, when half the cap is 5,022", false, add(V, vault, 10044 * YOLO, rec, height = 1051200)._1)
    check("lock 5,022 in year two", true, add(V, vault, 5022 * YOLO, rec, height = 1051200)._1)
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
    r = claim(0); check("claim lock 0: 10,044 wYOLO", true, r._1); pool = r._2
    check("claim lock 0 a second time", false, claim(0)._1)
    check("claim lock 1 (6,000) in year two, when the cap is 10,044 and 10,044 is used", false, claim(1, height = E0 + 5, tip = 1051200)._1)
    check("same claim one YOLO block before year two", true, claim(1, height = E0 + 5, tip = 1051199)._1)
    r = claim(2, height = E0 + 5); check("claim lock 2 (10,044) in the same window: exactly 20,088", true, r._1); pool = r._2
    check("claim lock 1 (6,000) in the same window: 26,088 is over the 20,088 cap", false, claim(1, height = E0 + 6)._1)
    check("claim lock 1 on the last block of the window", false, claim(1, height = E0 + 719)._1)
    val idle = E0 + 720 * 5   // five windows later, nothing claimed in between
    check("after 5 idle days: window start set in the past, to take a missed day's cap", false,
      claim(1, height = idle, b = Bend(capStart = Some(E0 + 720)))._1)
    r = claim(1, height = E0 + 720); check("claim lock 1 on the first block of the next window", true, r._1); pool = r._2
    check("claim lock 2 again in a fresh window, where the cap would allow it", false, claim(2, height = E0 + 720 * 3)._1)
    check("claim lock 0 again in a fresh window, where the cap would allow it", false, claim(0, height = E0 + 720 * 3)._1)
    assert(SUPPLY + 1 - pool.held == 26088 * YOLO)

    println("\n== Pool: return ==")
    r = add(P, pool, 4000 * YOLO, rec); check("return 4,000 wYOLO", true, r._1); pool = r._2
    r = add(P, pool, 10044 * YOLO, rec); check("return 10,044 wYOLO (the most allowed in year one)", true, r._1); pool = r._2
    check("return one unit over half the cap", false, add(P, pool, 10044 * YOLO + 1, rec)._1)
    check("return 10,044 when the relay is in YOLO's year two", false, add(P, pool, 10044 * YOLO, rec, relayTip = 1051200)._1)
    check("return with a data input that is not Relay E", false, add(P, pool, 10 * YOLO, rec, Bend(relayToken = false))._1)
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
    def release(n: Long, height: Int = Y0, b: Bend = Bend()): (Result, S) = pay(V, vault, poolAtProof, key(n), ergoBase, height, 1925000, b)
    check("release paying another script", false, release(0, b = Bend(payHash = false))._1)
    check("release paying one nano too few", false, release(0, b = Bend(payDelta = -1))._1)
    check("release paying more out of the payer's own pocket (allowed)", true, release(0, b = Bend(payDelta = 1))._1)
    check("release taking one extra nano out of the Vault", false, release(0, b = Bend(heldDelta = -1))._1)
    check("release with work one unit short of 30 blocks", false, release(0, b = Bend(short = 1))._1)
    check("release at a header not on the relay's best chain", false, release(0, b = Bend(onBest = false))._1)
    check("release with a data input that is not Relay Y", false, release(0, b = Bend(relayToken = false))._1)
    check("release against a Pool box that is not in the state", false, release(0, b = Bend(inState = false))._1)
    check("release against a look-alike box without the Pool NFT", false, release(0, b = Bend(fakeSource = true))._1)
    check("release of a return number that does not exist", false, release(0, b = Bend(keyOverride = Some(key(77))))._1)
    check("release that also changes the locks tree", false, release(0, b = Bend(breakOther = true))._1)
    check("release moves the Vault to another script", false, release(0, b = Bend(moveScript = true))._1)
    check("release drops the Vault NFT", false, release(0, b = Bend(dropNft = true))._1)
    check("release starts its cap window 81 blocks in the past", false, release(0, b = Bend(capStart = Some(Y0 - 81)))._1)
    r = release(0); check("release return 0: 4,000 YOLO", true, r._1); vault = r._2
    check("release return 0 a second time", false, release(0)._1)
    r = pay(V, vault, poolAtProof, key(1), ergoBase, Y0 + 3, 1925000); check("release return 1 (10,044) in the same window: 14,044 used", true, r._1); vault = r._2
    assert(vault.held - SEED == SUPPLY + 1 - pool.held, "YOLO in the Vault must equal wYOLO outside the Pool")
    println(s"      books after the round trip: Vault holds ${(vault.held - SEED) / YOLO} YOLO; wYOLO outside the Pool ${(SUPPLY + 1 - pool.held) / YOLO}")

    println("\n== Pause ==")
    val week = Map(V -> 20160L, P -> 5040L)
    for ((side, name, h) <- Seq((V, "Vault", Y0 + 100), (P, "Pool", E0 + 3000))) {
      val s0 = if (side == V) vault else pool
      val kind = if (side == V) "release" else "claim"
      // one more paid-out action that would be accepted now, used to show what a pause stops
      def payNow(s: S, height: Int, b: Bend = Bend()): Result =
        if (side == V) pay(V, s, poolAtProof.copy(grow = poolAtProof.grow :+ ((key(50), rec ++ long8(7 * YOLO)))), key(50), ergoBase, height, 1925000, b)._1
        else pay(P, s, vaultAtProof.copy(grow = vaultAtProof.grow :+ ((key(50), rec ++ long8(7 * YOLO)))), key(50), yoloBase, height, 5000, b)._1
      check(s"$name: a $kind with no pause set", true, payNow(s0, h))
      checkSig(s"$name: pause for a week", true, pause(side, s0, h + week(side), h))
      checkSig(s"$name: pause for a week and one block", false, pause(side, s0, h + week(side) + 1, h))
      checkSig(s"$name: pause that takes one unit out", false, pause(side, s0, h + 100, h, Bend(heldDelta = -1)))
      checkSig(s"$name: pause that changes a tree", false, pause(side, s0, h + 100, h, Bend(breakOther = true)))
      checkSig(s"$name: pause that changes the cap state", false, pause(side, s0, h + 100, h, Bend(breakCap = true)))
      checkSig(s"$name: pause that changes the record number", false, pause(side, s0, h + 100, h, Bend(nextDelta = 1)))
      checkSig(s"$name: pause that moves the box to another script", false, pause(side, s0, h + 100, h, Bend(moveScript = true)))
      checkSig(s"$name: pause to a negative height other than -1", false, pause(side, s0, -2, h))
      val old = if (side == V) 80 else 20
      check(s"$name: ${if (side == V) "lock" else "return"} with the output's creation height $old blocks old (allowed)", true, add(side, s0, 10 * YOLO, rec, Bend(staleBy = old), height = h)._1)
      check(s"$name: ${if (side == V) "lock" else "return"} with the output's creation height ${old + 1} blocks old", false, add(side, s0, 10 * YOLO, rec, Bend(staleBy = old + 1), height = h)._1)
      check(s"$name: $kind with the output's creation height ${old + 1} blocks old", false, payNow(s0, h, Bend(staleBy = old + 1)))
      checkSig(s"$name: pause with the output's creation height ${old + 1} blocks old", false, pause(side, s0, h + 100, h, Bend(staleBy = old + 1)))
      val paused = s0.copy(until = h + 100)
      check(s"$name: $kind while paused", false, payNow(paused, h + 50))
      check(s"$name: $kind on the last paused block", false, payNow(paused, h + 100))
      check(s"$name: $kind on the first block after the pause ends by itself", true, payNow(paused, h + 101))
      check(s"$name: ${if (side == V) "lock" else "return"} while paused (still works)", true, add(side, paused, 10 * YOLO, rec)._1)
      check(s"$name: ${if (side == V) "lock" else "return"} that clears the pause", false, add(side, paused, 10 * YOLO, rec, Bend(until = Some(0L)))._1)
      check(s"$name: $kind after the pause that also sets a new pause", false, payNow(paused, h + 101, Bend(until = Some(h + 5000L))))
      checkSig(s"$name: signers renew a running pause", true, pause(side, paused, h + 50 + week(side), h + 50))
      checkSig(s"$name: signers end a pause early", true, pause(side, paused, 0, h + 50))
      checkSig(s"$name: signers remove the pause for good (-1)", true, pause(side, paused, -1, h + 50))
      val removed = s0.copy(until = -1)
      checkSig(s"$name: pause after it was removed for good", false, pause(side, removed, h + 100, h))
      check(s"$name: $kind after the pause was removed", true, payNow(removed, h))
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
    verdict("Vault that starts paused", false, startCheckSingle(vb(v0.copy(until = 999999)), vaultTree, vTok, SEED))
    verdict("Vault with the cap already used", false, startCheckSingle(vb(v0.copy(capUsed = 1)), vaultTree, vTok, SEED))
    verdict("Vault under a different script", false, startCheckSingle(ErgoBox.sigmaSerializer.toBytes(new ErgoBox(SEED, otherTree, tokens(vaultNft), regs(v0), txId, 0.toShort, 100)), vaultTree, vTok, SEED))
    verdict("a correctly made Pool", true, startCheckSingle(pb(p0), poolTree, pTok, YOLO))
    verdict("Pool holding one wYOLO unit less than was made", false, startCheckSingle(pb(p0.copy(held = SUPPLY)), poolTree, pTok, YOLO))
    verdict("Pool with a lock already marked paid", false, startCheckSingle(pb(p0.copy(paid = Vector((key(0), rec ++ long8(1L))))), poolTree, pTok, YOLO))
    verdict("Pool with a return already written in", false, startCheckSingle(pb(p0.copy(grow = Vector((key(0), rec ++ long8(1L))))), poolTree, pTok, YOLO))
    val relayTree0 = compile(Source.fromFile(dir + "/relay_y_v0.es").mkString)
    def rb(st: State, t: ErgoTree = relayTree0): Array[Byte] = ErgoBox.sigmaSerializer.toBytes(new ErgoBox(YOLO, t, tokens(relayYNft), st.registers, txId, 0.toShort, 100))
    val startH = ergoBase
    verdict("a correctly made Relay Y", true, startCheckRelay(rb(startAt(startH)), relayTree0, relayYNft, startH))
    val two = submit(relayTree0, startAt(startH), load(args(1)).find(h => h.height == 1924818 && h.tag == "orphan").get)._2
    verdict("Relay Y that already holds a second header", false, startCheckRelay(rb(two), relayTree0, relayYNft, startH))
    verdict("Relay Y whose tip is not the start header", false, startCheckRelay(rb(startAt(startH).copy(tipId = Blake2b256("x".getBytes))), relayTree0, relayYNft, startH))
    verdict("Relay Y whose start header was edited (id no longer matches)", false,
      startCheckRelay(rb(startAt(startH)), relayTree0, relayYNft, startH.copy(bytes = { val x = startH.bytes.clone(); x(140) = (x(140) ^ 1).toByte; x })))
    verdict("Relay Y under a different script", false, startCheckRelay(rb(startAt(startH), otherTree), relayTree0, relayYNft, startH))

    println(s"\nTOTAL: $pass passed, $fail failed")
    if (fail > 0) sys.exit(1)
  }
}
