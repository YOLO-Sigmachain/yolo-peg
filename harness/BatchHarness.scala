// Harness for the batch relays (relay_y_batch_v0.es, relay_e_batch_v0.es). Uses RelayHarness's helpers.
//
// Part 1: the existing relay cases, run as batches, plus batch-only cases.
// Part 2: script cost and transaction size for N = 1, 5, 10, 20, 30, 50, and the largest N that fits.
//
// Transaction cost is computed the way the node does (ErgoTransaction.scala, lines 193 to 197 and 377 to 380):
// 10,000 + inputs x inputCost + data inputs x dataInputCost + outputs x outputCost + token access + each
// input's script cost. The paying input is a real P2PK box whose verify cost is measured here with a real proof.
// Size is the serialized signed transaction: relay input with its context variables, a P2PK input with a
// 56-byte proof, the relay output, a fee box and a change box.
//
// Run: scala-cli ... --main-class BatchHarness RelayHarness.scala PegHarness.scala BatchHarness.scala -- <dir> <ergo fork headers> <ergo boundary headers> <yolo boundary headers> <ergo run> <yolo run> <yolo N-step headers>
//      <ergo fork> <ergo boundary> <yolo boundary> <ergo run of 51+> <yolo run of 51+> <yolo N-step: a second test chain, TEST-ONLY relay>

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8, R9}
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.Insert
import scorex.crypto.hash.Blake2b256
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.data.{AvlTreeData, ProveDlog, TrivialProp}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.util.NBitsUtils
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.interpreter.ProverInterpreter
import sigmastate.eval.CPreHeader
import scala.io.Source
import RelayHarness._

object BatchHarness {
  case class BB(output: (State, State) => State = (_, h) => h, outTree: ErgoTree => ErgoTree = t => t,
                workDelta: Int => BigInt = _ => BigInt(0), digestLie: Int = -1, keepAll: Boolean = false,
                selfValue: Long = 1000000000L, outValueDelta: Long = 0L, outHeight: Int = 1000,
                workBytes: (Int, Array[Byte]) => Array[Byte] = (_, w) => w,   // header i's work bytes, from its toByteArray
                outExtra: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map())   // registers added to the output
  case class Sub(r: Result, after: State, vars: Map[Byte, EvaluatedValue[_ <: SType]], self: ErgoBox, out: ErgoBoxCandidate)

  val P2PK_TREE: ErgoTree = ErgoTree.fromSigmaBoolean(ProveDlog(DLogProverInput(BigInt(12345).bigInteger).publicImage.value))
  val FEE_TREE: ErgoTree = sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(unhex(
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"))

  def submitBatch(tree: ErgoTree, st: State, hs: Seq[H], b: BB = BB()): Sub = {
    val all = prover(st.allEntries)
    val parentLookup = lookupProof(all, hs.head.parentId)
    val self = new ErgoBox(b.selfValue, tree, tokens(relayNft), st.registers, txId, 0.toShort, 100)
    val parentOpt = st.recs.get(hex(hs.head.parentId))
    val parent = parentOpt.getOrElse(st.recs(hex(st.tipId)))   // unknown parent: build against the tip, the contract must refuse
    val cp = prover(parent.chain)
    var chain = parent.chain; var work = parent.cumWork
    val proofs = scala.collection.mutable.ArrayBuffer[Array[Byte]](); val digests = scala.collection.mutable.ArrayBuffer[Array[Byte]]()
    val works = scala.collection.mutable.ArrayBuffer[Array[Byte]](); val recs = scala.collection.mutable.ArrayBuffer[Rec]()
    for ((h, i) <- hs.zipWithIndex) {
      work = work + h.diff
      proofs += insertProof(cp, h.id, long8(h.height)).getOrElse(Array[Byte]())
      chain = chain :+ ((h.id, long8(h.height)))
      digests += (if (i == b.digestLie) Blake2b256(("lie" + i).getBytes) ++ Array[Byte](1) else cp.digest)
      works += b.workBytes(i, (work + b.workDelta(i)).toByteArray)
      recs += Rec(h.id, h.height, h.nBits, chain, work)
    }
    hs.indices.foreach { i => all.performOneOperation(Insert(ADKey @@ hs(i).id, ADValue @@ (long8(hs(i).height) ++ long8(hs(i).nBits) ++ digests(i) ++ works(i)))) }
    val allProof = all.generateProof()
    val lastWork = work
    val moved = lastWork > st.tipWork
    var recMap = st.recs; var order = st.order
    recs.foreach { r => recMap += hex(r.id) -> r; if (!order.contains(hex(r.id))) order :+= hex(r.id) }
    val honest = State(recMap, order, if (moved) digests.last else st.bestChainDigest, if (moved) hs.last.height else st.tipHeight,
      if (moved) hs.last.id else st.tipId, if (moved) lastWork else st.tipWork)
    val claimed = b.output(st, honest)
    // A batch that repeats a header has no honest successor state; the output then repeats the old registers.
    val buildable = scala.util.Try(claimed.registers).isSuccess
    val outRegs = ((if (buildable) claimed.registers else st.registers) + (R5 -> AvlTreeConstant(RelayHarness.tree(if (b.keepAll) prover(st.allEntries).digest else all.digest)))) ++ b.outExtra
    val out = new ErgoBoxCandidate(b.selfValue + b.outValueDelta, b.outTree(tree), b.outHeight, tokens(relayNft), outRegs)
    val cc = { (xs: Seq[Array[Byte]]) => Constant[SType](Colls.fromArray(xs.map(x => Colls.fromArray(x)).toArray).asInstanceOf[SType#WrappedType], SCollection(SCollection(SByte))) }
    val vars = Map[Byte, EvaluatedValue[_ <: SType]](
      1.toByte -> cc(hs.map(_.bytes)), 3.toByte -> ByteArrayConstant(parentLookup),
      4.toByte -> AvlTreeConstant(RelayHarness.tree(prover(parent.chain).digest)), 5.toByte -> cc(proofs.toSeq),
      6.toByte -> ByteArrayConstant(allProof), 7.toByte -> cc(works.toSeq), 8.toByte -> cc(digests.toSeq))
    Sub(evaluate(tree, self, out, vars), if (parentOpt.isDefined && buildable) honest else st, vars, self, out)
  }

  // ---------- cost and size ----------
  lazy val p2pkVerifyCost: Long = {
    val secret = DLogProverInput(BigInt(12345).bigInteger)
    val box = new ErgoBox(5000000000L, P2PK_TREE, Colls.emptyColl, Map(), txId, 1.toShort, 100)
    val tx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(box.id)), IndexedSeq(), IndexedSeq(new ErgoBoxCandidate(box.value, P2PK_TREE, 101)))
    val pre = CPreHeader(4.toByte, coll(new Array[Byte](32)), 1700000000000L, 100000000L, 1000, G.groupGenerator, coll(new Array[Byte](3)))
    val ctx = new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header](sigma.HeaderRType), pre, IndexedSeq(), IndexedSeq(box), tx, 0,
      ContextExtension.empty, org.ergoplatform.validation.ValidationRules.currentSettings, 1000000L, 0L, 3.toByte)
    val msg = tx.messageToSign
    val p = new ErgoLikeInterpreter() with ProverInterpreter { override type CTX = ErgoLikeContext; override val secrets = Seq(secret) }
    val proof = p.prove(P2PK_TREE, ctx, msg).get
    val v = new ErgoLikeInterpreter() { override type CTX = ErgoLikeContext }
    v.verify(P2PK_TREE, ctx, proof: ProverResult, msg).get._2
  }
  case class Params(name: String, inputCost: Long, outputCost: Long, dataInputCost: Long, tokenAccess: Long)
  def txCost(p: Params, scriptCost: Long): Long =
    10000L + 2 * p.inputCost + 3 * p.outputCost + 4 * p.tokenAccess + scriptCost + p2pkVerifyCost
  def txSize(s: Sub): Int = {
    val fund = new Input(Blake2b256("fund".getBytes).asInstanceOf[Array[Byte]] match { case a => ADKey @@ a },
      ProverResult(new Array[Byte](56), ContextExtension.empty))
    val relayIn = new Input(s.self.id, ProverResult(Array[Byte](), ContextExtension(s.vars)))
    val outs = IndexedSeq(s.out, new ErgoBoxCandidate(2000000L, FEE_TREE, 1000), new ErgoBoxCandidate(5000000000L, P2PK_TREE, 1000))
    val tx = new ErgoLikeTransaction(IndexedSeq(relayIn, fund), IndexedSeq(), outs)
    ErgoLikeTransaction.serializer.toBytes(tx).length
  }

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val dir = args(0)
    val efork = load(args(1)); val ebnd = load(args(2)); val ybnd = load(args(3)); val erun = load(args(4)); val yrun = load(args(5)); val ynstep = load(args(6))
    val ry = compile(Source.fromFile(dir + "/relay_y_batch_v0.es").mkString)
    val re = compile(Source.fromFile(dir + "/relay_e_batch_v0.es").mkString)
    println(s"relay_y_batch_v0 tree: ${ry.bytes.length} bytes; relay_e_batch_v0 tree: ${re.bytes.length} bytes")
    def f(h: Int, tag: String = "main"): H = efork.find(x => x.height == h && x.tag == tag).get
    val other = compile("{ sigmaProp(HEIGHT > 0) }")

    println("\n== Relay Y batch: the real fork ==")
    var st = startAt(f(1924816))
    var r = submitBatch(ry, st, Seq(f(1924817), f(1924818, "orphan"))); check("batch of 2: extend the tip to the block that later lost", true, r.r); st = r.after
    val beforeSide = st
    r = submitBatch(ry, st, Seq(f(1924818))); check("batch of 1: side branch of equal work, tip stays", true, r.r); st = r.after
    assert(hex(st.tipId) == hex(f(1924818, "orphan").id))
    check("  same, but the output claims the tip moved", false, submitBatch(ry, beforeSide, Seq(f(1924818)), BB(output = (s, h) =>
      h.copy(bestChainDigest = h.recs(hex(f(1924818).id)).chainDigest, tipId = f(1924818).id))).r)
    val beforeSwitch = st
    r = submitBatch(ry, st, Seq(f(1924819), f(1924820), f(1924821))); check("batch of 3 on the side branch: heavier, the tip switches", true, r.r); st = r.after
    assert(hex(st.tipId) == hex(f(1924821).id))
    val mainIds = Seq(1924816, 1924817, 1924818, 1924819, 1924820, 1924821).map(h => hex(f(h).id))
    assert(hex(st.bestChainDigest) == hex(prover(mainIds.map(i => (unhex(i), long8(st.recs(i).height)))).digest))
    println("      best-chain tree after the switch holds exactly the six main-chain headers: yes")
    check("  same batch, but the output keeps the old tip", false, submitBatch(ry, beforeSwitch, Seq(f(1924819), f(1924820), f(1924821)),
      BB(output = (o, h) => h.copy(bestChainDigest = o.bestChainDigest, tipHeight = o.tipHeight, tipId = o.tipId, tipWork = o.tipWork))).r)
    r = submitBatch(ry, st, Seq(f(1924819, "orphan"))); check("batch of 1: the second real orphan, tip stays", true, r.r)

    println("\n== Relay Y batch: refusals ==")
    val s0 = startAt(f(1924816))
    val e1 = f(1924817); val e2 = f(1924818, "orphan")
    val badNonce = rebuilt(e1, bs => { bs(bs.length - 1) = (bs(bs.length - 1) ^ 1).toByte; bs })
    check("bad work: nonce changed by one bit (batch of 1)", false, submitBatch(ry, s0, Seq(badNonce)).r)
    check("bad header in the middle of a batch of 3", false, submitBatch(ry, startAt(f(1924816)), Seq(e1, rebuilt(e2, bs => { bs(bs.length - 1) = (bs(bs.length - 1) ^ 1).toByte; bs }), f(1924819))).r)
    check("bad header last in a batch of 2 (isolates proof of work)", false, submitBatch(ry, s0, Seq(e1, rebuilt(e2, bs => { bs(bs.length - 1) = (bs(bs.length - 1) ^ 1).toByte; bs }))).r)
    check("batch that does not link: 1924817 then 1924819", false, submitBatch(ry, s0, Seq(e1, f(1924819))).r)
    check("batch in the wrong order", false, submitBatch(ry, s0, Seq(e2, e1)).r)
    check("unknown parent (first header's parent not held)", false, submitBatch(ry, s0, Seq(f(1924818), f(1924819))).r)
    check("the same header twice in one batch", false, submitBatch(ry, s0, Seq(e1, e1)).r)
    check("a header already held, resubmitted in a batch", false, submitBatch(ry, submitBatch(ry, s0, Seq(e1)).after, Seq(e1, e2)).r)
    check("cumulative work overstated on header 2 of 2", false, submitBatch(ry, s0, Seq(e1, e2), BB(workDelta = i => if (i == 1) 1 else 0)).r)
    check("cumulative work overstated on header 1 of 2 only", false, submitBatch(ry, s0, Seq(e1, e2), BB(workDelta = i => if (i == 0) 1 else 0)).r)
    check("chain-tree digest list lies about header 1 of 2", false, submitBatch(ry, s0, Seq(e1, e2), BB(digestLie = 0)).r)
    check("all-headers tree on the output left unchanged", false, submitBatch(ry, s0, Seq(e1, e2), BB(keepAll = true)).r)
    check("output moved to another script", false, submitBatch(ry, s0, Seq(e1, e2), BB(outTree = _ => other)).r)
    check("relayer takes the reward once (allowed)", true, submitBatch(ry, s0, Seq(e1, e2), BB(selfValue = 2000000000L, outValueDelta = -10000000L)).r)
    check("relayer takes the reward twice in one batch", false, submitBatch(ry, s0, Seq(e1, e2), BB(selfValue = 2000000000L, outValueDelta = -20000000L)).r)
    check("output creation height 81 blocks old", false, submitBatch(ry, s0, Seq(e1, e2), BB(outHeight = 919)).r)
    def deep(gap: Int): State = startAt(f(1924816)).copy(tipHeight = 1924816 + gap, tipId = Blake2b256("far".getBytes), tipWork = f(1924816).diff * 100000)
    check("first parent 720 below the tip", true, submitBatch(ry, deep(720), Seq(e1, e2)).r)
    check("first parent 721 below the tip (no limit: a deep fork can still be answered)", true, submitBatch(ry, deep(721), Seq(e1, e2)).r)
    check("first parent 1,000,000 below the tip", true, submitBatch(ry, deep(1000000), Seq(e1, e2)).r)
    // The reward looks at the last header of the batch only.
    val srcY = Source.fromFile(dir + "/relay_y_batch_v0.es").mkString; assert(srcY.contains(minDiffZero))
    def minY(d: BigInt) = compile(srcY.replace(minDiffZero, "bigInt(\"" + d + "\")"))
    check("MIN_DIFF equal to the last header's difficulty: reward paid", true, submitBatch(minY(e2.diff), s0, Seq(e1, e2), BB(selfValue = 2000000000L, outValueDelta = -10000000L)).r)
    check("MIN_DIFF one above the last header's difficulty: reward refused", false, submitBatch(minY(e2.diff + 1), s0, Seq(e1, e2), BB(selfValue = 2000000000L, outValueDelta = -10000000L)).r)
    check("  same batch without the reward: still accepted", true, submitBatch(minY(e2.diff + 1), s0, Seq(e1, e2), BB(selfValue = 2000000000L)).r)

    println("\n== Relay Y batch: difficulty, real Ergo headers across a real change ==")
    val bs = ebnd
    check(s"batch of ${bs.size - 1} across the real change at 1924993", true, submitBatch(ry, startAt(bs.head), bs.tail).r)
    val edge = bs.find(_.height == 1924993).get; val ep = bs.find(_.height == 1924992).get
    def parentWith(d: BigInt): State = start(ep.id, ep.height, NBitsUtils.encodeCompactBits(d), d)
    def rt(d: BigInt): BigInt = NBitsUtils.decodeCompactBits(NBitsUtils.encodeCompactBits(d))
    val after = bs.filter(_.height > 1924993)
    check("boundary inside a batch, up 1.498x", true, submitBatch(ry, parentWith(rt(edge.diff * 2 / 3 + edge.diff / 1000)), edge +: after).r)
    check("boundary inside a batch, up 1.502x", false, submitBatch(ry, parentWith(rt(edge.diff * 2 / 3 - edge.diff / 1000)), edge +: after).r)
    check("boundary inside a batch, down 0.4995x", false, submitBatch(ry, parentWith(rt(edge.diff * 2 + edge.diff / 500)), edge +: after).r)
    val mid = bs.find(_.height == 1924990).get; val mp = bs.find(_.height == 1924989).get
    check("change inside a period, in the middle of a batch", false,
      submitBatch(ry, start(mp.id, mp.height, NBitsUtils.encodeCompactBits(mp.diff * 99 / 100), mp.diff), bs.filter(h => h.height >= 1924990 && h.height <= 1924995)).r)
    // Decoded difficulties are compared inside a period. None of these Ergo nBits has a second encoding, so the
    // same-difficulty cases with real work are on Relay E below.
    check("parent one mantissa step above (nBits + 1), first of a batch inside a period", false,
      submitBatch(ry, start(mp.id, mp.height, mp.nBits + 1, NBitsUtils.decodeCompactBits(mp.nBits + 1)), bs.filter(h => h.height >= 1924990 && h.height <= 1924995)).r)
    // The same on Relay Y batch, TEST ONLY: a relay without the proof-of-work check, since no such Ergo header can be
    // mined here. 1924817 and 1924818 (inside an epoch) are given nBits n0 or alt, two encodings of one difficulty.
    val yNoPow = compile(withoutCheck(srcY, "h.checkPow"))
    val p16 = f(1924816); val (n0, alt) = twoEncodings(e1.nBits)
    val cAlt = rebuilt(e1, setNBits(alt)); val cN0 = rebuilt(e1, setNBits(n0))
    def child(parent: H, nb: Long): H = rebuilt(f(1924818), b => setNBits(nb)(setParentId(parent.id)(b)))
    println(f"      TEST ONLY relay without the proof-of-work check; n0 = 0x$n0%08x, alt = 0x$alt%08x, both ${NBitsUtils.decodeCompactBits(n0)}")
    check("TEST ONLY: header 0 carrying alt, parent recorded under n0 (same difficulty)", true, submitBatch(yNoPow, start(p16.id, p16.height, n0, p16.diff), Seq(cAlt)).r)
    check("TEST ONLY: header 0 carrying n0, parent recorded under alt", true, submitBatch(yNoPow, start(p16.id, p16.height, alt, p16.diff), Seq(cN0)).r)
    check("TEST ONLY: header 1 carrying alt after header 0 under n0", true, submitBatch(yNoPow, start(p16.id, p16.height, n0, p16.diff), Seq(cN0, child(cN0, alt))).r)
    check("TEST ONLY: header 1 carrying n0 after header 0 under alt", true, submitBatch(yNoPow, start(p16.id, p16.height, alt, p16.diff), Seq(cAlt, child(cAlt, n0))).r)
    check("TEST ONLY control: header 0, parent recorded under n0 + 0x100 (another difficulty)", false, submitBatch(yNoPow, start(p16.id, p16.height, n0 + 0x100, p16.diff), Seq(cN0)).r)
    check("TEST ONLY control: header 1 under n0 + 0x100 after header 0 under n0", false, submitBatch(yNoPow, start(p16.id, p16.height, n0, p16.diff), Seq(cN0, child(cN0, n0 + 0x100))).r)

    println("\n== Relay Y batch: the cumulative work bytes must be the work's toBytes ==")
    check("header 1 of 1: work bytes zero-padded to 65,500 bytes", false, submitBatch(ry, s0, Seq(e1), BB(workBytes = (_, w) => padTo(65500)(w))).r)
    check("header 2 of 2: one extra leading 0x00", false, submitBatch(ry, s0, Seq(e1, e2), BB(workBytes = (i, w) => if (i == 1) zerosBefore(1)(w) else w)).r)
    check("header 1 of 2: one extra leading 0x00", false, submitBatch(ry, s0, Seq(e1, e2), BB(workBytes = (i, w) => if (i == 0) zerosBefore(1)(w) else w)).r)
    val cy = submitBatch(ry, s0, Seq(e1))
    check("work bytes exactly the work's toBytes", true, cy.r)
    check("  after that row, its child (1924818) in the next batch", true, submitBatch(ry, cy.after, Seq(f(1924818))).r)

    println("\n== Relay Y batch: the header bytes must be its own serialisation, version 2 or more ==")
    val noSerY = compile(withoutCheck(srcY, "Global.serialize(h) == hbs(i)"))
    val size1 = rebuilt(e2, b => { b(sizeByteAt(b)) = 1; b })
    val pk00 = rebuilt(e2, b => { b(b.length - 41) = 0; b })
    check("real headers 1924817, 1924818: their own serialisation, version 4", true, submitBatch(ry, s0, Seq(e1, e2)).r)
    check("header 2 of 2 with its ignored size byte set to 1 (same work, another id)", false, submitBatch(ry, s0, Seq(e1, size1)).r)
    check("  same batch, TEST ONLY relay without the serialisation check", true, submitBatch(noSerY, s0, Seq(e1, size1)).r)
    check("header 2 of 2 with its miner key 0x00 ++ 32 bytes (same work)", false, submitBatch(ry, s0, Seq(e1, pk00)).r)
    check("  same batch, TEST ONLY relay without the serialisation check", true, submitBatch(noSerY, s0, Seq(e1, pk00)).r)

    println("\n== Relay Y batch: no register above R8 on the output ==")
    // The output with R4 to R8 only is accepted above: "real headers 1924817, 1924818: their own serialisation, version
    // 4" (tip moves) and "batch of 1: side branch of equal work, tip stays".
    check("tip moves, output's R9 set to 1,000 bytes", false, submitBatch(ry, s0, Seq(e1, e2), BB(outExtra = spareBytes(R9))).r)
    check("tip moves, output's R9 set to a Long", false, submitBatch(ry, s0, Seq(e1, e2), BB(outExtra = spareLong(R9))).r)
    check("side branch, tip stays, output's R9 set to 1,000 bytes", false, submitBatch(ry, beforeSide, Seq(f(1924818)), BB(outExtra = spareBytes(R9))).r)
    check("side branch, tip stays, output's R9 set to a Long", false, submitBatch(ry, beforeSide, Seq(f(1924818)), BB(outExtra = spareLong(R9))).r)

    println("\n== Relay E batch: real YOLO headers ==")
    val y = ybnd
    check(s"batch of ${y.size - 1} across the real change at ${y.find(h => h.height % 64 == 1).get.height}", true, submitBatch(re, startAt(y.head), y.tail).r)
    val y1 = y(1); val y2 = y(2)
    check("bad header in the middle of a batch of 3", false, submitBatch(re, startAt(y.head), Seq(y1, rebuilt(y2, b => { b(b.length - 1) = (b(b.length - 1) ^ 1).toByte; b }), y(3))).r)
    check("bad header last in a batch of 2", false, submitBatch(re, startAt(y.head), Seq(y1, rebuilt(y2, b => { b(b.length - 1) = (b(b.length - 1) ^ 1).toByte; b }))).r)
    check("batch that does not link", false, submitBatch(re, startAt(y.head), Seq(y1, y(3))).r)
    val yedge = y.find(h => h.height % 64 == 1).get; val yep = y.find(_.height == yedge.height - 1).get
    def yparent(d: BigInt): State = start(yep.id, yep.height, NBitsUtils.encodeCompactBits(d), d)
    check("YOLO boundary inside a batch, up 1.502x", false, submitBatch(re, yparent(rt(yedge.diff * 2 / 3 - yedge.diff / 1000)), y.filter(_.height >= yedge.height)).r)
    // Relay E's floor is 5 ERG.
    check("Relay E batch: reward once, box holds 6 ERG", true, submitBatch(re, startAt(y.head), Seq(y1, y2), BB(selfValue = 6000000000L, outValueDelta = -10000000L)).r)
    check("Relay E batch: reward when the box holds floor + reward", true, submitBatch(re, startAt(y.head), Seq(y1, y2), BB(selfValue = 5010000000L, outValueDelta = -10000000L)).r)
    check("Relay E batch: reward when the box holds one nano less", false, submitBatch(re, startAt(y.head), Seq(y1, y2), BB(selfValue = 5009999999L, outValueDelta = -10000000L)).r)
    check("Relay E batch: reward twice", false, submitBatch(re, startAt(y.head), Seq(y1, y2), BB(selfValue = 6000000000L, outValueDelta = -20000000L)).r)
    val srcEb = Source.fromFile(dir + "/relay_e_batch_v0.es").mkString; assert(srcEb.contains(minDiffZero))
    val reAbove = compile(srcEb.replace(minDiffZero, "bigInt(\"" + (y2.diff + 1) + "\")"))
    check("Relay E batch: MIN_DIFF one above the last header's difficulty, reward refused", false, submitBatch(reAbove, startAt(y.head), Seq(y1, y2), BB(selfValue = 6000000000L, outValueDelta = -10000000L)).r)
    check("Relay E batch:   same batch without the reward", true, submitBatch(reAbove, startAt(y.head), Seq(y1, y2), BB(selfValue = 6000000000L)).r)
    def ydeep(gap: Int): State = startAt(y.head).copy(tipHeight = y.head.height + gap, tipId = Blake2b256("far".getBytes), tipWork = y.head.diff * 100000)
    check("Relay E batch: first parent 1,000,000 below the tip", true, submitBatch(re, ydeep(1000000), Seq(y1, y2)).r)
    check("Relay E batch given Ergo headers", false, submitBatch(re, startAt(f(1924816)), Seq(e1, e2)).r)
    check("Relay Y batch given YOLO headers", false, submitBatch(ry, startAt(y.head), Seq(y1, y2)).r)

    // Headers made from the real 122 to 130 of the YOLO boundary file and mined again (RelayHarness.mineYolo, starting at
    // a nonce found once, so no search runs here).
    def yh(n: Int): H = y.find(_.height == n).get
    require(y.head.height == 122 && yh(122).nBits == 0x02138800L && yh(129).nBits == 0x021d4c00L, "expects yolo-headers-boundary.txt")
    val s122 = startAt(yh(122))
    println("\n== Relay E batch: the cumulative work bytes must be the work's toBytes ==")
    check("header 1 of 1: work bytes zero-padded to 65,500 bytes", false, submitBatch(re, s122, Seq(y1), BB(workBytes = (_, w) => padTo(65500)(w))).r)
    check("header 2 of 2: one extra leading 0x00", false, submitBatch(re, s122, Seq(y1, y2), BB(workBytes = (i, w) => if (i == 1) zerosBefore(1)(w) else w)).r)
    check("header 1 of 2: one extra leading 0x00", false, submitBatch(re, s122, Seq(y1, y2), BB(workBytes = (i, w) => if (i == 0) zerosBefore(1)(w) else w)).r)
    val ce = submitBatch(re, s122, Seq(y1))
    check("work bytes exactly the work's toBytes", true, ce.r)
    check("  after that row, its child (124) in the next batch", true, submitBatch(re, ce.after, Seq(y2)).r)

    println("\n== Relay E batch: inside a period the decoded difficulty is compared, not nBits ==")
    val a123 = remined(y1, 0x02138801L, yh(122).id, NONCE_123_ALT)
    val a124 = remined(y2, 0x02138800L, a123.id, NONCE_124_ON_ALT)
    val a129 = remined(yh(129), 0x021d4c01L, yh(128).id, NONCE_129_ALT)
    val a130 = remined(yh(130), 0x021d4c00L, a129.id, NONCE_130_ON_ALT)
    check("parent 122 recorded under 0x02138801 (also 5000), the real 123, 124", true,
      submitBatch(re, start(yh(122).id, 122, 0x02138801L, yh(122).diff), Seq(y1, y2)).r)
    check("parent 122 recorded at 5001 (another difficulty), the real 123 refused", false,
      submitBatch(re, start(yh(122).id, 122, NBitsUtils.encodeCompactBits(BigInt(5001)), yh(122).diff), Seq(y1)).r)
    val b123 = submitBatch(re, s122, Seq(a123))
    check("mined 123' with nBits 0x02138801 (5000) on the real 122, mid-period", true, b123.r)
    check("  then its child 124' (canonical 0x02138800) in the next batch", true, submitBatch(re, b123.after, Seq(a124)).r)
    check("123', 124' as one batch", true, submitBatch(re, s122, Seq(a123, a124)).r)
    val b129 = submitBatch(re, startAt(yh(128)), Seq(a129))
    check("after the boundary: mined 129' with 0x021d4c01 (7500) on the real 128", true, b129.r)
    check("  then its child 130' (canonical 0x021d4c00) in the next batch", true, submitBatch(re, b129.after, Seq(a130)).r)
    check("the real 127, 128, then 129', 130': the boundary inside one batch", true, submitBatch(re, startAt(yh(126)), Seq(yh(127), yh(128), a129, a130)).r)

    println("\n== Relay E batch: the header bytes must be its own serialisation, version 2 or more ==")
    val v1 = version1Yolo(y1, NONCE_123_V1); val sz1 = sizeByteOneYolo(y1, NONCE_123_SIZE1)
    check("real headers 123, 124: their own serialisation, version 4", true, submitBatch(re, s122, Seq(y1, y2)).r)
    check("version 1 header 123, mined so the relay's slices find valid work", false, submitBatch(re, s122, Seq(v1)).r)
    check("  same header, TEST ONLY relay without the version check", true, submitBatch(compile(withoutCheck(srcEb, "h.version >= 2.toByte")), s122, Seq(v1)).r)
    check("header 123 with its size byte set to 1, mined again over the raw bytes", false, submitBatch(re, s122, Seq(sz1)).r)
    check("  same header, TEST ONLY relay without the serialisation check", true, submitBatch(compile(withoutCheck(srcEb, "Global.serialize(h) == hb")), s122, Seq(sz1)).r)

    println("\n== Relay E batch: no register above R8 on the output ==")
    // The output with R4 to R8 only is accepted above: "real headers 123, 124: their own serialisation, version 4" (tip
    // moves) and "Relay E batch: first parent 1,000,000 below the tip" (tip stays).
    check("tip moves, output's R9 set to 1,000 bytes", false, submitBatch(re, s122, Seq(y1, y2), BB(outExtra = spareBytes(R9))).r)
    check("tip moves, output's R9 set to a Long", false, submitBatch(re, s122, Seq(y1, y2), BB(outExtra = spareLong(R9))).r)
    check("tip stays (tip far ahead), output's R9 set to 1,000 bytes", false, submitBatch(re, ydeep(1000000), Seq(y1, y2), BB(outExtra = spareBytes(R9))).r)
    check("tip stays (tip far ahead), output's R9 set to a Long", false, submitBatch(re, ydeep(1000000), Seq(y1, y2), BB(outExtra = spareLong(R9))).r)

    // A change of the table size N, on real headers of a second YOLO test chain mined with POW_OFFSET 1,587,197, where
    // N goes from entry 19 to entry 20 at height 96. Every relay marked "test relay" is a TEST-ONLY variant compiled
    // with that offset by withPowOffset; the shipped relay_e_batch_v0.es carries POW_OFFSET 1,527,810.
    val TEST_OFFSET = 1587197
    def nAt(h: Int): Int = calcN(powHeight(h, TEST_OFFSET))
    val srcEbT = withPowOffset(srcEb, TEST_OFFSET)
    val gstep = ynstep.tail.find(h => nAt(h.height) != nAt(h.height - 1)).get.height
    val gBefore = ynstep.filter(_.height < gstep); val gFrom = ynstep.filter(_.height >= gstep - 1)
    println(s"\n== Relay E batch across a change of N: test chain mined with POW_OFFSET $TEST_OFFSET, TEST-ONLY relay ==")
    check(s"test relay: batch of ${ynstep.size - 1} across the change of N at $gstep", true, submitBatch(compile(srcEbT), startAt(ynstep.head), ynstep.tail).r)
    check(s"test relay reading one entry low: batch from $gstep", false, submitBatch(compile(withStepShift(srcEbT, -1)), startAt(gFrom.head), gFrom.tail).r)
    check(s"test relay reading one entry high: batch up to ${gstep - 1}", false, submitBatch(compile(withStepShift(srcEbT, 1)), startAt(gBefore.head), gBefore.tail).r)
    check(s"shipped relay_e_batch_v0 given the batch across $gstep", false, submitBatch(re, startAt(ynstep.head), ynstep.tail).r)

    println(s"\nCASES: $pass passed, $fail failed")

    // ---------- Part 2: cost and size ----------
    println(s"\n== Cost and size ==\nP2PK input verify cost, measured: $p2pkVerifyCost")
    val yoloP = Params("YOLO", 2000, 100, 100, 100); val ergoP = Params("Ergo", 2407, 298, 100, 100)
    def measure(name: String, t: ErgoTree, run: Vector[H], p: Params, costLimit: Long, ns: Seq[Int]): Unit = {
      println(s"\n$name (limits: transaction cost $costLimit, size 98,304 bytes)")
      println(f"${"N"}%4s | ${"script cost"}%11s | ${"tx cost"}%9s | ${"tx bytes"}%9s | ${"per header"}%10s | fits")
      for (n <- ns if n < run.size) {
        val s = submitBatch(t, startAt(run.head), run.slice(1, n + 1))
        val c = txCost(p, s.r.cost); val z = txSize(s)
        println(f"$n%4d | ${s.r.cost}%11d | $c%9d | $z%9d | ${z / n}%10d | ${if (s.r.accepted && c <= costLimit && z <= 98304) "yes" else "NO (" + s.r.why + ")"}")
      }
    }
    val ns = Seq(1, 5, 10, 20, 30, 50) ++ (60 to 200 by 10)
    measure("Relay Y batch on YOLO, Ergo mainnet headers", ry, erun, yoloP, 1000000L, ns)
    measure("Relay E batch on Ergo, YOLO test-chain headers", re, yrun, ergoP, 4900000L, ns)
    if (fail > 0) sys.exit(1)
  }
}
