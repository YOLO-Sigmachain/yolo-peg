//> using scala 2.12.18
//> using dep org.scorexfoundation::sigma-state:6.0.7

// Test harness for the peg drafts: relay_y_v0.es and relay_read_v0.es.
//
// Each case builds a spending transaction around the contract and evaluates the compiled tree with the stock
// Sigma 6.0.7 interpreter (the same reduction a node runs). Headers are real Ergo mainnet headers, including a
// real two-way fork at heights 1924818 and 1924819 and a real difficulty change at 1924993.
//
// Run:  scala-cli --power run --server=false --offline RelayHarness.scala -- <dir with the .es files> <fork headers> <boundary headers> [state proofs]

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8}
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert, Lookup}
import scorex.crypto.hash.{Blake2b256, Digest32}
import sigma.{Coll, Colls, Header, VersionContext}
import sigma.ast._
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.{AvlTreeData, AvlTreeFlags, CSigmaDslBuilder, Digest32Coll, TrivialProp}
import sigma.interpreter.ContextExtension
import sigma.util.NBitsUtils
import sigmastate.eval.CPreHeader
import scala.io.Source
import scala.util.{Failure, Success, Try}

object RelayHarness {
  type Prover = BatchAVLProver[Digest32, Blake2b256.type]
  val G = CSigmaDslBuilder
  val COST_LIMIT = 1000000L   // YOLO's relay limit for one transaction
  val minDiffZero = "bigInt(\"0\")"   // the MIN_DIFF placeholder as it stands in the .es files

  // YOLO's proof-of-work height, as the three Relay E files and the YOLO node compute it:
  // POW_OFFSET + height / POW_DIVISOR. It is the height Autolykos2 is given (table size N and the 4-byte h).
  val POW_OFFSET = 1527810; val POW_DIVISOR = 32
  val powOffsetLine = "val POW_OFFSET   = " + POW_OFFSET + "\n"     // as it stands in each Relay E file, through the end of the line
  val powDivisorLine = "val POW_DIVISOR  = " + POW_DIVISOR + "\n"
  def powHeight(height: Int, offset: Int = POW_OFFSET): Int = offset + height / POW_DIVISOR
  // Ergo's calcN (AutolykosPowScheme.scala), computed here on its own, not read from the contracts' N_TABLE.
  def calcN(ph: Int): Int = {
    val c = math.min(4198400, ph)
    if (c < 614400) 1 << 26 else (1 to (c - 614400) / 51200 + 1).foldLeft(1 << 26)((n, _) => n / 100 * 105)
  }
  def occursOnce(src: String, s: String): Boolean = src.split(java.util.regex.Pattern.quote(s), -1).length == 2
  // TEST ONLY: a Relay E source with another POW_OFFSET, for headers of a test chain mined with that offset.
  // The shipped files carry POW_OFFSET (checked by RelayEHarness); a variant made here is never a contract.
  def withPowOffset(src: String, offset: Int): String = {
    require(occursOnce(src, powOffsetLine), "POW_OFFSET line not found exactly once"); src.replace(powOffsetLine, "val POW_OFFSET   = " + offset + "\n")
  }
  // TEST ONLY: a Relay E source that reads N_TABLE one entry off (d = 1 or -1), to show the right entry is needed.
  def withStepShift(src: String, d: Int): String = {
    require(occursOnce(src, "N_TABLE(nStep)") && (d == 1 || d == -1)); src.replace("N_TABLE(nStep)", if (d == 1) "N_TABLE(nStep + 1)" else "N_TABLE(nStep - 1)")
  }

  def hex(b: Array[Byte]): String = b.map("%02x".format(_)).mkString
  def unhex(s: String): Array[Byte] = s.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray
  def long8(l: Long): Array[Byte] = java.nio.ByteBuffer.allocate(8).putLong(l).array()
  def coll(b: Array[Byte]): Coll[Byte] = Colls.fromArray(b)

  // ---------- compile ----------
  def compile(src: String): ErgoTree = {
    val compiler = SigmaCompiler(ErgoAddressEncoder.TestnetNetworkPrefix)
    implicit val ir: CompiletimeIRContext = new CompiletimeIRContext
    val prop = compiler.compile(Map.empty, src).buildTree.asSigmaProp
    ErgoTree.fromProposition(ErgoTree.headerWithVersion(ErgoTree.ZeroHeader, 3), prop)
  }

  // ---------- AVL helpers ----------
  val FLAGS = AvlTreeFlags(insertAllowed = true, updateAllowed = false, removeAllowed = false)
  def tree(digest: Array[Byte]): AvlTreeData = AvlTreeData(coll(digest), FLAGS, 32, None)
  def prover(entries: Seq[(Array[Byte], Array[Byte])]): Prover = {
    val p = new BatchAVLProver[Digest32, Blake2b256.type](32, None)
    entries.foreach { case (k, v) => p.performOneOperation(Insert(ADKey @@ k, ADValue @@ v)).get }
    p.generateProof()
    p
  }
  def lookupProof(p: Prover, key: Array[Byte]): Array[Byte] = { p.performOneOperation(Lookup(ADKey @@ key)).get; p.generateProof() }
  def insertProof(p: Prover, key: Array[Byte], v: Array[Byte]): Try[Array[Byte]] =
    p.performOneOperation(Insert(ADKey @@ key, ADValue @@ v)).map(_ => p.generateProof())

  // ---------- headers ----------
  case class H(height: Int, id: Array[Byte], bytes: Array[Byte], tag: String) {
    lazy val parsed: Header = G.deserializeTo[Header](coll(bytes))(sigma.HeaderRType)
    def parentId: Array[Byte] = parsed.parentId.toArray
    def nBits: Long = parsed.nBits
    def diff: BigInt = NBitsUtils.decodeCompactBits(nBits)
  }
  def load(path: String): Vector[H] = Source.fromFile(path).getLines().filter(_.trim.nonEmpty).map { l =>
    val a = l.trim.split(" "); H(a(0).toInt, unhex(a(1)), unhex(a(2)), if (a.length > 3) a(3) else "main")
  }.toVector
  // Same header with other bytes swapped in; the id is the hash of the new bytes.
  def rebuilt(h: H, f: Array[Byte] => Array[Byte]): H = { val b = f(h.bytes.clone()); H(h.height, Blake2b256(b), b, "edited") }

  // ---------- the relay's state, kept off chain the way a relayer would ----------
  case class Rec(id: Array[Byte], height: Long, nBits: Long, chain: Vector[(Array[Byte], Array[Byte])], cumWork: BigInt) {
    def chainDigest: Array[Byte] = prover(chain).digest
    def row: Array[Byte] = long8(height) ++ long8(nBits) ++ chainDigest ++ cumWork.toByteArray
  }
  case class State(recs: Map[String, Rec], order: Vector[String], bestChainDigest: Array[Byte],
                   tipHeight: Int, tipId: Array[Byte], tipWork: BigInt) {
    def allEntries: Vector[(Array[Byte], Array[Byte])] = order.map(k => (recs(k).id, recs(k).row))
    def allDigest: Array[Byte] = prover(allEntries).digest
    def registers: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map(
      R4 -> AvlTreeConstant(tree(bestChainDigest)), R5 -> AvlTreeConstant(tree(allDigest)),
      R6 -> IntConstant(tipHeight), R7 -> ByteArrayConstant(tipId), R8 -> BigIntConstant(tipWork.bigInteger))
  }
  // A relay that starts at one header. The fields can be set freely, which is how a test puts the relay into a
  // state that real headers alone would not reach.
  def start(id: Array[Byte], height: Long, nBits: Long, cumWork: BigInt): State = {
    val rec = Rec(id, height, nBits, Vector((id, long8(height))), cumWork)
    State(Map(hex(id) -> rec), Vector(hex(id)), rec.chainDigest, height.toInt, id, cumWork)
  }
  def startAt(h: H): State = start(h.id, h.height, h.nBits, h.diff)

  // ---------- evaluation ----------
  val relayNft: Array[Byte] = Blake2b256("relay nft".getBytes)
  val txId = scorex.util.bytesToId(Blake2b256("some tx".getBytes))
  def tokens(ids: Array[Byte]*): Coll[(Digest32Coll, Long)] =
    Colls.fromArray(ids.map(i => (Digest32Coll @@ coll(i), 1L)).toArray)

  case class Result(accepted: Boolean, cost: Long, why: String, prop: Any = null)
  def evaluate(tree: ErgoTree, self: ErgoBox, out: ErgoBoxCandidate, vars: Map[Byte, EvaluatedValue[_ <: SType]],
               dataBoxes: IndexedSeq[ErgoBox] = IndexedSeq.empty): Result = evaluateN(tree, self, IndexedSeq(out), vars, dataBoxes, 1000)
  def evaluateN(tree: ErgoTree, self: ErgoBox, outs: IndexedSeq[ErgoBoxCandidate], vars: Map[Byte, EvaluatedValue[_ <: SType]],
                dataBoxes: IndexedSeq[ErgoBox], height: Int): Result = {
    val ext = ContextExtension(vars)
    val tx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(self.id, ext)),
      dataBoxes.map(b => DataInput(b.id)), outs)
    val pre = CPreHeader(4.toByte, coll(new Array[Byte](32)), 1700000000000L, 100000000L, height,
      G.groupGenerator, coll(new Array[Byte](3)))
    val ctx = new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header](sigma.HeaderRType), pre, dataBoxes,
      IndexedSeq(self), tx, 0, ext, org.ergoplatform.validation.ValidationRules.currentSettings, COST_LIMIT, 0L, 3.toByte)
    val interp = new ErgoLikeInterpreter() { override type CTX = ErgoLikeContext }
    Try(interp.fullReduction(tree, ctx)) match {
      case Success(r) => Result(r.value == TrivialProp.TrueProp, r.cost, if (r.value == TrivialProp.TrueProp) "true" else if (r.value == TrivialProp.FalseProp) "script is false" else "needs signatures", r.value)
      case Failure(e) =>
        val root = Iterator.iterate[Throwable](e)(_.getCause).takeWhile(_ != null).toList.last
        Result(false, -1, "error: " + root.getClass.getSimpleName + " " + Option(root.getMessage).getOrElse("").take(70))
    }
  }

  // What a submission may deliberately get wrong.
  case class Bend(output: (State, State) => State = (_, honest) => honest,   // (before, honest after) => what the output box claims
                  outTree: ErgoTree => ErgoTree = t => t,
                  outTokens: Boolean = true, outValueDelta: Long = 0L,
                  cumWork: BigInt => BigInt = w => w,
                  parentChain: Array[Byte] => Array[Byte] = d => d,
                  selfValue: Long = 1000000000L, outHeight: Int = 1000)

  // Submit one header. Returns the interpreter's verdict and the state an honest relayer would hold afterwards.
  def submit(relayTree: ErgoTree, st: State, h: H, bend: Bend = Bend()): (Result, State) = {
    val idHex = hex(h.id)
    val all = prover(st.allEntries)
    val parentKey = hex(h.parentId)
    val parentLookup = lookupProof(all, h.parentId)
    val self = new ErgoBox(bend.selfValue, relayTree, tokens(relayNft), st.registers, txId, 0.toShort, 100)
    st.recs.get(parentKey) match {
      case None =>   // unknown parent: nothing honest can be built; send the absence proof and placeholders
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> ByteArrayConstant(h.bytes), 3.toByte -> ByteArrayConstant(parentLookup),
          4.toByte -> AvlTreeConstant(tree(st.bestChainDigest)), 5.toByte -> ByteArrayConstant(Array[Byte]()),
          6.toByte -> ByteArrayConstant(Array[Byte]()), 7.toByte -> ByteArrayConstant(BigInt(1).toByteArray))
        (evaluate(relayTree, self, new ErgoBoxCandidate(self.value, relayTree, bend.outHeight, tokens(relayNft), st.registers), vars), st)
      case Some(parent) =>
        val cumWork = parent.cumWork + h.diff
        val rec = Rec(h.id, h.height, h.nBits, parent.chain :+ ((h.id, long8(h.height))), cumWork)
        val chainP = prover(parent.chain)
        val chainInsert = insertProof(chainP, h.id, long8(h.height)).getOrElse(Array[Byte]())
        val claimedWork = bend.cumWork(cumWork)
        val row = long8(h.height) ++ long8(h.nBits) ++ rec.chainDigest ++ claimedWork.toByteArray
        val allInsert = insertProof(all, h.id, row).getOrElse(Array[Byte]())
        val moved = cumWork > st.tipWork
        val honest = State(st.recs + (idHex -> rec), if (st.recs.contains(idHex)) st.order else st.order :+ idHex,
          if (moved) rec.chainDigest else st.bestChainDigest, if (moved) h.height else st.tipHeight,
          if (moved) h.id else st.tipId, if (moved) cumWork else st.tipWork)
        val claimed = bend.output(st, honest)
        // R5 on the output must be the tree after the insert as actually proven (it carries the claimed work bytes)
        val outRegs = claimed.registers + (R5 -> AvlTreeConstant(tree(
          if (claimedWork == cumWork) claimed.allDigest else all.digest)))
        val out = new ErgoBoxCandidate(self.value + bend.outValueDelta, bend.outTree(relayTree), bend.outHeight,
          if (bend.outTokens) tokens(relayNft) else tokens(), outRegs)
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> ByteArrayConstant(h.bytes), 3.toByte -> ByteArrayConstant(parentLookup),
          4.toByte -> AvlTreeConstant(tree(bend.parentChain(parent.chainDigest))), 5.toByte -> ByteArrayConstant(chainInsert),
          6.toByte -> ByteArrayConstant(allInsert), 7.toByte -> ByteArrayConstant(claimedWork.toByteArray))
        (evaluate(relayTree, self, out, vars), honest)
    }
  }

  // ---------- reporting ----------
  var pass = 0; var fail = 0
  def check(name: String, expectAccept: Boolean, r: Result, extra: String = ""): Unit = {
    val ok = r.accepted == expectAccept
    if (ok) pass += 1 else fail += 1
    println(f"${if (ok) "PASS" else "FAIL"} | ${if (expectAccept) "accept" else "reject"} | $name%-66s | cost ${r.cost}%6d | ${r.why} $extra")
  }

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val dir = args(0)
    val fork = load(args(1)); val bnd = load(args(2))
    val relayTree = compile(Source.fromFile(dir + "/relay_y_v0.es").mkString)
    println(s"relay_y_v0 tree: ${relayTree.bytes.length} bytes")
    def f(height: Int, tag: String = "main"): H = fork.find(h => h.height == height && h.tag == tag).get
    def b(height: Int): H = bnd.find(_.height == height).get
    val other = compile("{ sigmaProp(HEIGHT > 0) }")

    println("\n== Relay Y: a real fork, in the order a relay could see it ==")
    var st = startAt(f(1924816))
    var r = submit(relayTree, st, f(1924817)); check("extend the tip (1924817)", true, r._1); st = r._2
    assert(hex(st.tipId) == hex(f(1924817).id))
    r = submit(relayTree, st, f(1924818, "orphan")); check("extend the tip with the block that later lost (1924818 orphan)", true, r._1); st = r._2
    val beforeSide = st
    r = submit(relayTree, st, f(1924818)); check("add a side branch of equal work (1924818 main), tip stays", true, r._1)
    check("  same, but the output claims the tip moved", false, submit(relayTree, st, f(1924818), Bend(output = (s, h) =>
      h.copy(bestChainDigest = h.recs(hex(f(1924818).id)).chainDigest, tipId = f(1924818).id)))._1)
    st = r._2
    assert(hex(st.tipId) == hex(f(1924818, "orphan").id), "tip must not move on equal work")
    r = submit(relayTree, st, f(1924819)); check("switch to the heavier branch (1924819 main)", true, r._1)
    check("  same, but the output keeps the old tip", false, submit(relayTree, st, f(1924819), Bend(output = (s, h) =>
      h.copy(bestChainDigest = s.bestChainDigest, tipHeight = s.tipHeight, tipId = s.tipId, tipWork = s.tipWork)))._1)
    st = r._2
    assert(hex(st.tipId) == hex(f(1924819).id), "tip must move to the heavier branch")
    r = submit(relayTree, st, f(1924819, "orphan")); check("add the second real orphan (1924819 orphan), tip stays", true, r._1); st = r._2
    r = submit(relayTree, st, f(1924820)); check("extend (1924820)", true, r._1); st = r._2
    r = submit(relayTree, st, f(1924821)); check("extend (1924821)", true, r._1); st = r._2
    assert(hex(st.tipId) == hex(f(1924821).id) && st.recs.size == 8)
    // the best-chain tree must now hold the main chain and not the orphans
    val mainIds = Seq(1924816, 1924817, 1924818, 1924819, 1924820, 1924821).map(h => hex(f(h).id))
    assert(hex(st.bestChainDigest) == hex(prover(mainIds.map(i => (unhex(i), long8(st.recs(i).height)))).digest),
      "best chain tree is not the main chain")
    println("      best-chain tree after the switch holds exactly the six main-chain headers: yes")

    println("\n== Relay Y: things that must be refused ==")
    val s0 = startAt(f(1924816))
    val badNonce = rebuilt(f(1924817), bs => { bs(bs.length - 1) = (bs(bs.length - 1) ^ 1).toByte; bs })
    check("bad work: nonce changed by one bit", false, submit(relayTree, s0, badNonce)._1)
    val badTime = rebuilt(f(1924817), bs => { bs(131) = (bs(131) ^ 1).toByte; bs })
    check("bad work: timestamp changed by one bit", false, submit(relayTree, s0, badTime)._1)
    check("unknown parent (1924818 when the relay holds only 1924816)", false, submit(relayTree, s0, f(1924818))._1)
    val s1 = submit(relayTree, s0, f(1924817))._2
    check("the same header submitted twice", false, submit(relayTree, s1, f(1924817))._1)
    check("output moved to another script", false, submit(relayTree, s0, f(1924817), Bend(outTree = _ => other))._1)
    check("output drops the relay token", false, submit(relayTree, s0, f(1924817), Bend(outTokens = false))._1)
    check("output value reduced by 1", false, submit(relayTree, s0, f(1924817), Bend(outValueDelta = -1L))._1)
    check("output value raised by 1 (allowed)", true, submit(relayTree, s0, f(1924817), Bend(outValueDelta = 1L))._1)
    check("claimed cumulative work one too high", false, submit(relayTree, s0, f(1924817), Bend(cumWork = _ + 1))._1)
    check("parent chain tree swapped for another tree", false, submit(relayTree, s0, f(1924817),
      Bend(parentChain = _ => prover(Seq((Blake2b256("x".getBytes), long8(1L)))).digest))._1)
    check("all-headers tree on the output left unchanged", false, submit(relayTree, s0, f(1924817),
      Bend(output = (s, h) => h.copy(recs = s.recs, order = s.order)))._1)

    println("\n== Relay Y: reward for moving the tip, and the rent clock ==")
    val REWARD = 10000000L; val FLOOR = 1000000000L
    check("tip moves, box holds 2 YOLO: relayer takes the reward", true, submit(relayTree, s0, f(1924817), Bend(selfValue = 2 * FLOOR, outValueDelta = -REWARD))._1)
    check("  takes one nano more than the reward", false, submit(relayTree, s0, f(1924817), Bend(selfValue = 2 * FLOOR, outValueDelta = -REWARD - 1))._1)
    check("box holds exactly floor + reward: reward allowed", true, submit(relayTree, s0, f(1924817), Bend(selfValue = FLOOR + REWARD, outValueDelta = -REWARD))._1)
    check("box holds one nano less than floor + reward: no reward", false, submit(relayTree, s0, f(1924817), Bend(selfValue = FLOOR + REWARD - 1, outValueDelta = -REWARD))._1)
    check("  same box, header accepted without a reward", true, submit(relayTree, s0, f(1924817), Bend(selfValue = FLOOR + REWARD - 1))._1)
    check("side branch (tip does not move) taking the reward", false, submit(relayTree, beforeSide, f(1924818), Bend(selfValue = 2 * FLOOR, outValueDelta = -REWARD))._1)
    check("output creation height 80 blocks old (allowed)", true, submit(relayTree, s0, f(1924817), Bend(outHeight = 920))._1)
    check("output creation height 81 blocks old", false, submit(relayTree, s0, f(1924817), Bend(outHeight = 919))._1)

    println("\n== Relay Y: how far below the tip a parent may be ==")
    val p = f(1924816); val child = f(1924817)
    def deep(gap: Int): State = startAt(p).copy(tipHeight = p.height + gap, tipId = Blake2b256("far tip".getBytes), tipWork = p.diff * 100000)
    check("parent 720 below the tip (side branch, tip stays)", true, submit(relayTree, deep(720), child)._1)
    check("parent 721 below the tip (no limit: a deep fork can still be answered)", true, submit(relayTree, deep(721), child)._1)
    check("parent 1,000,000 below the tip", true, submit(relayTree, deep(1000000), child)._1)

    println("\n== Relay Y: no reward for a header below MIN_DIFF ==")
    val relaySrc = Source.fromFile(dir + "/relay_y_v0.es").mkString
    def withMinDiff(src: String, d: BigInt): String = { assert(src.contains(minDiffZero)); src.replace(minDiffZero, "bigInt(\"" + d + "\")") }
    val atDiff = compile(withMinDiff(relaySrc, child.diff)); val aboveDiff = compile(withMinDiff(relaySrc, child.diff + 1))
    check("MIN_DIFF equal to the header's difficulty: reward paid", true, submit(atDiff, s0, child, Bend(selfValue = 2 * FLOOR, outValueDelta = -REWARD))._1)
    check("MIN_DIFF one above the header's difficulty: reward refused", false, submit(aboveDiff, s0, child, Bend(selfValue = 2 * FLOOR, outValueDelta = -REWARD))._1)
    check("  same header without the reward: still accepted", true, submit(aboveDiff, s0, child, Bend(selfValue = 2 * FLOOR))._1)

    println("\n== Relay Y: difficulty rule, real headers across a real change ==")
    var sb = startAt(b(1924988))
    for (hh <- 1924989 to 1924996) {
      val note = if (hh == 1924993) "  <- difficulty changes here for real" else ""
      r = submit(relayTree, sb, b(hh)); check(s"extend ($hh, nBits ${b(hh).nBits})$note", true, r._1); sb = r._2
    }
    println("\n== Relay Y: difficulty rule, refusals ==")
    val c = b(1924990)   // mid-epoch child of 1924989
    val par = b(1924989)
    check("inside an epoch, parent recorded with a different difficulty", false,
      submit(relayTree, start(par.id, par.height, NBitsUtils.encodeCompactBits(par.diff * 99 / 100), par.diff), c)._1)
    val edge = b(1924993); val ep = b(1924992)   // the block after the boundary and its parent
    def parentWith(d: BigInt): State = start(ep.id, ep.height, NBitsUtils.encodeCompactBits(d), d)
    val upOk = NBitsUtils.decodeCompactBits(NBitsUtils.encodeCompactBits(edge.diff * 2 / 3 + edge.diff / 1000))
    val upBad = NBitsUtils.decodeCompactBits(NBitsUtils.encodeCompactBits(edge.diff * 2 / 3 - edge.diff / 1000))
    check(f"at the boundary, up by ${edge.diff.toDouble / upOk.toDouble}%.4fx", true, submit(relayTree, parentWith(upOk), edge)._1)
    check(f"at the boundary, up by ${edge.diff.toDouble / upBad.toDouble}%.4fx", false, submit(relayTree, parentWith(upBad), edge)._1)
    val dnOk = NBitsUtils.decodeCompactBits(NBitsUtils.encodeCompactBits(edge.diff * 2 - edge.diff / 500))
    val dnBad = NBitsUtils.decodeCompactBits(NBitsUtils.encodeCompactBits(edge.diff * 2 + edge.diff / 500))
    check(f"at the boundary, down to ${edge.diff.toDouble / dnOk.toDouble}%.4fx", true, submit(relayTree, parentWith(dnOk), edge)._1)
    check(f"at the boundary, down to ${edge.diff.toDouble / dnBad.toDouble}%.4fx", false, submit(relayTree, parentWith(dnBad), edge)._1)

    // ================= reading side =================
    println("\n== Reading side ==")
    val sourceTree = compile("{ sigmaProp(HEIGHT > 123456) }")
    val sourceHash = Blake2b256(sourceTree.bytes)
    var src = Source.fromFile(dir + "/relay_read_v0.es").mkString
    val zeros = "\"" + ("0" * 64) + "\""
    src = src.replaceFirst(zeros, "\"" + hex(relayNft) + "\"").replaceFirst(zeros, "\"" + hex(sourceHash) + "\"")
    val readTree = compile(src)
    println(s"relay_read_v0 tree: ${readTree.bytes.length} bytes")

    // A box as the other chain would hold it, with tokens and registers, and that chain's state tree around it.
    val lockBox = new ErgoBox(5000000000L, sourceTree, tokens(Blake2b256("some token".getBytes)),
      Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> ByteArrayConstant(Blake2b256("recipient".getBytes)), R5 -> LongConstant(42L)),
      scorex.util.bytesToId(Blake2b256("lock tx".getBytes)), 1.toShort, 1924000)
    val lockBytes = ErgoBox.sigmaSerializer.toBytes(lockBox)
    val neighbours = (1 to 20).map { i =>
      val nb = new ErgoBox(1000000L * i, other, tokens(), Map(), scorex.util.bytesToId(Blake2b256(s"tx$i".getBytes)), 0.toShort, 1)
      (nb.id.asInstanceOf[Array[Byte]], ErgoBox.sigmaSerializer.toBytes(nb))
    }
    val stateEntries = neighbours.take(10) ++ Seq((lockBox.id.asInstanceOf[Array[Byte]], lockBytes)) ++ neighbours.drop(10)
    val stateRoot = prover(stateEntries).digest
    // The decoder must give back the same box: this is the assumption the reading side rests on.
    val decoded = G.deserializeTo[sigma.Box](coll(lockBytes))(sigma.BoxRType)
    println(s"      box bytes decode to a box whose id is the state-tree key: ${hex(decoded.id.toArray) == hex(lockBox.id)}; " +
      s"script bytes match: ${hex(decoded.propositionBytes.toArray) == hex(sourceTree.bytes)}; value match: ${decoded.value == lockBox.value}")

    // A header carrying that state root. The reading side does not check work (the relay did), so a real header
    // with the state root swapped is enough here; its id is the hash of the edited bytes.
    val hd = rebuilt(f(1924817), bs => { System.arraycopy(stateRoot, 0, bs, 97, 33); bs })
    assert(hex(hd.parsed.stateRoot.digest.toArray) == hex(stateRoot))
    val cum = BigInt("123456789012345678")
    def relayBox(onBest: Boolean, tipWork: BigInt, nft: Array[Byte] = relayNft): ErgoBox = {
      val pad = (1 to 5).map(i => (Blake2b256(s"h$i".getBytes).asInstanceOf[Array[Byte]], long8(i.toLong)))
      val best = prover(if (onBest) pad :+ ((hd.id, long8(hd.height.toLong))) else pad)
      val rowBytes = long8(hd.height.toLong) ++ long8(hd.nBits) ++ best.digest ++ cum.toByteArray
      val all = prover(pad.map(x => (x._1, long8(1L) ++ long8(1L) ++ best.digest ++ BigInt(5).toByteArray)) :+ ((hd.id, rowBytes)))
      new ErgoBox(1000000000L, relayTree, tokens(nft), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](
        R4 -> AvlTreeConstant(tree(best.digest)), R5 -> AvlTreeConstant(tree(all.digest)), R6 -> IntConstant(hd.height + 30),
        R7 -> ByteArrayConstant(Blake2b256("tip".getBytes)), R8 -> BigIntConstant(tipWork.bigInteger)), txId, 0.toShort, 100)
    }
    def proofsFor(onBest: Boolean): (Array[Byte], Array[Byte]) = {
      val pad = (1 to 5).map(i => (Blake2b256(s"h$i".getBytes).asInstanceOf[Array[Byte]], long8(i.toLong)))
      val best = prover(if (onBest) pad :+ ((hd.id, long8(hd.height.toLong))) else pad)
      val rowBytes = long8(hd.height.toLong) ++ long8(hd.nBits) ++ best.digest ++ cum.toByteArray
      val all = prover(pad.map(x => (x._1, long8(1L) ++ long8(1L) ++ best.digest ++ BigInt(5).toByteArray)) :+ ((hd.id, rowBytes)))
      (lookupProof(best, hd.id), lookupProof(all, hd.id))
    }
    def read(relay: ErgoBox, onBest: Boolean, boxBytes: Array[Byte], boxKey: Array[Byte], tree0: ErgoTree = readTree): Result = {
      val (pBest, pAll) = proofsFor(onBest)
      val vars = Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> ByteArrayConstant(hd.bytes), 2.toByte -> ByteArrayConstant(pBest),
        3.toByte -> ByteArrayConstant(pAll), 4.toByte -> ByteArrayConstant(boxBytes),
        5.toByte -> ByteArrayConstant(lookupProof(prover(stateEntries), boxKey)))
      val self = new ErgoBox(1000000000L, tree0, tokens(), Map(), txId, 1.toShort, 100)
      evaluate(tree0, self, new ErgoBoxCandidate(self.value, tree0, 101, tokens(), Map()), vars, IndexedSeq(relay))
    }
    val enough = cum + hd.diff * 30
    val lockId = lockBox.id.asInstanceOf[Array[Byte]]
    check("box proven at a header on the best chain, exactly 30 blocks of work on top", true, read(relayBox(true, enough), true, lockBytes, lockId))
    check("one unit of work short of 30 blocks", false, read(relayBox(true, enough - 1), true, lockBytes, lockId))
    check("header known to the relay but not on its best chain", false, read(relayBox(false, enough), false, lockBytes, lockId))
    check("data input is not the relay (other token)", false, read(relayBox(true, enough, Blake2b256("fake".getBytes)), true, lockBytes, lockId))
    val forged = new ErgoBox(9000000000L, sourceTree, tokens(), Map(), scorex.util.bytesToId(Blake2b256("lock tx".getBytes)), 1.toShort, 1924000)
    check("box that is not in the state (larger amount, same script)", false,
      read(relayBox(true, enough), true, ErgoBox.sigmaSerializer.toBytes(forged), forged.id.asInstanceOf[Array[Byte]]))
    val (nKey, nBytes) = neighbours.head
    check("box that is in the state but under another script", false, read(relayBox(true, enough), true, nBytes, nKey))
    // fake box bytes hidden as the value of another key cannot pass: the key is derived from the bytes given
    check("real key's proof with other box bytes", false, read(relayBox(true, enough), true, ErgoBox.sigmaSerializer.toBytes(forged), lockId))
    // MIN_DIFF at twice the header's difficulty: the header needs 30 times MIN_DIFF on top, not 30 times its own.
    val readFloor = compile(src.replace(minDiffZero, "bigInt(\"" + (hd.diff * 2) + "\")"))
    check("MIN_DIFF twice the header's difficulty: 30 blocks of the header's own work is not enough", false, read(relayBox(true, enough), true, lockBytes, lockId, readFloor))
    check("  30 times MIN_DIFF on top", true, read(relayBox(true, cum + hd.diff * 60), true, lockBytes, lockId, readFloor))
    check("  one unit short of that", false, read(relayBox(true, cum + hd.diff * 60 - 1), true, lockBytes, lockId, readFloor))


    // ================= reading side, real state proofs from a node =================
    if (args.length > 3) {
      println("\n== Reading side: real header, real boxes and real proofs from a YOLO test node ==")
      val pad = (1 to 5).map(i => (Blake2b256(s"h$i".getBytes).asInstanceOf[Array[Byte]], long8(i.toLong)))
      val rows = Source.fromFile(args(3)).getLines().filter(_.trim.nonEmpty).map(_.trim.split(" ")).toVector
      val real = rows.map(a => (H(a(0).toInt, unhex(a(1)), unhex(a(2)), "yolo"), unhex(a(3)), unhex(a(4)), unhex(a(5))))
      def realRead(hx: H, boxBytes: Array[Byte], proof: Array[Byte], scriptOf: Array[Byte]): Result = {
        val best = prover(pad :+ ((hx.id, long8(hx.height.toLong))))
        val rowBytes = long8(hx.height.toLong) ++ long8(hx.nBits) ++ best.digest ++ cum.toByteArray
        val all = prover(Seq((hx.id, rowBytes)))
        val relay = new ErgoBox(1000000000L, relayTree, tokens(relayNft), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](
          R4 -> AvlTreeConstant(tree(best.digest)), R5 -> AvlTreeConstant(tree(all.digest)), R6 -> IntConstant(hx.height + 30),
          R7 -> ByteArrayConstant(Blake2b256("tip".getBytes)), R8 -> BigIntConstant((cum + hx.diff * 30).bigInteger)), txId, 0.toShort, 100)
        val want = G.deserializeTo[sigma.Box](coll(scriptOf))(sigma.BoxRType).propositionBytes.toArray
        var s2 = Source.fromFile(dir + "/relay_read_v0.es").mkString
        s2 = s2.replaceFirst(zeros, "\"" + hex(relayNft) + "\"").replaceFirst(zeros, "\"" + hex(Blake2b256(want)) + "\"")
        val t = compile(s2)
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> ByteArrayConstant(hx.bytes), 2.toByte -> ByteArrayConstant(lookupProof(best, hx.id)),
          3.toByte -> ByteArrayConstant(lookupProof(all, hx.id)), 4.toByte -> ByteArrayConstant(boxBytes), 5.toByte -> ByteArrayConstant(proof))
        val self = new ErgoBox(1000000000L, t, tokens(), Map(), txId, 1.toShort, 100)
        evaluate(t, self, new ErgoBoxCandidate(self.value, t, 101, tokens(), Map()), vars, IndexedSeq(relay))
      }
      for ((hx, bid, bb, pf) <- real)
        check(s"box ${hex(bid).take(12)} (${bb.length} bytes) proven at YOLO block ${hx.height}, proof ${pf.length} bytes", true, realRead(hx, bb, pf, bb))
      val (hx, _, bbA, pfA) = real(1); val (_, _, bbB, pfB) = real(2)
      check("one box's bytes with another box's proof", false, realRead(hx, bbA, pfB, bbA))
      val bent = bbA.clone(); bent(0) = (bent(0) ^ 1).toByte   // first byte of the value
      check("real proof, box bytes with the amount changed", false, realRead(hx, bent, pfA, bbA))
      val older = rebuilt(hx, bs => { bs(97) = (bs(97) ^ 1).toByte; bs })
      check("real proof against a header with a different state root", false, realRead(older, bbA, pfA, bbA))
    }

    println(s"\nTOTAL: $pass passed, $fail failed")
    if (fail > 0) sys.exit(1)
  }
}
