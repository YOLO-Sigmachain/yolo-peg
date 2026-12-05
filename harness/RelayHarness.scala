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
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8, R9}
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
  // TEST ONLY: a relay source with one check replaced by true, to show that check is the one that refuses a header.
  def withoutCheck(src: String, check: String): String = {
    require(occursOnce(src, check), s"'$check' not found exactly once"); src.replace(check, "true")
  }

  def hex(b: Array[Byte]): String = b.map("%02x".format(_)).mkString
  def unhex(s: String): Array[Byte] = s.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray
  def long8(l: Long): Array[Byte] = java.nio.ByteBuffer.allocate(8).putLong(l).array()
  def coll(b: Array[Byte]): Coll[Byte] = Colls.fromArray(b)
  // A register above those a contract fills, set on its successor by a spender: 1,000 bytes, or a value of another type.
  def spareBytes(r: NonMandatoryRegisterId): Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map(r -> ByteArrayConstant(Array.fill[Byte](1000)(7.toByte)))
  def spareLong(r: NonMandatoryRegisterId): Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map(r -> LongConstant(7L))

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

  // ---------- headers made for the canonical-bytes and difficulty cases ----------
  // Offsets in a header's bytes: the timestamp (VLQ) starts at 130, after the version, the parent id and three roots;
  // then the extension root (32), nBits (4), the height (VLQ), the votes (3) and, from version 2, the size byte that
  // the parser reads and, for versions 2 to 4, ignores. The miner's key (33) and the nonce (8) end a version 2 header.
  def vlqEnd(b: Array[Byte], o0: Int): Int = { var o = o0; while ((b(o) & 0x80) != 0) o += 1; o + 1 }
  def nBitsAt(b: Array[Byte]): Int = vlqEnd(b, 130) + 32
  def sizeByteAt(b: Array[Byte]): Int = vlqEnd(b, nBitsAt(b) + 4) + 3
  def padTo(n: Int): Array[Byte] => Array[Byte] = b => Array.fill[Byte](math.max(0, n - b.length))(0.toByte) ++ b
  def zerosBefore(n: Int): Array[Byte] => Array[Byte] = b => Array.fill[Byte](n)(0.toByte) ++ b
  def serialized(h: H): Array[Byte] = G.serialize(h.parsed)(sigma.HeaderRType).toArray
  val Q = BigInt("115792089237316195423570985008687907852837564279074904382605163141518161494337")
  // YOLO's rule, as the Relay E files compute it: the Autolykos2 hit of the bytes without their last 41, with the last 8
  // as the nonce, at the proof-of-work height, below q / difficulty. Searches the last 8 bytes from nonce `from` for at
  // most `tries` nonces. The nonces given below were found once by searching from 0, so each search ends at once.
  def mineYolo(b0: Array[Byte], height: Int, nBits: Long, from: Long, tries: Int = 64): Array[Byte] = {
    val b = b0.clone(); val msg = Blake2b256(b.slice(0, b.length - 41)); val ph = powHeight(height)
    val hb = java.nio.ByteBuffer.allocate(4).putInt(ph).array(); val n = calcN(ph)
    val target = Q / NBitsUtils.decodeCompactBits(nBits)
    (from until from + tries).find(k => sigma.pow.Autolykos2PowValidation.hitForVersion2ForMessageWithChecks(32, msg, long8(k), hb, n) < target) match {
      case Some(k) => System.arraycopy(long8(k), 0, b, b.length - 8, 8); b
      case None => throw new RuntimeException(s"no nonce from $from within $tries tries")
    }
  }
  def minedHeader(height: Int, b: Array[Byte], tag: String): H = H(height, Blake2b256(b), b, tag)
  // A YOLO header with another nBits and parent, every other field kept, mined again.
  def remined(h: H, nBits: Long, parent: Array[Byte], from: Long): H = {
    val b = h.bytes.clone(); val o = nBitsAt(b)
    System.arraycopy(parent, 0, b, 1, 32)
    b(o) = (nBits >> 24).toByte; b(o + 1) = (nBits >> 16).toByte; b(o + 2) = (nBits >> 8).toByte; b(o + 3) = nBits.toByte
    minedHeader(h.height, mineYolo(b, h.height, nBits, from), "remined")
  }
  // A header's bytes with another nBits or another parent id. The work no longer holds: for TEST ONLY relays without
  // the proof-of-work check.
  def setNBits(nb: Long): Array[Byte] => Array[Byte] = b => { val o = nBitsAt(b)
    b(o) = (nb >> 24).toByte; b(o + 1) = (nb >> 16).toByte; b(o + 2) = (nb >> 8).toByte; b(o + 3) = nb.toByte; b }
  def setParentId(p: Array[Byte]): Array[Byte] => Array[Byte] = b => { System.arraycopy(p, 0, b, 1, 32); b }
  // One difficulty under two nBits encodings, from nb: n0, nb with the low mantissa byte 0, and alt, the same value
  // with the exponent one up and the mantissa shifted down a byte.
  def twoEncodings(nb: Long): (Long, Long) = {
    val n0 = nb & 0xFFFFFF00L; val size = (n0 >> 24) & 0xff; val m = n0 & 0xffffffL
    val alt = ((size + 1) << 24) | (m >> 8)
    require(NBitsUtils.decodeCompactBits(alt) == NBitsUtils.decodeCompactBits(n0) && alt != n0, "no second encoding")
    (n0, alt)
  }
  // A YOLO header with its size byte set to 1, mined again: the YOLO rule as the relay computes it covers the raw bytes.
  def sizeByteOneYolo(h: H, from: Long): H = { val b = h.bytes.clone(); b(sizeByteAt(b)) = 1; minedHeader(h.height, mineYolo(b, h.height, h.nBits, from), "size byte 1") }
  // A version 1 header made from a version 2+ one: no size byte, and the version 1 solution (key, w, an 8-byte n, then
  // d as a length byte and 32 bytes). Its last 8 bytes, inside d, are where the relay's slices read a nonce, so it is
  // mined there. d starts 0x11, so its bytes are the canonical ones and the header serialises back to itself.
  def version1Yolo(h: H, from: Long): H = {
    val src = h.bytes; val pk = src.slice(src.length - 41, src.length - 8)
    val w = unhex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    val b = Array[Byte](1) ++ src.slice(1, sizeByteAt(src)) ++ pk ++ w ++ new Array[Byte](8) ++ Array[Byte](32) ++ Array.fill[Byte](32)(0x11.toByte)
    minedHeader(h.height, mineYolo(b, h.height, h.nBits, from), "version 1")
  }
  // Nonces for the headers above, made from yolo-headers-boundary.txt (heights 122 to 133; nBits 0x02138800 up to 128,
  // 0x021d4c00 from 129). Size 2, so the low byte of nBits is ignored: 0x02138801 decodes to 5000 like 0x02138800.
  val NONCE_123_ALT = 5822L     // 123 with nBits 0x02138801, on the real 122
  val NONCE_124_ON_ALT = 534L   // 124 with 0x02138800, on 123 above
  val NONCE_129_ALT = 15801L    // 129 with 0x021d4c01 (7500), on the real 128, after the boundary
  val NONCE_130_ON_ALT = 2995L  // 130 with 0x021d4c00, on 129 above
  val NONCE_123_V1 = 7752L      // 123 as a version 1 header
  val NONCE_123_SIZE1 = 3151L   // 123 with its size byte set to 1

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
                  selfValue: Long = 1000000000L, outHeight: Int = 1000,
                  workBytes: Array[Byte] => Array[Byte] = b => b,   // the work bytes sent and stored, from the claimed work's toByteArray
                  outExtra: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map())   // registers added to the output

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
        val workBytes = bend.workBytes(claimedWork.toByteArray)
        val row = long8(h.height) ++ long8(h.nBits) ++ rec.chainDigest ++ workBytes
        val allInsert = insertProof(all, h.id, row).getOrElse(Array[Byte]())
        val moved = cumWork > st.tipWork
        val honest = State(st.recs + (idHex -> rec), if (st.recs.contains(idHex)) st.order else st.order :+ idHex,
          if (moved) rec.chainDigest else st.bestChainDigest, if (moved) h.height else st.tipHeight,
          if (moved) h.id else st.tipId, if (moved) cumWork else st.tipWork)
        val claimed = bend.output(st, honest)
        // R5 on the output must be the tree after the insert as actually proven (it carries the claimed work bytes)
        val outRegs = (claimed.registers + (R5 -> AvlTreeConstant(tree(
          if (claimedWork == cumWork && java.util.Arrays.equals(workBytes, cumWork.toByteArray)) claimed.allDigest else all.digest)))) ++ bend.outExtra
        val out = new ErgoBoxCandidate(self.value + bend.outValueDelta, bend.outTree(relayTree), bend.outHeight,
          if (bend.outTokens) tokens(relayNft) else tokens(), outRegs)
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> ByteArrayConstant(h.bytes), 3.toByte -> ByteArrayConstant(parentLookup),
          4.toByte -> AvlTreeConstant(tree(bend.parentChain(parent.chainDigest))), 5.toByte -> ByteArrayConstant(chainInsert),
          6.toByte -> ByteArrayConstant(allInsert), 7.toByte -> ByteArrayConstant(workBytes))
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

    println("\n== Relay Y: no register above R8 on the output ==")
    // The output with R4 to R8 only is accepted above: "extend the tip (1924817)" and, tip staying, "add a side branch
    // of equal work (1924818 main), tip stays".
    check("tip moves, output's R9 set to 1,000 bytes", false, submit(relayTree, s0, f(1924817), Bend(outExtra = spareBytes(R9)))._1)
    check("tip moves, output's R9 set to a Long", false, submit(relayTree, s0, f(1924817), Bend(outExtra = spareLong(R9)))._1)
    check("side branch, tip stays, output's R9 set to 1,000 bytes", false, submit(relayTree, beforeSide, f(1924818), Bend(outExtra = spareBytes(R9)))._1)
    check("side branch, tip stays, output's R9 set to a Long", false, submit(relayTree, beforeSide, f(1924818), Bend(outExtra = spareLong(R9)))._1)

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
    // The decoded difficulties are compared inside an epoch. None of the real Ergo nBits here has a second encoding
    // (the low byte of each mantissa is not 0), so the same-difficulty cases with real work are on Relay E, with YOLO headers.
    check("inside an epoch, parent recorded one mantissa step above (nBits + 1)", false,
      submit(relayTree, start(par.id, par.height, par.nBits + 1, NBitsUtils.decodeCompactBits(par.nBits + 1)), c)._1)
    // The same on Relay Y, TEST ONLY: a relay without the proof-of-work check, since no such Ergo header can be mined
    // here. 1924817 (inside an epoch) is given nBits n0 or alt, two encodings of one difficulty.
    val yNoPow = compile(withoutCheck(relaySrc, "hdr.checkPow"))
    val (n0, alt) = twoEncodings(f(1924817).nBits)
    val cAlt = rebuilt(f(1924817), setNBits(alt)); val cN0 = rebuilt(f(1924817), setNBits(n0))
    println(f"      TEST ONLY relay without the proof-of-work check; n0 = 0x$n0%08x, alt = 0x$alt%08x, both ${NBitsUtils.decodeCompactBits(n0)}")
    check("TEST ONLY: parent recorded under n0, child carrying alt (same difficulty)", true, submit(yNoPow, start(p.id, p.height, n0, p.diff), cAlt)._1)
    check("TEST ONLY: parent recorded under alt, child carrying n0", true, submit(yNoPow, start(p.id, p.height, alt, p.diff), cN0)._1)
    check("TEST ONLY control: parent recorded under n0 + 0x100 (another difficulty)", false, submit(yNoPow, start(p.id, p.height, n0 + 0x100, p.diff), cN0)._1)

    println("\n== Relay Y: the cumulative work bytes must be the work's toBytes ==")
    val w17 = (f(1924816).diff + f(1924817).diff).toByteArray
    check(s"work bytes zero-padded to 65,500 bytes (canonical: ${w17.length})", false, submit(relayTree, s0, f(1924817), Bend(workBytes = padTo(65500)))._1)
    check("work bytes with one extra leading 0x00", false, submit(relayTree, s0, f(1924817), Bend(workBytes = zerosBefore(1)))._1)
    val canon17 = submit(relayTree, s0, f(1924817))
    check("work bytes exactly the work's toBytes", true, canon17._1)
    check("  after that row, its child (1924818) is accepted", true, submit(relayTree, canon17._2, f(1924818))._1)

    println("\n== Relay Y: the header bytes must be its own serialisation, version 2 or more ==")
    val noSer = compile(withoutCheck(relaySrc, "Global.serialize(hdr) == hb"))
    check("real header 1924817: its own serialisation, version 4", true, submit(relayTree, s0, f(1924817))._1)
    val size1 = rebuilt(f(1924817), bs => { bs(sizeByteAt(bs)) = 1; bs })
    println(s"      size byte set to 1: same proof of work ${size1.parsed.checkPow}, another id ${hex(size1.id) != hex(f(1924817).id)}, serialises back to itself ${java.util.Arrays.equals(serialized(size1), size1.bytes)}")
    check("ignored size byte set to 1 (same proof of work, another id)", false, submit(relayTree, s0, size1)._1)
    check("  same header, TEST ONLY relay without the serialisation check", true, submit(noSer, s0, size1)._1)
    val pk00 = rebuilt(f(1924817), bs => { bs(bs.length - 41) = 0; bs })
    check("miner key 0x00 ++ 32 bytes, read as the point at infinity (same work)", false, submit(relayTree, s0, pk00)._1)
    check("  same header, TEST ONLY relay without the serialisation check", true, submit(noSer, s0, pk00)._1)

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
