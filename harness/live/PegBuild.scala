// PegBuild: a pure transaction builder for a live run of the peg contracts as they stand (no network, no keys, no
// signing), in the current box layout: Vault and Pool registers R4 to R7 with the cap pair in R7, the relay read as
// data input 0 and the pause box as data input 1. Uses the helpers of RelayHarness.scala and PegHarness.scala.
//
// height, in every command, is the node's current full height (the tip). Every output gets creationHeight = height,
// and every contract is evaluated at HEIGHT = height and again at height + 1 (where the node's mempool evaluates a
// transaction); a spec is printed as accepted only if both accept it.
//
// Run from harness/ (offline, so nothing is fetched):
//   scala-cli --power run --server=false --offline --main-class PegBuild RelayHarness.scala PegHarness.scala live/PegBuild.scala -- <command> key=value ...
//
// Arguments are key=value. A value that starts with @ is read from that file: its non-empty lines, trimmed, joined by
// commas. A key the command does not know is refused, and so is a key given twice. Box bytes are the hex of a whole box
// as a node serves it (GET /utxo/byIdBinary/{boxId}, field "bytes"). Header files are lines of
// "height id headerBytes [tag]", as in the *-headers-*.txt files here. A state proof is the hex a node returns from
// POST /utxo/getBoxesBinaryProof for the one box.
//
// Commands (keys in brackets are optional):
//   compile        dir file [RELAY_NFT POOL_NFT VAULT_NFT PAUSE_NFT MAX_PAUSE_BLOCKS SIGNER_1 SIGNER_2 SIGNER_3] [FLOOR DEPTH]
//   start-vault    dir RELAY_NFT POOL_NFT PAUSE_NFT [DEPTH] vaultNft value height mintFrom
//   start-pool     dir RELAY_NFT VAULT_NFT PAUSE_NFT [DEPTH] poolNft wyolo supply emission value height mintFrom [confirmLocked]
//   start-pause    dir MAX_PAUSE_BLOCKS SIGNER_1 SIGNER_2 SIGNER_3 chain pauseNft value height mintFrom [confirmLocked testValue=yes]
//   start-relay    dir file [FLOOR] relayNft headers start value height mintFrom [confirmLocked]
//   relay-update   self chain kind headers start [done] next height [take add confirmLocked] [dir relayFloor]
//   lock           self locks paid amount recipientTree [recipient] relay pause poolNft height
//   return         self returns paid amount recipientTree [recipient] relay pause vaultNft height [dir relayFloor]
//   claim          self paid returns relay relayHeaders relayStart [relayDone] pause header src srcLocks stateProof n payTree [payValue] height [dir relayFloor]
//   release        self locks paid relay relayHeaders relayStart [relayDone] pause header src srcReturns stateProof n payTree height
//   pause-set      self chain until height [add confirmLocked]
//   pause-refresh  self chain height
//   pair-check     dir vaultNft poolNft relayYNft relayENft pauseYNft pauseENft wyolo SIGNER_1 SIGNER_2 SIGNER_3
//                  vault pauseY relayY relayYFile pool pauseE relayE relayEFile [relayEFloor]
// Every spend also takes [expect=refuse] [span] [costLimit] [out]; claim and release also [depth minDiff], for notes only.
// The start commands also take [out].
//
//   dir          the folder with the nine .es files; file one of them (start-relay: one of the five relay files). Every
//                compile is pinned: the file compiled with fixed markers in place of its ids and keys must hash to the
//                value in PINNED (the reviewed contracts), or nothing is built from it.
//   FLOOR, DEPTH TEST ONLY: a Relay E floor in place of 5 ERG, a Vault or Pool depth. The tree is then not the file's,
//                and the output says so.
//   relayFloor   TEST ONLY, with dir: the relay box (self for relay-update, relay for return and claim) is a Relay E
//                started with FLOOR = relayFloor; it is recognised only if its tree is one of the three Relay E files in
//                dir compiled with that FLOOR (pinned as every compile is). A relay under a relay file as it stands, or
//                under none of them with this FLOOR, is refused, and so is dir without relayFloor. The output says so.
//   relayEFloor  pair-check, TEST ONLY: the same for the relayE box; relayEFile is then compiled with that FLOOR.
//   chain        yolo or ergo; kind single or batch (the relay file the box is under). The chain is derived from the
//                spent box's script (the relay file, or the pause box's MAX_PAUSE); a chain given that disagrees is refused.
//   headers      header files, comma separated; start the id of the relay's first header; done the ids recorded after
//                it, in the order they were recorded (batches flattened); next the id(s) to submit now.
//   locks, returns  the box's own records in number order: recipientHex:amount,...  (recipientHex is 32 bytes).
//   paid         the box's registry in the order paid: number:recipientHex:amount,...
//   recipientTree  lock and return: the recipient's ErgoTree hex on the other chain; the record holds its blake2b256.
//                recipient, if given, is a cross-check: it must equal that hash.
//   relay, pause lock and return: the bytes of the same chain's relay box and pause box. The Vault's or Pool's script
//                must be its file compiled with the ids those boxes carry (tokens(0)) and the partner id given
//                (poolNft for a lock, vaultNft for a return); the relay must be under a relay file of that chain and
//                the pause box under the pinned pause_v0.es of that chain.
//   srcLocks, srcReturns  the records of the proven box (src), in number order, as locks / returns.
//   n            the lock or return number to pay out; payTree the recipient's ErgoTree hex (it must hash to the
//                record's recipient); payValue nanoERG in a claim's payment box (default 1000000).
//   take, add    value the relayer takes out of a relay (the reward) or adds to a relay or a pause box.
//   mintFrom     REQUIRED on every start: the start box's NFT is minted in its creation transaction. It must equal the
//                NFT id, and the box with that id must be the transaction's first input; the spec lists it first.
//   emission     start-pool: wYOLO's whole emission; it must equal supply, so no wYOLO is outside the Pool at start.
//   testValue=yes  start-pause, TEST ONLY: the pause box may start with any value at or above the per-byte minimum in
//                place of the README's one coin (which on Ergo is 1 ERG locked for good); the output says so.
//   confirmLocked  the nanoERG this spec locks for good (Pool value, relay_e_mainnet value, pause value), required on
//                Ergo when it is above 0.05 ERG; it must equal the spec's "permanentlyLocked".
//   expect=refuse  print a spec the interpreter refuses (marked so), for a case the live node must refuse. It must be
//                refused at every HEIGHT from height to height + the spent box's freshness bound.
//   span         also evaluate at HEIGHT + 1 to + span (default 20) and report how long the spec stays good.
//   out          write the spec to this file instead of standard output.
//
// A spec is the JSON harness/mainnet/Signer.scala's `build` reads (inputs with boxId and extension, dataInputs,
// outputs with value, ergoTree, assets, additionalRegisters, creationHeight), plus fields the signer ignores: what the
// funding side must bring (value may be negative: the change receives it), the interpreter's verdict, checks and notes.
// The signer adds funding inputs, the fee and the change. Nothing is printed unless every contract input reduces to
// what the action needs (true; two of three signer keys for a pause set) at HEIGHT and HEIGHT + 1, no token of a
// contract input reaches the change, value and tokens move as the action says, and the transaction's cost (script cost
// plus the node's per-transaction cost, counted the way BatchHarness.scala counts it, with one P2PK funding input) is
// within the chain's limit; or, with expect=refuse, unless the interpreter refuses it outright over its freshness span.
// The completed transaction's value and token balance are bookkeeping: true by construction, since the change takes
// whatever is left.

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8}
import scorex.crypto.authds.{ADDigest, ADKey, ADValue, SerializedAdProof}
import scorex.crypto.authds.avltree.batch.{BatchAVLVerifier, Insert, Lookup}
import scorex.crypto.hash.{Blake2b256, Digest32}
import sigma.{Coll, Colls, Header, VersionContext}
import sigma.ast._
import sigma.data.{AvlTreeData, CBigInt, CSigmaProp, CTHRESHOLD, Digest32Coll, ProveDlog, SigmaBoolean, SigmaConjecture, TrivialProp}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.{GroupElementSerializer, ValueSerializer}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader
import sigmastate.interpreter.ProverInterpreter
import scala.io.Source
import scala.util.{Failure, Success, Try}
import RelayHarness._

object PegBuild {
  type Regs = Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]
  type Rows = Vector[(Array[Byte], Array[Byte])]
  type Vars = Map[Byte, EvaluatedValue[_ <: SType]]
  type Toks = Coll[(Digest32Coll, Long)]

  case class BuildError(msg: String) extends Exception(msg)
  def need(c: Boolean, msg: => String): Unit = if (!c) throw BuildError(msg)

  // ---------- what the builder assumes of the contracts; the interpreter has the last word on each ----------
  val COIN = 1000000000L
  val LIMIT = 10044L * COIN                       // LIMIT in vault_v0.es and pool_v0.es
  val MIN_LOCK = COIN; val MIN_RETURN = COIN      // the least lock (vault_v0.es) and return (pool_v0.es); a payout needs at least the other side's
  val VAULT_WINDOW = 2880L; val POOL_WINDOW = 720L // WINDOW in each
  val VAULT_DEPTH = 30; val POOL_DEPTH = 720      // DEPTH in each as the files stand; used for notes only
  val PER_BYTE = 360L                             // Ergo's default least value per box byte; a YOLO node inherits it
  val FEE = 1000000L                              // the self-check's own fee; the signer chooses the real one
  val COST_LIMIT = Map("yolo" -> 1000000L, "ergo" -> 4900000L)   // the per-transaction limits BatchHarness measures against
  // How far behind HEIGHT a successor's creation height may be, by the box spent (the contracts' FRESH or literal bound).
  val FRESHNESS = Map("Vault" -> 80, "Pool" -> 20, "relay" -> 80, "pause" -> 2880)
  val LOCK_GATE = 50000000L                       // 0.05 ERG: locking more than this for good needs confirmLocked
  val FEE_TREE: ErgoTree = sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(unhex(
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"))
  // The self-check's stand-in for the signer's wallet: a P2PK script of a test key, never signed with here.
  val FUND_TREE: ErgoTree = ErgoTree.fromSigmaBoolean(ProveDlog(DLogProverInput(BigInt(4242).bigInteger).publicImage.value))

  // The node's per-transaction cost, as BatchHarness.scala counts it (ErgoTransaction.scala in the node): 10,000 +
  // inputs x inputCost + data inputs x dataInputCost + outputs x outputCost + token access + each input's script cost.
  // The funding input is one P2PK box whose verify cost is measured here with a real proof of a separate test key.
  case class CostParams(inputCost: Long, outputCost: Long, dataInputCost: Long, tokenAccess: Long)
  val COST_PARAMS = Map("yolo" -> CostParams(2000, 100, 100, 100), "ergo" -> CostParams(2407, 298, 100, 100))
  lazy val P2PK_VERIFY_COST: Long = VersionContext.withVersions(3, 3) {
    val secret = DLogProverInput(BigInt(12345).bigInteger)
    val t = ErgoTree.fromSigmaBoolean(secret.publicImage)
    val box = new ErgoBox(5000000000L, t, Colls.emptyColl, Map(), scorex.util.bytesToId(Blake2b256("p2pk cost".getBytes)), 1.toShort, 100)
    val tx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(box.id)), IndexedSeq(), IndexedSeq(new ErgoBoxCandidate(box.value, t, 101)))
    val pre = CPreHeader(4.toByte, coll(new Array[Byte](32)), 1700000000000L, 100000000L, 1000, G.groupGenerator, coll(new Array[Byte](3)))
    val ctx = new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header](sigma.HeaderRType), pre, IndexedSeq(), IndexedSeq(box), tx, 0,
      ContextExtension.empty, org.ergoplatform.validation.ValidationRules.currentSettings, 1000000L, 0L, 3.toByte)
    val msg = tx.messageToSign
    val p = new ErgoLikeInterpreter() with ProverInterpreter { override type CTX = ErgoLikeContext; override val secrets = Seq(secret) }
    val proof = p.prove(t, ctx, msg).get
    val v = new ErgoLikeInterpreter() { override type CTX = ErgoLikeContext }
    v.verify(t, ctx, proof: ProverResult, msg).get._2
  }

  // ---------- small helpers ----------
  def hexArg(s: String, what: String): Array[Byte] = { need(s.matches("([0-9a-fA-F]{2})+"), s"$what: not hex"); unhex(s.toLowerCase) }
  def list(s: String): Seq[String] = s.split(",").map(_.trim).filter(_.nonEmpty).toSeq
  def ser(v: EvaluatedValue[_ <: SType]): String = hex(ValueSerializer.serialize(v))
  def q(s: String): String = "\"" + s.flatMap {
    case '"' => "\\\""; case '\\' => "\\\\"; case '\n' => "\\n"; case c if c < ' ' => "\\u%04x".format(c.toInt); case c => c.toString } + "\""
  def key(n: Long): Array[Byte] = Blake2b256(long8(n))
  // A Vault's or Pool's registry of paid records is keyed by the record's key and row together.
  def paidKey(k: Array[Byte], row: Array[Byte]): Array[Byte] = Blake2b256(k ++ row)
  def treeC(rows: Rows): EvaluatedValue[_ <: SType] = AvlTreeConstant(tree(prover(rows).digest))
  def toks(c: Toks): Seq[(String, Long)] = c.toArray.toSeq.map(t => (hex(t._1.toArray), t._2))
  def mkToks(ts: Seq[(String, Long)]): Toks = Colls.fromArray(ts.map(t => (Digest32Coll @@ coll(unhex(t._1)), t._2)).toArray)
  def sums(ts: Seq[(String, Long)]): Map[String, Long] = ts.groupBy(_._1).map { case (k, v) => k -> v.map(_._2).sum }
  def toBox(c: ErgoBoxCandidate, txTag: String, i: Int): ErgoBox =
    new ErgoBox(c.value, c.ergoTree, c.additionalTokens, c.additionalRegisters, scorex.util.bytesToId(Blake2b256(txTag.getBytes)), i.toShort, c.creationHeight)
  def boxBytes(b: ErgoBox): Array[Byte] = ErgoBox.sigmaSerializer.toBytes(b)
  def boxSize(c: ErgoBoxCandidate): Int = boxBytes(toBox(c, "size", 0)).length
  def parseBox(s: String, what: String): ErgoBox = {
    val bytes = hexArg(s, what)
    val b = Try(ErgoBox.sigmaSerializer.fromBytes(bytes)).getOrElse(throw BuildError(s"$what: not the bytes of a box"))
    need(hex(boxBytes(b)) == hex(bytes), s"$what: the bytes do not serialize back to themselves")
    b
  }
  // An ErgoTree given as hex: it must parse and serialize back to the same bytes.
  def parseTree(s: String, what: String): ErgoTree = {
    val bytes = hexArg(s, what)
    val t = Try(sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(bytes)).getOrElse(throw BuildError(s"$what: not an ErgoTree"))
    need(t.root.isRight, s"$what: the tree does not parse as a script")
    need(hex(t.bytes) == hex(bytes), s"$what: the tree does not serialize back to the same bytes")
    t
  }
  // A register may hold a collection written item by item; its value is the same. Compare and read registers by value.
  def norm(v: EvaluatedValue[_ <: SType]): Constant[SType] = v match {
    case c: Constant[SType] @unchecked => c
    case e => Constant[SType](e.value.asInstanceOf[SType#WrappedType], e.tpe.asInstanceOf[SType])
  }
  def regVal(b: ErgoBox, r: NonMandatoryRegisterId): Option[Any] = b.additionalRegisters.get(r).map(v => norm(v).value)
  def regHex(b: ErgoBox, r: NonMandatoryRegisterId): String = b.additionalRegisters.get(r).map(v => ser(norm(v))).getOrElse("-")
  def capOf(b: ErgoBox): (Long, Long) = regVal(b, R7) match {
    case Some(c: Coll[_]) if c.length == 2 && c(0).isInstanceOf[Long] => (c(0).asInstanceOf[Long], c(1).asInstanceOf[Long])
    case _ => throw BuildError("R7 is not a pair of Longs")
  }
  def pauseUntil(b: ErgoBox): Long = regVal(b, R4) match { case Some(l: Long) => l; case _ => throw BuildError("pause box: R4 is not a Long") }
  def rowAmount(row: Array[Byte]): Long = java.nio.ByteBuffer.wrap(row.slice(32, 40)).getLong
  def nftOf(b: ErgoBox, what: String): String = {
    need(b.additionalTokens.length >= 1, s"$what: holds no token")
    val t = b.additionalTokens(0); need(t._2 == 1L, s"$what: tokens(0) is not a single unit"); hex(t._1.toArray)
  }

  // Records of a Vault or Pool as arguments: recipientHex:amount,... in number order; paid: number:recipientHex:amount,...
  // A paid entry goes into the registry under blake2b256(key(number) ++ row). The same number may appear twice with two
  // different rows (records of two histories of the other chain); the same number and row may not.
  def recordRows(s: String, what: String): Rows = list(s).zipWithIndex.map { case (e, i) =>
    val p = e.split(":"); need(p.length == 2, s"$what: entry ${i + 1} is not recipientHex:amount")
    val r = hexArg(p(0), what); need(r.length == 32, s"$what: entry ${i + 1}: the recipient is not 32 bytes")
    need(p(1).matches("[0-9]{1,19}"), s"$what: entry ${i + 1}: the amount is not a whole number")
    need(Try(p(1).toLong).isSuccess, s"$what: entry ${i + 1}: the amount is above ${Long.MaxValue}, the largest a row can hold")
    (key(i.toLong), r ++ long8(p(1).toLong)) }.toVector
  def paidRows(s: String, what: String): Rows = {
    val rows = list(s).zipWithIndex.map { case (e, i) =>
      val p = e.split(":"); need(p.length == 3, s"$what: entry ${i + 1} is not number:recipientHex:amount")
      need(p(0).matches("[0-9]{1,18}") && p(2).matches("[0-9]{1,19}"), s"$what: entry ${i + 1}: number or amount is not a whole number")
      need(Try(p(2).toLong).isSuccess, s"$what: entry ${i + 1}: the amount is above ${Long.MaxValue}, the largest a row can hold")
      val r = hexArg(p(1), what); need(r.length == 32, s"$what: entry ${i + 1}: the recipient is not 32 bytes")
      val row = r ++ long8(p(2).toLong)
      (paidKey(key(p(0).toLong), row), row) }.toVector
    need(rows.map(x => hex(x._1)).distinct.size == rows.size, s"$what: a record (number and row) is paid twice")
    rows
  }
  def hasKey(rows: Rows, k: Array[Byte]): Boolean = rows.exists(e => hex(e._1) == hex(k))

  // ---------- headers and the relay's state, kept off chain ----------
  def loadHeaders(paths: Seq[String]): Vector[H] = {
    val hs = paths.flatMap(p => Try(load(p)).getOrElse(throw BuildError(s"header file $p: cannot be read as height id bytes lines"))).toVector
    hs.foreach { h =>
      need(hex(Blake2b256(h.bytes)) == hex(h.id) && Try(hex(h.parsed.id.toArray) == hex(h.id)).getOrElse(false),
        s"header at height ${h.height}: its bytes do not hash to the id on its line")
      // A relay refuses a header whose bytes are not its own serialisation or whose version is below 2, so no child of
      // such a header could ever be recorded after it.
      need(Try(java.util.Arrays.equals(serialized(h), h.bytes) && h.parsed.version >= 2).getOrElse(false),
        s"header ${hex(h.id)}: its bytes are not its canonical serialisation, or its version is below 2")
      need(h.parsed.height == h.height, s"header ${hex(h.id)}: the height on its line is not the header's")
    }
    hs.groupBy(h => hex(h.id)).foreach { case (id, g) => need(g.map(x => hex(x.bytes)).distinct.size == 1, s"header $id appears with different bytes") }
    hs
  }
  def byId(hs: Seq[H], id: String): H = hs.find(h => hex(h.id) == id.toLowerCase).getOrElse(throw BuildError(s"header $id is not in the header files"))

  // The records an honest relay holds after recording h. A single relay and a batch relay build the same records in
  // the same order, so one replay serves both.
  def advance(st: State, h: H): State = {
    val parent = st.recs.getOrElse(hex(h.parentId), throw BuildError(s"header ${hex(h.id)} (height ${h.height}): its parent is not recorded by the relay"))
    need(!st.recs.contains(hex(h.id)), s"header ${hex(h.id)} is already recorded by the relay")
    need(h.height.toLong == parent.height + 1, s"header ${hex(h.id)}: its height is not its parent's plus one")
    val cumWork = parent.cumWork + h.diff
    val rec = Rec(h.id, h.height, h.nBits, parent.chain :+ ((h.id, long8(h.height.toLong))), cumWork)
    val moved = cumWork > st.tipWork
    State(st.recs + (hex(h.id) -> rec), st.order :+ hex(h.id), if (moved) rec.chainDigest else st.bestChainDigest,
      if (moved) h.height else st.tipHeight, if (moved) h.id else st.tipId, if (moved) cumWork else st.tipWork)
  }
  def rebuildRelay(hs: Seq[H], startId: String, done: Seq[String]): State =
    done.foldLeft(startAt(byId(hs, startId)))((s, id) => advance(s, byId(hs, id)))
  def checkRelay(b: ErgoBox, st: State, what: String): Unit = {
    need(b.additionalRegisters.keySet == Set(R4, R5, R6, R7, R8), s"$what: registers are not exactly R4 to R8")
    val want = st.registers
    for (r <- Seq(R4, R5, R6, R7, R8))
      need(regHex(b, r) == ser(want(r)), s"$what: R${r.number} does not match the relay state rebuilt from the start header and the headers recorded after it")
  }
  def checkSingle(b: ErgoBox, isVault: Boolean, grow: Rows, paid: Rows): Unit = {
    val name = if (isVault) "Vault box" else "Pool box"
    need(b.additionalRegisters.keySet == Set(R4, R5, R6, R7), s"$name: registers are not exactly R4 to R7")
    val (r4, r5) = if (isVault) (grow, paid) else (paid, grow)
    need(regHex(b, R4) == ser(treeC(r4)), s"$name: R4 does not match the ${if (isVault) "locks" else "paid rows"} given")
    need(regHex(b, R5) == ser(treeC(r5)), s"$name: R5 does not match the ${if (isVault) "paid rows" else "returns"} given")
    need(regHex(b, R6) == ser(LongConstant(grow.size.toLong)), s"$name: R6 is not the number of ${if (isVault) "locks" else "returns"} given")
    capOf(b)
  }
  // Does the state proof show these box bytes under the box's id in the header's state tree?
  def stateLookup(hd: H, boxId: Array[Byte], proof: Array[Byte]): Option[Array[Byte]] = Try {
    implicit val hf: Blake2b256.type = Blake2b256
    val v = new BatchAVLVerifier[Digest32, Blake2b256.type](ADDigest @@ hd.parsed.stateRoot.digest.toArray, SerializedAdProof @@ proof, 32, None)
    v.performOneOperation(Lookup(ADKey @@ boxId)).get.map(x => x: Array[Byte])
  }.toOption.flatten

  // ---------- compiling with the whitelist ----------
  val FILES = Seq("vault_v0.es", "pool_v0.es", "pause_v0.es", "relay_y_v0.es", "relay_y_batch_v0.es", "relay_e_v0.es",
    "relay_e_batch_v0.es", "relay_e_mainnet_v0.es", "relay_read_v0.es")
  val RELAY_Y_FILES = Seq("relay_y_v0.es", "relay_y_batch_v0.es")
  val RELAY_E_FILES = Seq("relay_e_v0.es", "relay_e_batch_v0.es", "relay_e_mainnet_v0.es")
  val ID_NAMES = Seq("RELAY_NFT", "POOL_NFT", "VAULT_NFT", "PAUSE_NFT")
  val SIGNER_NAMES = Seq("SIGNER_1", "SIGNER_2", "SIGNER_3")
  val TEST_ONLY = Set("FLOOR", "DEPTH")
  val ALL_NAMES: Set[String] = (ID_NAMES ++ SIGNER_NAMES ++ Seq("MAX_PAUSE_BLOCKS", "FLOOR", "DEPTH")).toSet
  val PLACEHOLDER_KEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
  val ZERO_ID = "0" * 64
  val MAX_OF_CHAIN = Map("yolo" -> "20160L", "ergo" -> "5040L")
  def required(file: String): Seq[String] = file match {
    case "vault_v0.es" => Seq("RELAY_NFT", "POOL_NFT", "PAUSE_NFT")
    case "pool_v0.es" => Seq("RELAY_NFT", "VAULT_NFT", "PAUSE_NFT")
    case "pause_v0.es" => "MAX_PAUSE_BLOCKS" +: SIGNER_NAMES
    case "relay_read_v0.es" => Seq("RELAY_NFT")
    case _ => Seq()
  }
  def optional(file: String): Seq[String] = file match {
    case "vault_v0.es" | "pool_v0.es" => Seq("DEPTH")
    case f if RELAY_E_FILES.contains(f) => Seq("FLOOR")
    case _ => Seq()
  }

  // The reviewed contracts. Each value is the blake2b256 of the MARKER tree: the file compiled with markerFor(name) in
  // place of every id and key it defines, MAX_PAUSE_BLOCKS as keyed, FLOOR and DEPTH as the file has them. Generated
  // (pinHashOf) from the .es files as reviewed and fixed on 5 December 2026. A file whose marker tree hashes to
  // anything else is not compiled.
  val PINNED_SOURCE = "the .es files as reviewed and fixed on 5 December 2026"
  val PINNED: Map[(String, Option[String]), String] = Map(
    ("vault_v0.es", None) -> "f7727ad0fd5f4daca34dbae03afa1a286cbe7876bacd5bddc8b81cc2322cc4fc",
    ("pool_v0.es", None) -> "ef32d8470f2ddb0d2fb3c44b6d9e751af8daa4e28c8f6c28268eb101329bc289",
    ("pause_v0.es", Some("20160L")) -> "d5ce9270845f6afd5a07aa61468e1bb83a8562d895e56298d9e6a356944dac13",
    ("pause_v0.es", Some("5040L")) -> "013c5501f0100519ef06ab6d610c37e40aa8014af74cf921fb40d44144e0368e",
    ("relay_y_v0.es", None) -> "98f814536a70f32545dd2e6d563a6ad9a3588ff2f77b9959dbb2ef4934e77a6f",
    ("relay_y_batch_v0.es", None) -> "13744dc07771c2bece246065d05794436f77f3a59145bedc95a810d39c9eeffa",
    ("relay_e_v0.es", None) -> "7d787c3975d4ab1e640ad6e9ce64dbd53ddeafb83c00fae1edec86b813cd910c",
    ("relay_e_batch_v0.es", None) -> "c242b0a4179ca9cf08984893f0e6e66fe19aefc5cab045f50f33f13948632008",
    ("relay_e_mainnet_v0.es", None) -> "3680e93cc0edc4b42cecb2b1ee091c317da36e84677f783f07c708a560a21056",
    ("relay_read_v0.es", None) -> "95f47a8b391078a4cf79042c0c305156b6a4e170334745986611dcfe1964c5cb")

  // The one line that defines each name, split as (before the value)(the value)(after it).
  def linePattern(name: String): java.util.regex.Pattern = {
    val sp = "[ \\t]*"
    val body = name match {
      case n if ID_NAMES.contains(n) => "(" + sp + "val " + n + sp + "=" + sp + "fromBase16\\(\")([0-9a-fA-F]{64})(\"\\))"
      case n if SIGNER_NAMES.contains(n) => "(" + sp + "val " + n + sp + "=" + sp + "decodePoint\\(fromBase16\\(\")([0-9a-fA-F]{66})(\"\\)\\))"
      case "MAX_PAUSE_BLOCKS" => "(" + sp + "val MAX_PAUSE" + sp + "=" + sp + ")(MAX_PAUSE_BLOCKS)()(?=" + sp + "$)"
      case "FLOOR" => "(" + sp + "val FLOOR" + sp + "=" + sp + ")([0-9]+L)()(?=[ \\t]|$)"
      case "DEPTH" => "(" + sp + "val DEPTH" + sp + "=" + sp + ")([0-9]+)()(?=[ \\t]|$)"
      case n => throw BuildError(s"$n: not on the whitelist")
    }
    java.util.regex.Pattern.compile("(?m)^" + body)
  }
  def definitions(src: String, name: String): Int = {
    val m = java.util.regex.Pattern.compile("(?m)^[ \\t]*val " + (if (name == "MAX_PAUSE_BLOCKS") "MAX_PAUSE" else name) + "\\b").matcher(src)
    var n = 0; while (m.find()) n += 1; n
  }
  def normalize(name: String, v: String): String = {
    val t = v.trim
    name match {
      case n if ID_NAMES.contains(n) =>
        need(t.matches("[0-9a-fA-F]{64}"), s"$n: a token id is 64 hex characters")
        need(t.toLowerCase != ZERO_ID, s"$n: the all-zero placeholder is refused"); t.toLowerCase
      case n if SIGNER_NAMES.contains(n) =>
        need(t.matches("[0-9a-fA-F]{66}"), s"$n: a public key is 66 hex characters (compressed)")
        val k = t.toLowerCase
        need(k != PLACEHOLDER_KEY, s"$n: the placeholder key 0279be66...1798 is refused (its private key is 1)")
        need(k.startsWith("02") || k.startsWith("03"), s"$n: a compressed key starts with 02 or 03")
        need(Try(hex(GroupElementSerializer.toBytes(GroupElementSerializer.fromBytes(unhex(k)))) == k).getOrElse(false), s"$n: not a point on the curve")
        k
      case "MAX_PAUSE_BLOCKS" => need(t == "20160L" || t == "5040L", "MAX_PAUSE_BLOCKS: 20160L (YOLO) or 5040L (Ergo)"); t
      case "FLOOR" => need(t.matches("[0-9]{1,18}L?"), "FLOOR: a whole number of nanoERG"); t.stripSuffix("L").toLong + "L"
      case "DEPTH" => need(t.matches("[0-9]{1,7}") && t.toInt >= 1, "DEPTH: a whole number from 1"); t.toInt.toString
      case n => throw BuildError(s"$n: not on the whitelist")
    }
  }
  case class Change(name: String, from: String, to: String, line: Int) {
    def changed: Boolean = from.toLowerCase != to.toLowerCase
    def testOnly: Boolean = TEST_ONLY(name) && changed
  }
  case class Compiled(file: String, src: String, tree: ErgoTree, changes: Seq[Change], asIs: Option[ErgoTree], notes: Seq[String], pinHash: String) {
    def testOnly: Boolean = changes.exists(_.testOnly)
    def hash: String = hex(Blake2b256(tree.bytes))
    def constant(name: String): String = { val m = linePattern(name).matcher(src); need(m.find(), s"$name: not in $file"); m.group(2) }
  }
  def substitute(src: String, subs: Seq[(String, String)]): (String, Seq[Change]) =
    subs.foldLeft((src, Seq[Change]())) { case ((s, acc), (name, value)) =>
      need(definitions(s, name) == 1, s"$name: its definition is not found exactly once")
      val m = linePattern(name).matcher(s)
      var found = 0; var start = 0; var end = 0; var pre = ""; var old = ""; var post = ""
      while (m.find()) { found += 1; start = m.start; end = m.end; pre = m.group(1); old = m.group(2); post = m.group(3) }
      need(found == 1, s"$name: the line that defines it is not found exactly once in the form expected")
      (s.substring(0, start) + pre + value + post + s.substring(end), acc :+ Change(name, old, value, s.substring(0, start).count(_ == '\n') + 1))
    }
  def indexesOf(hay: Array[Byte], needle: Array[Byte]): Seq[Int] =
    (0 to hay.length - needle.length).filter(i => java.util.Arrays.equals(hay.slice(i, i + needle.length), needle))
  def markerKey(i: Int): String = hex(G.groupGenerator.exp(CBigInt(java.math.BigInteger.valueOf(1000L + i))).getEncoded.toArray)
  // The fixed marker that stands for an id or a key in a marker tree.
  def markerFor(name: String): String =
    if (ID_NAMES.contains(name)) hex(Blake2b256(("peg build marker " + name).getBytes)) else markerKey(SIGNER_NAMES.indexOf(name))
  // A compile is a pure function of the source, so each source is compiled once.
  private val compiled = scala.collection.mutable.Map[String, ErgoTree]()
  def compileSrc(src: String): ErgoTree = compiled.synchronized { compiled.getOrElseUpdate(src, compile(src)) }
  // The marker source: every id and key the file defines replaced by its marker, MAX_PAUSE_BLOCKS as given, FLOOR and
  // DEPTH as the file has them.
  def pinSource(src0: String, file: String, maxPause: Option[String]): String =
    substitute(src0, required(file).map(n => n -> (if (n == "MAX_PAUSE_BLOCKS") maxPause.getOrElse(throw BuildError(s"$file: MAX_PAUSE_BLOCKS is needed")) else markerFor(n))))._1
  // Used to generate PINNED: the marker tree's hash for a file in dir, with no pin check.
  def pinHashOf(dir: String, file: String, maxPause: Option[String]): String =
    hex(Blake2b256(compileSrc(pinSource(Source.fromFile(dir + "/" + file).mkString, file, maxPause)).bytes))
  // Does this tree equal the pinned compile of file with these ids and keys? Put each marker back where its real value
  // stands (each real value must stand exactly once) and compare the result's hash with the pin.
  def pinnedWith(treeBytes: Array[Byte], file: String, maxPause: Option[String], vals: Seq[(String, String)]): Boolean = {
    val b = treeBytes.clone()
    vals.map(_._1).toSet == required(file).filterNot(_ == "MAX_PAUSE_BLOCKS").toSet && vals.forall { case (n, real) =>
      val r = unhex(real); val at = indexesOf(b, r)
      at.size == 1 && { System.arraycopy(unhex(markerFor(n)), 0, b, at.head, r.length); true }
    } && PINNED.get((file, maxPause)).contains(hex(Blake2b256(b)))
  }
  // The two proofs that a compiled tree is the file's with only the whitelisted constants changed: the source differs
  // from the file only on the substituted lines, and the tree, with the markers patched to the real values, is the
  // marker tree byte for byte.
  def compileProof(file: String, src0: String, src: String, changedLines: Set[Int], treeBytes: Array[Byte],
                   markerBytes: Array[Byte], markers: Seq[(String, String, String)]): Unit = {
    val a = src0.split("\n", -1); val b = src.split("\n", -1)
    need(a.length == b.length && a.indices.filter(i => a(i) != b(i)).toSet.subsetOf(changedLines),
      s"$file: the source differs from the file outside the substituted lines")
    val patched = markerBytes.clone()
    markers.foreach { case (n, mk, real) =>
      val at = indexesOf(patched, unhex(mk)); need(at.size == 1, s"$file: the marker for $n is not found exactly once in the tree")
      System.arraycopy(unhex(real), 0, patched, at.head, unhex(real).length)
    }
    need(java.util.Arrays.equals(patched, treeBytes), s"$file: the tree differs from the file's in more than the ids and keys")
  }

  def compileFile(dir: String, file: String, given: Map[String, String]): Compiled = {
    need(FILES.contains(file), s"$file: not one of the nine contract files")
    val req = required(file); val opt = optional(file)
    val refused = given.keySet -- req -- opt
    need(refused.isEmpty, s"$file: refused, not on the whitelist for this file: ${refused.toSeq.sorted.mkString(", ")}")
    val missing = req.filterNot(given.contains)
    need(missing.isEmpty, s"$file: missing ${missing.mkString(", ")}")
    val vals = (req ++ opt).filter(given.contains).map(n => n -> normalize(n, given(n)))
    val ids = vals.filter(v => ID_NAMES.contains(v._1)).map(_._2)
    need(ids.distinct.size == ids.size, s"$file: the token ids must all be different")
    val keys = vals.filter(v => SIGNER_NAMES.contains(v._1)).map(_._2)
    need(keys.distinct.size == keys.size, s"$file: the three signer keys must all be different")
    val src0 = Try(Source.fromFile(dir + "/" + file).mkString).getOrElse(throw BuildError(s"$file: cannot read it in $dir"))
    // The pin: the marker tree, with any test-only FLOOR or DEPTH put back to the file's, must be the reviewed one.
    val maxPause = if (file == "pause_v0.es") vals.find(_._1 == "MAX_PAUSE_BLOCKS").map(_._2) else None
    val pinSrc = pinSource(src0, file, maxPause)
    val pinTree = Try(compileSrc(pinSrc)).getOrElse(throw BuildError(s"$file: the marker source does not compile"))
    val pinHash = hex(Blake2b256(pinTree.bytes))
    need(PINNED.get((file, maxPause)).contains(pinHash),
      s"$file: not the reviewed contract: its marker tree hashes to $pinHash, not to the pin ${PINNED.get((file, maxPause)).getOrElse("(none)")} (pinned from $PINNED_SOURCE)")
    val (src, changes) = substitute(src0, vals)
    val tree = Try(compileSrc(src)).getOrElse(throw BuildError(s"$file: does not compile with these values"))
    // The tree differs from the file's only in the ids and keys: compile once more with distinct marker values in their
    // place (the zero ids of the file share one constant, so the file's own tree has another shape), put the real
    // values into that tree's bytes where the markers are, and require the result to be the tree above, byte for byte.
    val markers = vals.collect { case (n, v) if ID_NAMES.contains(n) || SIGNER_NAMES.contains(n) => (n, markerFor(n), v) }
    val markerTree = compileSrc(substitute(src0, vals.map { case (n, v) => n -> markers.find(_._1 == n).map(_._2).getOrElse(v) })._1)
    compileProof(file, src0, src, changes.map(_.line - 1).toSet, tree.bytes, markerTree.bytes, markers)
    // The file as it stands (for pause_v0.es, which does not compile without it, with only MAX_PAUSE_BLOCKS given).
    val asIs = Try(compileSrc(if (file == "pause_v0.es") substitute(src0, vals.filter(_._1 == "MAX_PAUSE_BLOCKS"))._1 else src0)).toOption
    var notes = Seq[String]()
    if (!changes.exists(_.changed)) {
      need(asIs.exists(t => java.util.Arrays.equals(t.bytes, tree.bytes)), s"$file: nothing was changed, yet the tree is not the file's")
      notes :+= "nothing changed: the tree is the file's as it stands"
    }
    if (file == "relay_read_v0.es") notes :+= "SOURCE_HASH is not on the whitelist and stays the all-zero placeholder"
    // Placeholders the whitelist leaves in place.
    if (java.util.regex.Pattern.compile("(?m)^[ \\t]*val MIN_DIFF[ \\t]*=[ \\t]*bigInt\\(\"0\"\\)").matcher(src0).find())
      notes :+= "MIN_DIFF is 0: the burial and reward floors are off"
    val rw = java.util.regex.Pattern.compile("(?m)^[ \\t]*val REWARD[ \\t]*=[ \\t]*([0-9]+L)").matcher(src0)
    if (rw.find()) notes :+= s"REWARD is ${rw.group(1)}, the file's value as it stands (not on the whitelist)"
    Compiled(file, src, tree, changes, asIs, notes, pinHash)
  }
  def compileReport(c: Compiled): String = {
    val sb = new StringBuilder
    sb ++= s"== ${c.file} ==\n"
    if (c.testOnly) sb ++= s"   CHANGED TREE, TEST ONLY: ${c.changes.filter(_.testOnly).map(x => x.name).mkString(", ")} differ from the file\n"
    sb ++= "constants changed from the file as it stands:" + (if (c.changes.isEmpty) " none\n" else "\n")
    c.changes.foreach { x => sb ++= s"   ${x.name} (line ${x.line}): ${x.from} -> ${x.to}${if (!x.changed) "  (same as the file)" else if (x.testOnly) "  [changed tree, test only]" else ""}\n" }
    sb ++= "the source differs from the file only on those lines: yes\n"
    if (c.changes.exists(x => ID_NAMES.contains(x.name) || SIGNER_NAMES.contains(x.name)))
      sb ++= "the tree differs from the file's (compiled with distinct markers in place of the ids and keys) only in the ids and keys: yes\n"
    sb ++= s"marker tree (every id and key a fixed marker; FLOOR and DEPTH as the file has them): blake2b256 ${c.pinHash}, the pin of $PINNED_SOURCE: yes\n"
    c.notes.foreach(n => sb ++= s"note: $n\n")
    c.asIs.foreach(t => sb ++= s"file as it stands${if (c.file == "pause_v0.es") " (MAX_PAUSE_BLOCKS given, placeholder keys)" else ""}: ${t.bytes.length} bytes, blake2b256 ${hex(Blake2b256(t.bytes))}\n")
    sb ++= s"tree bytes: ${c.tree.bytes.length}\nblake2b256: ${c.hash}\nhex: ${hex(c.tree.bytes)}\n"
    sb.toString
  }

  // ---------- recognising the boxes' scripts against the pins ----------
  // A relay box's script: one of the five relay files as it stands (they define no id or key, so the marker tree is
  // the tree).
  def relayFileOf(t: ErgoTree): Option[String] = (RELAY_Y_FILES ++ RELAY_E_FILES).find(f => PINNED.get((f, None)).contains(hex(Blake2b256(t.bytes))))
  def chainOfRelayFile(f: String): String = if (RELAY_Y_FILES.contains(f)) "yolo" else "ergo"
  // The public keys in a tree, in the order of its constants.
  def keysIn(v: Any): Seq[String] = v match {
    case g: sigma.GroupElement => Seq(hex(g.getEncoded.toArray))
    case p: CSigmaProp => sbKeys(p.wrappedValue)
    case c: Coll[_] if c.length == 33 && c.toArray.forall(_.isInstanceOf[Byte]) =>   // decodePoint(fromBase16("...")) keeps the bytes
      val k = c.toArray.map(_.asInstanceOf[Byte])
      if (Try(GroupElementSerializer.fromBytes(k)).isSuccess) Seq(hex(k)) else Seq()
    case c: Coll[_] => c.toArray.toSeq.flatMap(keysIn)
    case (a, b) => keysIn(a) ++ keysIn(b)
    case _ => Seq()
  }
  def sbKeys(sb: SigmaBoolean): Seq[String] = sb match {
    case ProveDlog(p) => Seq(hex(GroupElementSerializer.toBytes(p)))
    case c: SigmaConjecture => c.children.flatMap(sbKeys)
    case _ => Seq()
  }
  def treeKeys(t: ErgoTree): Seq[String] = Try {
    val seg = ErgoTree.withSegregation(ErgoTree.headerWithVersion(ErgoTree.ZeroHeader, 3), t.toProposition(t.isConstantSegregation))
    seg.constants.flatMap(c => keysIn(c.value)).distinct
  }.getOrElse(Seq())
  // A pause box's script: the pinned pause_v0.es with three keys; the chain is the one whose MAX_PAUSE_BLOCKS it has.
  case class PauseScript(chain: String, maxPause: String, keys: Seq[String])
  def pauseOf(t: ErgoTree): Option[PauseScript] = {
    val ks = treeKeys(t)
    if (ks.size != 3) None
    else (for { perm <- ks.permutations.toSeq; (ch, mx) <- MAX_OF_CHAIN.toSeq.sortBy(_._1)
                if pinnedWith(t.bytes, "pause_v0.es", Some(mx), SIGNER_NAMES.zip(perm)) } yield PauseScript(ch, mx, perm)).headOption
  }
  def chainOfPause(b: ErgoBox, what: String): String =
    pauseOf(b.ergoTree).map(_.chain).getOrElse(throw BuildError(s"$what: its script is not the pinned pause_v0.es (with three keys) of either chain"))
  def chainOfRelay(b: ErgoBox, what: String): (String, String) = {
    val f = relayFileOf(b.ergoTree).getOrElse(throw BuildError(s"$what: its script is none of the five relay files as pinned"))
    (f, chainOfRelayFile(f))
  }
  // TEST ONLY: a Relay E started with FLOOR (start-relay), told to the builder as relayFloor with dir. Never assumed.
  case class TestFloor(dir: String, floor: String)
  def testFloorNote(floor: Long): String = s"CHANGED TREE, TEST ONLY: Relay E FLOOR $floor in place of the file's"
  // A relay box's script: test None, the file as it stands (chainOfRelay); test Some, the Relay E file compiled with
  // the test floor, as compileFile proves it (pinned, only FLOOR changed).
  case class RelayScript(file: String, chain: String, test: Option[Compiled]) {
    def notes: Seq[String] = test.toSeq.map(c => testFloorNote(relayFloor(c)))
  }
  def relayScriptOf(b: ErgoBox, what: String, tf: Option[TestFloor]): RelayScript = tf match {
    case None => val (f, c) = chainOfRelay(b, what); RelayScript(f, c, None)
    case Some(TestFloor(dir, asked)) =>
      val floor = normalize("FLOOR", asked)
      relayFileOf(b.ergoTree).foreach(f => throw BuildError(s"$what: relayFloor $floor given, but its script is $f as it stands" +
        (if (RELAY_Y_FILES.contains(f)) ", a Relay Y file, which takes no test floor" else ", with the file's floor") + "; relayFloor is refused"))
      val c = RELAY_E_FILES.map(f => compileFile(dir, f, Map("FLOOR" -> floor))).find(c => java.util.Arrays.equals(c.tree.bytes, b.ergoTree.bytes))
        .getOrElse(throw BuildError(s"$what: relayFloor $floor given, but its script is none of ${RELAY_E_FILES.mkString(", ")} compiled with FLOOR $floor"))
      need(c.testOnly && relayFloor(c) == floor.stripSuffix("L").toLong, s"$what: ${c.file} with FLOOR $floor is not a changed tree")
      RelayScript(c.file, chainOfRelayFile(c.file), Some(c))
  }
  // The same chain's relay and pause box, and the partner id, that a Vault or Pool script must name.
  case class Peers(relay: ErgoBox, pause: ErgoBox, partner: String)
  def checkPeers(isVault: Boolean, self: ErgoBox, p: Peers, tf: Option[TestFloor] = None): Seq[String] = {
    val chain = if (isVault) "yolo" else "ergo"; val name = if (isVault) "Vault" else "Pool"
    val file = if (isVault) "vault_v0.es" else "pool_v0.es"; val partnerName = if (isVault) "POOL_NFT" else "VAULT_NFT"
    val rs = relayScriptOf(p.relay, "relay", tf); val (rf, rc) = (rs.file, rs.chain)
    need(rc == chain, s"relay: its script is $rf, a relay that lives on $rc; the $name reads a relay on $chain")
    val pc = chainOfPause(p.pause, "pause")
    need(pc == chain, s"pause: its script is the $pc pause box's (MAX_PAUSE_BLOCKS ${MAX_OF_CHAIN(pc)}); the $name reads the $chain one")
    val relayId = nftOf(p.relay, "relay"); val pauseId = nftOf(p.pause, "pause"); val partner = normalize(partnerName, p.partner)
    need(pinnedWith(self.ergoTree.bytes, file, None, Seq("RELAY_NFT" -> relayId, partnerName -> partner, "PAUSE_NFT" -> pauseId)),
      s"$name box: its script is not $file compiled with RELAY_NFT = the relay box's NFT ($relayId), PAUSE_NFT = the pause box's NFT ($pauseId) and $partnerName = $partner")
    Seq(s"$name script checked: $file with RELAY_NFT $relayId (relay under $rf), PAUSE_NFT $pauseId (pause of $pc), $partnerName $partner") ++ rs.notes
  }

  // ---------- specs, the self-check and the verdict ----------
  case class Opts(expectRefuse: Boolean = false, span: Int = 20, costLimit: Option[Long] = None, depth: Option[Int] = None, minDiff: Option[BigInt] = None,
                  confirmLocked: Option[Long] = None, relayFloor: Option[TestFloor] = None)
  case class In(box: ErgoBox, vars: Vars, label: String)
  case class Spec(action: String, chain: String, ins: Seq[In], data: Seq[ErgoBox], outs: Seq[ErgoBoxCandidate], height: Int,
                  opts: Opts, want: String = "true", mint: Option[String] = None, notes: Seq[String] = Nil, locked: Long = 0L) {
    def costLimit: Long = opts.costLimit.getOrElse(COST_LIMIT(chain))
    def freshness: Int = ins.headOption.map(i => FRESHNESS.getOrElse(i.label, 0)).getOrElse(0)
  }
  // The transaction as the self-check completes it: the spec's inputs and a funding box; its outputs, a fee and change.
  case class Done(ins: IndexedSeq[ErgoBox], exts: IndexedSeq[ContextExtension], outs: IndexedSeq[ErgoBoxCandidate],
                  tx: UnsignedErgoLikeTransaction, fundValue: Long, fundTokens: Seq[(String, Long)])
  case class Verdict(label: String, r: Result, ok: Boolean, detail: String) {
    // Stopped by the cost limit: that says nothing about whether the action is allowed.
    def costOnly: Boolean = r.why.startsWith("error: CostLimitException")
    // Refused outright: false, or an error other than the cost limit. A reduction to a signature requirement is not a
    // refusal: a signer can meet it.
    def refusedOutright: Boolean = !costOnly && (r.prop == TrivialProp.FalseProp || r.why.startsWith("error"))
  }
  case class Built(spec: Spec, verdicts: Seq[Verdict], checks: Seq[(String, Boolean)], through: Option[Int], done: Done, txBytes: Int,
                   nextOk: Boolean = true, refuseLapse: Option[(Int, String)] = None, txCost: Long = 0L) {
    def accepted: Boolean = verdicts.forall(_.ok)
    def checksOk: Boolean = checks.forall(_._2)
    def printable: Boolean = checksOk && (if (spec.opts.expectRefuse) verdicts.nonEmpty && verdicts.forall(_.refusedOutright) && refuseLapse.isEmpty else accepted && nextOk)
    def cost: Long = verdicts.map(v => math.max(0L, v.r.cost)).sum
    def whyNot: String =
      if (!checksOk) "check failed: " + checks.filterNot(_._2).map(_._1).mkString("; ")
      else if (spec.opts.expectRefuse && verdicts.isEmpty) "expect=refuse, but there is no contract input to refuse it"
      else if (spec.opts.expectRefuse && !verdicts.forall(_.refusedOutright)) "expect=refuse, but the interpreter does not refuse it outright: " +
        verdicts.filterNot(_.refusedOutright).map(v => s"${v.label}: ${v.detail}" +
          (if (v.costOnly) s" (stopped only by the cost limit ${spec.costLimit}: cost is the reason, not the action)" else "")).mkString("; ")
      else if (spec.opts.expectRefuse) refuseLapse.map { case (h, d) =>
        s"expect=refuse, but at HEIGHT $h, within the spent box's freshness span (height + ${spec.freshness}), it is not refused outright: $d" }.getOrElse("")
      else if (!accepted) "the interpreter refuses it: " + verdicts.filterNot(_.ok).map(v => s"${v.label}: ${v.detail}" +
        (if (v.costOnly) s" (the reason is cost: the limit is ${spec.costLimit})" else "")).mkString("; ") +
        (if (spec.notes.nonEmpty) " (notes: " + spec.notes.mkString("; ") + ")" else "")
      else s"accepted at HEIGHT ${spec.height} but not at ${spec.height + 1}, where the node's mempool evaluates it"
    def summary: String =
      (if (verdicts.isEmpty) "no contract input" else verdicts.map(v => s"${v.label}: ${v.detail}").mkString("; ")) +
        (if (spec.notes.nonEmpty) " | " + spec.notes.mkString("; ") else "")
  }

  def complete(spec: Spec): Done = {
    val cIn = spec.ins.map(_.box)
    val vIn = cIn.map(_.value).sum; val vOut = spec.outs.map(_.value).sum
    val tIn = sums(cIn.flatMap(b => toks(b.additionalTokens))); val tOut = sums(spec.outs.flatMap(o => toks(o.additionalTokens)))
    val fundTokens = tOut.toSeq.map { case (id, n) => (id, n - tIn.getOrElse(id, 0L)) }.filter(t => t._2 > 0 && !spec.mint.contains(t._1)).sortBy(_._1)
    val fundValue = vOut - vIn
    val fund = new ErgoBox(math.max(0L, fundValue) + FEE + COIN, FUND_TREE, mkToks(fundTokens), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](),
      scorex.util.bytesToId(Blake2b256(("self-check funding " + spec.action).getBytes)), 0.toShort, math.max(0, spec.height - 1))
    val surplus = tIn.toSeq.map { case (id, n) => (id, n - tOut.getOrElse(id, 0L)) }.filter(_._2 > 0).sortBy(_._1)
    val change = new ErgoBoxCandidate(vIn + fund.value - vOut - FEE, FUND_TREE, spec.height, mkToks(surplus), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]())
    val feeBox = new ErgoBoxCandidate(FEE, FEE_TREE, spec.height, mkToks(Seq()), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]())
    val ins = (cIn :+ fund).toIndexedSeq
    val exts = (spec.ins.map(i => ContextExtension(i.vars)) :+ ContextExtension.empty).toIndexedSeq
    val outs = (spec.outs :+ feeBox :+ change).toIndexedSeq
    val tx = new UnsignedErgoLikeTransaction(ins.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
      spec.data.map(d => DataInput(d.id)).toIndexedSeq, outs)
    Done(ins, exts, outs, tx, fundValue, fundTokens)
  }
  def context(d: Done, data: Seq[ErgoBox], i: Int, height: Int, costLimit: Long): ErgoLikeContext = {
    val pre = CPreHeader(4.toByte, coll(new Array[Byte](32)), 1700000000000L, 100000000L, height, G.groupGenerator, coll(new Array[Byte](3)))
    new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header](sigma.HeaderRType), pre, data.toIndexedSeq, d.ins, d.tx, i, d.exts(i),
      org.ergoplatform.validation.ValidationRules.currentSettings, costLimit, 0L, 3.toByte)
  }
  def reduceAt(d: Done, data: Seq[ErgoBox], i: Int, height: Int, costLimit: Long): Result = {
    val interp = new ErgoLikeInterpreter() { override type CTX = ErgoLikeContext }
    Try(interp.fullReduction(d.ins(i).ergoTree, context(d, data, i, height, costLimit))) match {
      case Success(r) => Result(r.value == TrivialProp.TrueProp, r.cost,
        if (r.value == TrivialProp.TrueProp) "true" else if (r.value == TrivialProp.FalseProp) "script is false" else "needs signatures", r.value)
      case Failure(e) =>
        val root = Iterator.iterate[Throwable](e)(_.getCause).takeWhile(_ != null).toList.last
        Result(false, -1, "error: " + root.getClass.getSimpleName + " " + Option(root.getMessage).getOrElse("").take(90))
    }
  }
  // A pause set must reduce to exactly two of three different keys: never plain true, never false.
  def twoOfThree(p: Any): Option[Seq[String]] = p match {
    case CTHRESHOLD(2, cs) if cs.size == 3 && cs.forall(_.isInstanceOf[ProveDlog]) =>
      val ks = cs.map(c => hex(GroupElementSerializer.toBytes(c.asInstanceOf[ProveDlog].value)))
      if (ks.distinct.size == 3) Some(ks) else None
    case _ => None
  }
  def verdictsAt(spec: Spec, d: Done, height: Int): Seq[Verdict] = spec.ins.indices.map { i =>
    val r = reduceAt(d, spec.data, i, height, spec.costLimit)
    spec.want match {
      case "2of3" => twoOfThree(r.prop) match {
        case Some(ks) => Verdict(spec.ins(i).label, r, true, s"reduces to 2 of the 3 keys ${ks.map(_.take(12) + "..").mkString(", ")} (cost ${r.cost})")
        case None => Verdict(spec.ins(i).label, r, false, s"does not reduce to 2 of 3 keys: ${r.why}")
      }
      case _ => Verdict(spec.ins(i).label, r, r.accepted, s"${if (r.accepted) "accepted" else "refused"}: ${r.why} (cost ${r.cost})")
    }
  }
  def txSize(d: Done, nContract: Int): Int = {
    val inputs = d.ins.indices.map { i =>
      new Input(d.ins(i).id, ProverResult(if (i < nContract) Array[Byte]() else new Array[Byte](56), d.exts(i))) }
    ErgoLikeTransaction.serializer.toBytes(new ErgoLikeTransaction(inputs, d.tx.dataInputs, d.outs)).length
  }
  // The transaction's cost as the node counts it, with the scripts' cost given.
  def txCostOf(chain: String, d: Done, nData: Int, scriptCost: Long): Long = {
    val p = COST_PARAMS(chain)
    val inT = d.ins.map(_.additionalTokens.length).sum; val inD = d.ins.flatMap(b => toks(b.additionalTokens).map(_._1)).distinct.size
    val outT = d.outs.map(_.additionalTokens.length).sum; val outD = d.outs.flatMap(o => toks(o.additionalTokens).map(_._1)).distinct.size
    10000L + d.ins.size * p.inputCost + nData * p.dataInputCost + d.outs.size * p.outputCost + (inT + inD + outT + outD) * p.tokenAccess +
      scriptCost + P2PK_VERIFY_COST
  }
  val SIGNER_NOTE = "for the signer: "
  val HEIGHT_NOTE = SIGNER_NOTE + "refuse if any funding box's creation height is above height "
  val REFUSE_NOTE = SIGNER_NOTE + "expect=refuse: send only to the node's transaction check, never to the send route"
  def signerNotes(s: Spec): Seq[String] =
    Seq(HEIGHT_NOTE + s"${s.height}, or height ${s.height} is above the tip plus one") ++ (if (s.opts.expectRefuse) Seq(REFUSE_NOTE) else Seq())

  // Build the spec's verdict: the part the builder controls, the completed transaction, the interpreter.
  def build(spec0: Spec, actionChecks: Seq[(String, Boolean)]): Built = {
    val spec = spec0.copy(notes = spec0.notes.filterNot(n => n.startsWith(HEIGHT_NOTE) || n == REFUSE_NOTE) ++ signerNotes(spec0))
    val tIn = sums(spec.ins.flatMap(i => toks(i.box.additionalTokens)))
    val tOut = sums(spec.outs.flatMap(o => toks(o.additionalTokens)))
    val carried = tIn.toSeq.sortBy(_._1).map { case (id, n) =>
      (s"token ${id.take(12)}..: $n in the contract inputs, ${tOut.getOrElse(id, 0L)} in the spec's outputs (never fewer)", tOut.getOrElse(id, 0L) >= n) }
    val positive = spec.outs.flatMap(o => toks(o.additionalTokens)).map { case (id, n) => (s"token ${id.take(12)}.. amount $n is above 0", n > 0) }
    val minted = spec.mint.toSeq.map(m => (s"the minted token ${m.take(12)}.. is the JSON's first input (inputs[0].boxId) and is not in a contract input",
      insJson(spec).startsWith("[{\"boxId\":" + q(m) + ",") && !tIn.contains(m)))
    val minValue = spec.outs.zipWithIndex.map { case (o, i) =>
      val sz = boxSize(o); (s"output $i holds at least $PER_BYTE per byte (${o.value} for $sz bytes)", o.value >= PER_BYTE * sz) }
    val heights = Seq(("every output's creationHeight is the height given", spec.outs.forall(_.creationHeight == spec.height)),
      ("no contract input was created above the height given (the node's monotonic-height rule)", spec.ins.forall(_.box.creationHeight <= spec.height)))
    val d = complete(spec)
    val changeIds = toks(d.outs.last.additionalTokens).map(_._1).toSet
    val noLeak = Seq(("no token of a contract input reaches the change", (changeIds intersect tIn.keySet).isEmpty))
    val inV = d.ins.map(_.value).sum; val outV = d.outs.map(_.value).sum
    val allIn = sums(d.ins.flatMap(b => toks(b.additionalTokens))); val allOut = sums(d.outs.flatMap(o => toks(o.additionalTokens)))
    val bookkeeping = Seq(("bookkeeping (true by construction, the change takes the rest): value in equals value out", inV == outV)) ++
      (allIn.keySet ++ allOut.keySet).toSeq.sorted.map { id =>
        val ok = allIn.getOrElse(id, 0L) == allOut.getOrElse(id, 0L) || (spec.mint.contains(id) && !allIn.contains(id))
        (s"bookkeeping: token ${id.take(12)}.. in ${allIn.getOrElse(id, 0L)}, out ${allOut.getOrElse(id, 0L)}", ok) }
    val gate = if (spec.locked > 0 || spec.opts.confirmLocked.isDefined) Seq((s"permanently locked ${spec.locked} " +
      (if (spec.chain == "ergo" && spec.locked > LOCK_GATE) s"(above $LOCK_GATE on Ergo): confirmLocked=${spec.locked} given" else "matches confirmLocked if given"),
      spec.opts.confirmLocked.forall(_ == spec.locked) && (spec.chain != "ergo" || spec.locked <= LOCK_GATE || spec.opts.confirmLocked.contains(spec.locked))))
      else Seq()
    val verdicts = verdictsAt(spec, d, spec.height)
    val nextOk = verdicts.isEmpty || verdictsAt(spec, d, spec.height + 1).forall(_.ok)
    val through = if (verdicts.nonEmpty && verdicts.forall(_.ok) && !spec.opts.expectRefuse)
      Some((1 to spec.opts.span).takeWhile(k => verdictsAt(spec, d, spec.height + k).forall(_.ok)).lastOption.getOrElse(0) + spec.height) else None
    // expect=refuse: refused outright at every HEIGHT the spec could reach a block in, height to height + freshness.
    val refuseLapse = if (spec.opts.expectRefuse && verdicts.nonEmpty && verdicts.forall(_.refusedOutright))
      (1 to spec.freshness).iterator.map(k => (spec.height + k, verdictsAt(spec, d, spec.height + k))).find(!_._2.forall(_.refusedOutright))
        .map { case (h, vs) => (h, vs.map(v => s"${v.label}: ${v.detail}").mkString("; ")) } else None
    val scriptCost = verdicts.map(v => math.max(0L, v.r.cost)).sum
    val txCost = txCostOf(spec.chain, d, spec.data.size, scriptCost)
    val costCheck = if (spec.opts.expectRefuse) Seq() else Seq((s"transaction cost $txCost (scripts $scriptCost, the node's per-transaction cost and one P2PK funding input ${txCost - scriptCost}) within the limit ${spec.costLimit}", txCost <= spec.costLimit))
    Built(spec, verdicts, actionChecks ++ carried ++ positive ++ minted ++ minValue ++ heights ++ noLeak ++ gate ++ costCheck ++ bookkeeping, through, d,
      txSize(d, spec.ins.size), nextOk, refuseLapse, txCost)
  }

  def report(b: Built): String = {
    val s = b.spec; val sb = new StringBuilder
    sb ++= s"== ${s.action} on ${s.chain}, HEIGHT ${s.height}${if (s.opts.expectRefuse) ", expect=refuse" else ""} ==\n"
    if (s.ins.isEmpty) sb ++= "interpreter: no contract input (a start box); its start checks are below\n"
    b.verdicts.foreach(v => sb ++= s"interpreter: ${v.label}: ${v.detail}\n")
    if (b.verdicts.nonEmpty && !s.opts.expectRefuse) sb ++= s"interpreter at HEIGHT ${s.height + 1}: ${if (b.nextOk) "accepted" else "NOT accepted"}\n"
    if (b.verdicts.nonEmpty && s.opts.expectRefuse) sb ++= s"refused outright at every HEIGHT from ${s.height} to ${s.height + s.freshness}: ${if (b.refuseLapse.isEmpty) "yes" else "NO"}\n"
    b.through.foreach(t => sb ++= s"still accepted at HEIGHT up to $t (checked to ${s.height + s.opts.span})\n")
    b.checks.foreach { case (n, ok) => sb ++= s"${if (ok) "ok  " else "FAIL"} $n\n" }
    s.notes.foreach(n => sb ++= s"note: $n\n")
    sb ++= s"permanently locked by this spec: ${s.locked}\n"
    sb ++= s"funding must bring: value ${b.done.fundValue}${if (b.done.fundValue < 0) " (negative: the change receives it)" else ""}" +
      s"${if (b.done.fundTokens.isEmpty) "" else ", tokens " + b.done.fundTokens.map(t => s"${t._1}:${t._2}").mkString(", ")}, plus the fee\n"
    sb ++= s"transaction about ${b.txBytes} bytes with one funding input, a fee and a change box; cost ${b.txCost} against the limit ${s.costLimit}\n"
    sb ++= (if (b.printable) (if (s.opts.expectRefuse) "PRINTED, marked refused by the interpreter\n" else "PRINTED\n") else s"NOT PRINTED: ${b.whyNot}\n")
    sb.toString
  }
  def varsJson(v: Vars): String = v.toSeq.sortBy(_._1).map { case (k, x) => q(k.toString) + ":" + q(ser(x)) }.mkString("{", ",", "}")
  def regsJson(r: scala.collection.Map[NonMandatoryRegisterId, _ <: EvaluatedValue[_ <: SType]]): String =
    r.toSeq.sortBy(_._1.number).map { case (k, v) => q("R" + k.number) + ":" + q(ser(v)) }.mkString("{", ",", "}")
  def tokJson(ts: Seq[(String, Long)]): String = ts.map(t => s"""{"tokenId":${q(t._1)},"amount":${t._2}}""").mkString("[", ",", "]")
  def outJson(c: ErgoBoxCandidate): String =
    s"""{"value":${c.value},"ergoTree":${q(hex(c.ergoTree.bytes))},"creationHeight":${c.creationHeight},"assets":${tokJson(toks(c.additionalTokens))},"additionalRegisters":${regsJson(c.additionalRegisters)}}"""
  def insJson(s: Spec): String = (s.mint.toSeq.map(id => s"""{"boxId":${q(id)},"extension":{}}""") ++
    s.ins.map(i => s"""{"boxId":${q(hex(i.box.id))},"extension":${varsJson(i.vars)}}""")).mkString("[", ",", "]")
  def json(b: Built): String = {
    val s = b.spec
    val interp = b.verdicts.map(v => s"""{"input":${q(v.label)},"ok":${v.ok},"cost":${v.r.cost},"result":${q(v.detail)}}""").mkString("[", ",", "]")
    s"""{"action":${q(s.action)},"chain":${q(s.chain)},"height":${s.height},"expect":${q(if (s.opts.expectRefuse) "refuse" else "accept")},""" +
      s""""interpreter":{"verdict":${q(if (s.ins.isEmpty) "no contract input" else if (b.accepted) "accepted" else "refused")},"inputs":$interp""" +
      s"""${b.through.map(t => s""","acceptedThroughHeight":$t""").getOrElse("")},"transactionCost":${b.txCost},"costLimit":${s.costLimit}},""" +
      s""""permanentlyLocked":${s.locked},""" +
      s""""contractInputs":${s.ins.size},${s.mint.map(m => s""""mintFirstInput":${q(m)},""").getOrElse("")}""" +
      s""""inputs":${insJson(s)},"dataInputs":${s.data.map(d => s"""{"boxId":${q(hex(d.id))}}""").mkString("[", ",", "]")},""" +
      s""""outputs":${s.outs.map(outJson).mkString("[", ",", "]")},""" +
      s""""funding":{"value":${b.done.fundValue},"tokens":${tokJson(b.done.fundTokens)},"note":"the signer adds inputs that bring this, then the fee and the change; a negative value goes to the change"},""" +
      s""""notes":${s.notes.map(q).mkString("[", ",", "]")}}"""
  }

  // ---------- start boxes ----------
  def startOf(c: ErgoBoxCandidate): Array[Byte] = boxBytes(toBox(c, "start", 0))
  // The pause start checks. The last item is the README's start rule (at least one coin), not something pause_v0.es
  // checks; with testValue it is the per-byte minimum instead (minValue), and every other item is the same.
  val TEST_VALUE_NOTE = "below the README's 1 coin: test only"
  def startCheckPauseFor(bytes: Array[Byte], script: ErgoTree, nft: String, minValue: Long, testValue: Boolean = false): Seq[(String, Boolean)] = {
    val b = ErgoBox.sigmaSerializer.fromBytes(bytes)
    Seq("start check: script is the published one" -> (hex(b.ergoTree.bytes) == hex(script.bytes)),
      "start check: tokens are exactly the pause NFT" -> (toks(b.additionalTokens) == Seq((nft, 1L))),
      "start check: pause is 0 (not paused, not switched off)" -> (regVal(b, R4).contains(0L)),
      "start check: no extra register" -> (b.additionalRegisters.size == 1),
      (if (testValue) s"start check: value is at least the per-byte minimum $minValue (testValue=yes; the README's start rule of one coin is not held)"
       else "start check: value is at least one coin") -> (b.value >= minValue))
  }
  // Every start box mints its own NFT in its creation transaction: the id is the first input's box id.
  def mintOf(nft: String, mintFrom: Option[String], what: String): String = {
    val m = mintFrom.getOrElse(throw BuildError(s"$what: mintFrom is required: the NFT is minted in the start transaction (there is no pre-minted path)"))
    need(m.trim.toLowerCase == nft, s"mintFrom must be the $what NFT id (a minted token's id is the first input's box id)")
    nft
  }
  def mintNote(nft: String): String = SIGNER_NOTE.dropRight(2) + s" (start): the NFT $nft is minted here, so the box with that id must be the first input; " +
    "confirm from the node that this token's emission amount is 1 (NFT) and that the id was never used before"
  def startSingle(c: Compiled, isVault: Boolean, tokens: Seq[(String, Long)], value: Long, height: Int, mint: String, extra: Seq[String], o: Opts): Built = {
    val empty = treeC(Vector())
    val regs: Regs = Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> empty, R5 -> empty, R6 -> LongConstant(0L), R7 -> LongArrayConstant(Array(0L, 0L)))
    val out = new ErgoBoxCandidate(value, c.tree, height, mkToks(tokens), regs)
    val checks = PegHarness.startCheckSingle(startOf(out), c.tree, tokens, PER_BYTE * boxSize(out)).map(x => ("start check: " + x._1, x._2))
    val notes = (if (c.testOnly) Seq("CHANGED TREE, TEST ONLY: " + c.changes.filter(_.testOnly).map(x => s"${x.name} ${x.from} -> ${x.to}").mkString(", ")) else Seq()) ++
      Seq("R7 starts as (0, 0): see the start-up cases at the end of PegHarness", mintNote(mint)) ++ extra
    build(Spec(if (isVault) "start-vault" else "start-pool", if (isVault) "yolo" else "ergo", Seq(), Seq(), Seq(out), height, o.copy(expectRefuse = false),
      mint = Some(mint), notes = notes, locked = if (isVault) 0L else value), checks)
  }
  def startVault(c: Compiled, vaultNft: String, value: Long, height: Int, mintFrom: Option[String]): Built = {
    need(c.file == "vault_v0.es", "start-vault needs vault_v0.es")
    val v = normalize("VAULT_NFT", vaultNft)
    need(!c.changes.exists(x => ID_NAMES.contains(x.name) && x.to == v), "vaultNft is one of the ids compiled into the Vault")
    startSingle(c, true, Seq((v, 1L)), value, height, mintOf(v, mintFrom, "Vault"), Seq(), Opts())
  }
  def startPool(c: Compiled, poolNft: String, wyolo: String, supply: Long, value: Long, height: Int, emission: Long, mintFrom: Option[String], o: Opts): Built = {
    need(c.file == "pool_v0.es", "start-pool needs pool_v0.es")
    val p = normalize("POOL_NFT", poolNft); val w = normalize("POOL_NFT", wyolo)
    need(p != w, "the Pool NFT and wYOLO must be different tokens"); need(supply > 0, "supply must be above 0")
    need(supply == emission, s"supply $supply is not wYOLO's whole emission $emission: no wYOLO may stay outside the Pool at start")
    need(!c.changes.exists(x => ID_NAMES.contains(x.name) && (x.to == p || x.to == w)), "poolNft or wyolo is one of the ids compiled into the Pool")
    startSingle(c, false, Seq((p, 1L), (w, supply)), value, height, mintOf(p, mintFrom, "Pool"),
      Seq(SIGNER_NOTE + s"confirm from the node that wYOLO $w's emission amount equals supply ($supply) and that the id was never used before"), o)
  }
  def startPause(c: Compiled, nft: String, value: Long, height: Int, chain: String, mintFrom: Option[String], o: Opts, testValue: Boolean = false): Built = {
    need(c.file == "pause_v0.es", "start-pause needs pause_v0.es")
    need(MAX_OF_CHAIN.contains(chain), "chain: yolo or ergo")
    val max = c.changes.find(_.name == "MAX_PAUSE_BLOCKS").map(_.to).getOrElse("")
    need(MAX_OF_CHAIN(chain) == max, s"the pause box for $chain needs MAX_PAUSE_BLOCKS ${MAX_OF_CHAIN(chain)}; this one is compiled with $max")
    val n = normalize("PAUSE_NFT", nft)
    val out = new ErgoBoxCandidate(value, c.tree, height, mkToks(Seq((n, 1L))), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> LongConstant(0L)))
    val minValue = if (testValue) PER_BYTE * boxSize(out) else COIN
    val testNote = if (testValue && value < COIN) Seq(s"start-pause value $value with testValue=yes: $TEST_VALUE_NOTE") else Seq()
    build(Spec("start-pause", chain, Seq(), Seq(), Seq(out), height, o.copy(expectRefuse = false), mint = Some(mintOf(n, mintFrom, "pause")),
      notes = Seq(mintNote(n)) ++ testNote, locked = value), startCheckPauseFor(startOf(out), c.tree, n, minValue, testValue))
  }
  def relayFloor(c: Compiled): Long = c.constant("FLOOR").stripSuffix("L").toLong
  def startRelay(c: Compiled, nft: String, h: H, value: Long, height: Int, mintFrom: Option[String], o: Opts): Built = {
    need(RELAY_Y_FILES.contains(c.file) || RELAY_E_FILES.contains(c.file), "start-relay needs one of the five relay files")
    val n = normalize("RELAY_NFT", nft)
    val out = new ErgoBoxCandidate(value, c.tree, height, mkToks(Seq((n, 1L))), startAt(h).registers)
    val floor = relayFloor(c); val isE = RELAY_E_FILES.contains(c.file)
    val checks = PegHarness.startCheckRelay(startOf(out), c.tree, unhex(n), h).filterNot(_._1 == "value is at least the floor")
      .map(x => ("start check: " + x._1, x._2)) :+
      (if (isE) (s"start check: value is more than the floor ($floor)", value > floor) else (s"start check: value is at least the floor ($floor)", value >= floor))
    val notes = (if (c.testOnly) Seq(s"CHANGED TREE, TEST ONLY: FLOOR $floor in place of the file's") else Seq()) :+
      s"start header ${hex(h.id)} at height ${h.height}; anyone can check the box against it" :+ mintNote(n)
    build(Spec("start-relay " + c.file.stripSuffix(".es"), if (isE) "ergo" else "yolo", Seq(), Seq(), Seq(out), height, o.copy(expectRefuse = false),
      mint = Some(mintOf(n, mintFrom, "relay")), notes = notes, locked = if (c.file == "relay_e_mainnet_v0.es") value else 0L), checks)
  }

  // ---------- pair-check: the six boxes of a deployment, each under its file with the ids the others carry ----------
  def pairCheck(dir: String, ids: Map[String, String], keys: Seq[String], boxes: Map[String, ErgoBox], relayYFile: String, relayEFile: String,
                relayEFloor: Option[String] = None): Seq[(String, Boolean)] = {
    need(RELAY_Y_FILES.contains(relayYFile), s"relayYFile: one of ${RELAY_Y_FILES.mkString(", ")}")
    need(RELAY_E_FILES.contains(relayEFile), s"relayEFile: one of ${RELAY_E_FILES.mkString(", ")}")
    need(keys.size == 3, "three signer keys")
    val id = Seq("vaultNft", "poolNft", "relayYNft", "relayENft", "pauseYNft", "pauseENft", "wyolo").map(k =>
      k -> normalize("RELAY_NFT", ids.getOrElse(k, throw BuildError(s"pair-check: $k is needed")))).toMap
    def box(k: String): ErgoBox = boxes.getOrElse(k, throw BuildError(s"pair-check: $k is needed"))
    // TEST ONLY: relayEFloor, the FLOOR the relayE box was started with. Refused for a box under a relay file as it stands.
    val eFloor = relayEFloor.map(f => normalize("FLOOR", f))
    eFloor.foreach(f => relayFileOf(box("relayE").ergoTree).foreach(rf =>
      throw BuildError(s"pair-check: relayEFloor $f given, but relayE's script is $rf as it stands; relayEFloor is refused")))
    val relayEArgs: Map[String, String] = eFloor.map(f => Map("FLOOR" -> f)).getOrElse(Map())
    val eNote = eFloor.map(f => " (" + testFloorNote(f.stripSuffix("L").toLong) + ")").getOrElse("")
    def nft(k: String): Option[String] = Try(box(k).additionalTokens(0)).toOption.map(t => hex(t._1.toArray))
    val sk = SIGNER_NAMES.zip(keys).toMap
    def treeIs(k: String, file: String, args: Map[String, String]): Boolean =
      Try(compileFile(dir, file, args)).toOption.exists(c => hex(c.tree.bytes) == hex(box(k).ergoTree.bytes))
    val want = Seq(
      ("vault", "vault_v0.es", Map("RELAY_NFT" -> id("relayYNft"), "POOL_NFT" -> id("poolNft"), "PAUSE_NFT" -> id("pauseYNft")), "vaultNft", "YOLO"),
      ("pauseY", "pause_v0.es", sk + ("MAX_PAUSE_BLOCKS" -> "20160L"), "pauseYNft", "YOLO"),
      ("relayY", relayYFile, Map[String, String](), "relayYNft", "YOLO"),
      ("pool", "pool_v0.es", Map("RELAY_NFT" -> id("relayENft"), "VAULT_NFT" -> id("vaultNft"), "PAUSE_NFT" -> id("pauseENft")), "poolNft", "Ergo"),
      ("pauseE", "pause_v0.es", sk + ("MAX_PAUSE_BLOCKS" -> "5040L"), "pauseENft", "Ergo"),
      ("relayE", relayEFile, relayEArgs, "relayENft", "Ergo"))
    want.flatMap { case (k, file, args, idKey, chain) =>
      Seq((s"$k ($chain): script is $file compiled with ${if (args.isEmpty) "no argument" else args.keys.toSeq.sorted.map(n =>
        if (n == "FLOOR") s"$n ${args(n)}" else s"$n ${args(n).take(12)}..").mkString(", ")}${if (k == "relayE") eNote else ""}", treeIs(k, file, args)),
        (s"$k ($chain): tokens(0) is ($idKey ${id(idKey).take(12)}.., 1)", Try(box(k).additionalTokens(0)).toOption.exists(t => hex(t._1.toArray) == id(idKey) && t._2 == 1L)))
    } ++ Seq(
      ("the Vault's POOL_NFT is the Pool box's NFT", nft("pool").exists(p => treeIs("vault", "vault_v0.es", Map("RELAY_NFT" -> id("relayYNft"), "POOL_NFT" -> p, "PAUSE_NFT" -> id("pauseYNft"))))),
      ("the Pool's VAULT_NFT is the Vault box's NFT", nft("vault").exists(v => treeIs("pool", "pool_v0.es", Map("RELAY_NFT" -> id("relayENft"), "VAULT_NFT" -> v, "PAUSE_NFT" -> id("pauseENft"))))),
      ("all six NFT ids are different", Seq("vaultNft", "poolNft", "relayYNft", "relayENft", "pauseYNft", "pauseENft").map(id).distinct.size == 6),
      (s"the Pool's tokens(1) is the stated wYOLO ${id("wyolo").take(12)}..", Try(box("pool").additionalTokens(1)).toOption.exists(t => hex(t._1.toArray) == id("wyolo"))))
  }
  def pairReport(cs: Seq[(String, Boolean)]): String =
    cs.map { case (n, ok) => s"${if (ok) "PASS" else "FAIL"} $n" }.mkString("", "\n", "\n") +
      (if (cs.forall(_._2)) "pair-check: all hold\n" else "pair-check: FAILED\n")

  // ---------- relay update ----------
  def collOfColls(xs: Seq[Array[Byte]]): EvaluatedValue[_ <: SType] =
    Constant[SType](Colls.fromArray(xs.map(x => Colls.fromArray(x)).toArray).asInstanceOf[SType#WrappedType], SCollection(SCollection(SByte)))
  def relayUpdate(self: ErgoBox, st: State, next: Seq[H], batch: Boolean, chain: String, height: Int, take: Long, add: Long, o: Opts): (Built, State) = {
    val rs = relayScriptOf(self, "relay box", o.relayFloor); val (rf, derived) = (rs.file, rs.chain)
    need(chain == derived, s"chain: $chain given, but the relay box is under $rf, which lives on $derived")
    checkRelay(self, st, "relay box")
    need(next.nonEmpty, "no header to submit"); need(batch || next.size == 1, "a single relay takes one header per transaction")
    need(take >= 0 && add >= 0, "take and add are not negative")
    val after = next.foldLeft(st)(advance)
    val parent = st.recs(hex(next.head.parentId))
    val all = prover(st.allEntries)
    val parentLookup = lookupProof(all, next.head.parentId)
    val vars: Vars = if (!batch) {
      val h = next.head; val rec = after.recs(hex(h.id))
      val chainInsert = insertProof(prover(parent.chain), h.id, long8(h.height.toLong)).get
      val allInsert = insertProof(all, h.id, rec.row).get
      Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> ByteArrayConstant(h.bytes), 3.toByte -> ByteArrayConstant(parentLookup),
        4.toByte -> AvlTreeConstant(tree(parent.chainDigest)), 5.toByte -> ByteArrayConstant(chainInsert),
        6.toByte -> ByteArrayConstant(allInsert), 7.toByte -> ByteArrayConstant(rec.cumWork.toByteArray))
    } else {
      val cp = prover(parent.chain)
      val proofs = scala.collection.mutable.ArrayBuffer[Array[Byte]](); val digests = scala.collection.mutable.ArrayBuffer[Array[Byte]]()
      next.foreach { h =>
        proofs += insertProof(cp, h.id, long8(h.height.toLong)).get; digests += cp.digest
        need(hex(cp.digest) == hex(after.recs(hex(h.id)).chainDigest), "batch: a chain digest differs from the rebuilt record")
      }
      next.foreach { h => all.performOneOperation(Insert(ADKey @@ h.id, ADValue @@ after.recs(hex(h.id)).row)).get }
      val allProof = all.generateProof()
      Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> collOfColls(next.map(_.bytes)), 3.toByte -> ByteArrayConstant(parentLookup),
        4.toByte -> AvlTreeConstant(tree(parent.chainDigest)), 5.toByte -> collOfColls(proofs.toSeq),
        6.toByte -> ByteArrayConstant(allProof), 7.toByte -> collOfColls(next.map(h => after.recs(hex(h.id)).cumWork.toByteArray)),
        8.toByte -> collOfColls(digests.toSeq))
    }
    need(hex(all.digest) == hex(after.allDigest), "the all-headers tree after the insert is not the rebuilt one")
    val out = new ErgoBoxCandidate(self.value - take + add, self.ergoTree, height, self.additionalTokens, after.registers)
    val moved = hex(after.tipId) != hex(st.tipId)
    val notes = Seq(s"${next.size} header(s), heights ${next.head.height} to ${next.last.height}; " +
      (if (moved) s"the tip moves to ${hex(after.tipId).take(16)}.. at ${after.tipHeight}" else s"the tip stays at ${st.tipHeight}") +
      s"; the relay then holds ${after.recs.size} headers") ++ (if (take > 0) Seq(s"the relayer takes $take out of the relay; it goes to the change") else Seq()) ++
      rs.notes ++ rs.test.map(relayFloor).toSeq.map(f => s"the floor the contract applies is the test floor $f: a reward is paid only while the box keeps at least $f" +
        (if (rf == "relay_e_mainnet_v0.es") s", and the successor must hold at least $f" else "") +
        (if (self.value - take + add < f) s"; this successor holds ${self.value - take + add}, below it" else ""))
    val checks = Seq(s"relay value changes by exactly add - take (${add - take})" -> (out.value == self.value - take + add),
      "relay tokens carried unchanged" -> (toks(out.additionalTokens) == toks(self.additionalTokens)))
    (build(Spec(s"relay-update ${if (batch) "batch" else "single"}", chain, Seq(In(self, vars, "relay")), Seq(), Seq(out), height, o, notes = notes,
      locked = if (rf == "relay_e_mainnet_v0.es") add else 0L), checks), after)
  }

  // ---------- lock (Vault, action 0) and return (Pool, action 0) ----------
  def lock(self: ErgoBox, locks: Rows, paid: Rows, amount: Long, recipientTree: ErgoTree, height: Int, o: Opts, peers: Peers): Built =
    addRecord(true, self, locks, paid, amount, recipientTree, height, o, peers)
  def returnTo(self: ErgoBox, returns: Rows, paid: Rows, amount: Long, recipientTree: ErgoTree, height: Int, o: Opts, peers: Peers): Built =
    addRecord(false, self, returns, paid, amount, recipientTree, height, o, peers)
  def addRecord(isVault: Boolean, self: ErgoBox, grow: Rows, paid: Rows, amount: Long, recipientTree: ErgoTree, height: Int, o: Opts, peers: Peers): Built = {
    val peerNotes = checkPeers(isVault, self, peers, o.relayFloor)
    checkSingle(self, isVault, grow, paid)
    val recipient: Array[Byte] = Blake2b256(recipientTree.bytes)
    need(amount > 0, "amount must be above 0")
    val k = key(grow.size.toLong); val row = recipient ++ long8(amount)
    val proof = insertProof(prover(grow), k, row).getOrElse(throw BuildError("the new record's key is already in the tree"))
    val newGrow = grow :+ ((k, row))
    val regs: Regs = Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> treeC(if (isVault) newGrow else paid), R5 -> treeC(if (isVault) paid else newGrow),
      R6 -> LongConstant(newGrow.size.toLong), R7 -> norm(self.additionalRegisters(R7)))
    val selfToks = toks(self.additionalTokens)
    val (out, checks) = if (isVault) {
      val o2 = new ErgoBoxCandidate(self.value + amount, self.ergoTree, height, self.additionalTokens, regs)
      (o2, Seq(s"Vault value rises by exactly the amount ($amount)" -> (o2.value - self.value == amount),
        "Vault tokens carried unchanged" -> (toks(o2.additionalTokens) == selfToks)))
    } else {
      need(selfToks.size == 2, "Pool box: not exactly two tokens")
      val o2 = new ErgoBoxCandidate(self.value, self.ergoTree, height, mkToks(Seq(selfToks(0), (selfToks(1)._1, selfToks(1)._2 + amount))), regs)
      (o2, Seq(s"Pool wYOLO rises by exactly the amount ($amount)" -> (toks(o2.additionalTokens)(1)._2 - selfToks(1)._2 == amount),
        "Pool NFT entry unchanged, no third token" -> (toks(o2.additionalTokens).head == selfToks.head && toks(o2.additionalTokens).size == 2),
        "Pool ERG unchanged" -> (o2.value == self.value)))
    }
    val vars: Vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(recipient), 2.toByte -> ByteArrayConstant(proof))
    val notes = Seq(s"${if (isVault) "lock" else "return"} number ${grow.size}: ${amount} to recipient hash ${hex(recipient)}, " +
      s"the blake2b256 of the recipient's script ${hex(recipientTree.bytes)} on ${if (isVault) "Ergo" else "YOLO"}; the record cannot be changed or refunded") ++ peerNotes
    build(Spec(if (isVault) "lock" else "return", if (isVault) "yolo" else "ergo", Seq(In(self, vars, if (isVault) "Vault" else "Pool")),
      Seq(), Seq(out), height, o, notes = notes), checks)
  }

  // ---------- release (Vault, action 1) and claim (Pool, any action but 0) ----------
  def claim(self: ErgoBox, paid: Rows, returns: Rows, relay: ErgoBox, rst: State, pause: ErgoBox, hd: H, src: Array[Byte],
            srcLocks: Rows, stateProof: Array[Byte], n: Long, payTree: ErgoTree, payValue: Long, height: Int, o: Opts): Built =
    payout(false, self, returns, paid, relay, rst, pause, hd, src, srcLocks, stateProof, n, payTree, payValue, height, o)
  def release(self: ErgoBox, locks: Rows, paid: Rows, relay: ErgoBox, rst: State, pause: ErgoBox, hd: H, src: Array[Byte],
              srcReturns: Rows, stateProof: Array[Byte], n: Long, payTree: ErgoTree, height: Int, o: Opts): Built =
    payout(true, self, locks, paid, relay, rst, pause, hd, src, srcReturns, stateProof, n, payTree, 0L, height, o)
  def payout(isVault: Boolean, self: ErgoBox, grow: Rows, paid: Rows, relay: ErgoBox, rst: State, pause: ErgoBox, hd: H,
             srcBytes: Array[Byte], srcRows: Rows, stateProof: Array[Byte], n: Long, payTree: ErgoTree, payValue: Long,
             height: Int, o: Opts): Built = {
    val other = if (isVault) "Pool" else "Vault"; var notes = Seq[String]()
    val side = if (isVault) "yolo" else "ergo"
    val rs = relayScriptOf(relay, "relay (data input 0)", o.relayFloor); val (rf, rc) = (rs.file, rs.chain)
    need(rc == side, s"relay (data input 0): its script is $rf, a relay that lives on $rc; the ${if (isVault) "Vault" else "Pool"} reads a relay on $side")
    val pc = chainOfPause(pause, "pause box (data input 1)")
    need(pc == side, s"pause box (data input 1): its script is the $pc pause box's (MAX_PAUSE_BLOCKS ${MAX_OF_CHAIN(pc)}); the ${if (isVault) "Vault" else "Pool"} reads the $side one")
    checkSingle(self, isVault, grow, paid)
    checkRelay(relay, rst, "relay (data input 0)")
    need(pause.additionalRegisters.keySet == Set(R4), "pause box (data input 1): registers are not exactly R4")
    need(hex(Blake2b256(hd.bytes)) == hex(hd.id), "header: bytes do not hash to its id")
    val rec = rst.recs.getOrElse(hex(hd.id), throw BuildError(s"header ${hex(hd.id)} is not recorded by the relay"))
    val best = rst.recs(hex(rst.tipId)).chain
    need(hex(prover(best).digest) == hex(rst.bestChainDigest), "the relay's best chain is not its tip's chain")
    if (!best.exists(e => hex(e._1) == hex(hd.id))) notes :+= "the header is not on the relay's best chain"
    // The other side's box, as it stood in the header's state.
    val srcBox = Try(ErgoBox.sigmaSerializer.fromBytes(srcBytes)).getOrElse(throw BuildError(s"src: not the bytes of a box"))
    // The box spent must be the pinned Vault or Pool with this deployment's ids, as checkPeers requires for a lock or a
    // return: RELAY_NFT the relay's NFT, PAUSE_NFT the pause box's, and the partner the proven source box's NFT.
    val name = if (isVault) "Vault" else "Pool"
    val file = if (isVault) "vault_v0.es" else "pool_v0.es"; val partnerName = if (isVault) "POOL_NFT" else "VAULT_NFT"
    val relayId = nftOf(relay, "relay (data input 0)"); val pauseId = nftOf(pause, "pause box (data input 1)"); val partner = nftOf(srcBox, "src")
    need(pinnedWith(self.ergoTree.bytes, file, None, Seq("RELAY_NFT" -> relayId, partnerName -> partner, "PAUSE_NFT" -> pauseId)),
      s"$name box: its script is not $file compiled with RELAY_NFT = the relay box's NFT ($relayId), PAUSE_NFT = the pause box's NFT ($pauseId) and $partnerName = the proven $other box's NFT ($partner)")
    notes :+= s"$name script checked: $file with RELAY_NFT $relayId (relay under $rf), PAUSE_NFT $pauseId (pause of $pc), $partnerName $partner (the proven $other box's)"
    val srcReg = if (isVault) R5 else R4
    need(regHex(srcBox, srcReg) == ser(treeC(srcRows)), s"src: the $other box's R${srcReg.number} does not match the records given for it")
    // A proof that does not show the source box is a refusal, also with expect=refuse: a refuse spec must be refused for
    // the reason it names, never because its proof is bad.
    need(stateLookup(hd, srcBox.id, stateProof).exists(v => hex(v) == hex(srcBytes)),
      s"the state proof does not show these $other box bytes (box ${hex(srcBox.id)}) in the state of header ${hex(hd.id)}")
    val k = key(n)
    val row = srcRows.find(e => hex(e._1) == hex(k)).map(_._2).getOrElse(throw BuildError(s"record $n is not in the $other box's records"))
    val amount = rowAmount(row)
    // The contract pays only a row the other side could have written: 40 bytes, amount from its minimum to half of LIMIT.
    val minOther = if (isVault) MIN_RETURN else MIN_LOCK
    if (row.length != 40 || amount < minOther || amount > LIMIT / 2)
      notes :+= s"record $n is outside the bounds the $other writes (40 bytes, amount $minOther to ${LIMIT / 2}): the contract refuses to pay it"
    // The registry key: the record's key and row together. Another row under the same number is another record.
    val pk = paidKey(k, row)
    val already = hasKey(paid, pk)
    // The contract pays the same number under another row by design; that happens only when the relay has proven two
    // histories of the other chain. A paid entry holds number n when its key is blake2b256(key(n) ++ its row).
    if (paid.exists(e => hex(e._1) == hex(paidKey(k, e._2)) && hex(e._2) != hex(row)))
      notes :+= s"record $n is already paid here under another row: the relay has proven two histories of the $other's chain " +
        s"(${if (isVault) "Ergo" else "YOLO"}); check for a deep reorganisation or a false state before sending"
    if (already) {
      need(o.expectRefuse, s"record $n is already paid here; pass expect=refuse to build the spec the node must refuse")
      notes :+= s"record $n is already in the paid registry: the spec carries its lookup proof there, and the contract's insert of it fails"
    }
    val insProof = if (already) lookupProof(prover(paid), pk) else insertProof(prover(paid), pk, row).get
    val newPaid = if (already) paid else paid :+ ((pk, row))
    need(hex(Blake2b256(payTree.bytes)) == hex(row.slice(0, 32)), s"payTree does not hash to the recipient in record $n")
    // The window cap, as the contract keeps it: a new window opens once WINDOW blocks have passed since the start. Its
    // start must be at most HEIGHT, no more than SLACK behind it, and not before the old start + WINDOW; the build height
    // meets all three at HEIGHT = height and for SLACK blocks after.
    val (cs, cu) = capOf(self); val window = if (isVault) VAULT_WINDOW else POOL_WINDOW
    val fresh = height.toLong >= cs + window
    val cs2 = if (fresh) height.toLong else cs; val cu2 = (if (fresh) 0L else cu) + amount
    notes :+= (if (fresh) s"a new cap window opens at $height (a start may not be before ${cs + window}, the old start + WINDOW)" else s"cap window from $cs continues") +
      s": ${cu2} of $LIMIT used after this payout"
    if (cu2 > LIMIT) notes :+= s"window cap: $cu2 is over the cap of $LIMIT"
    val until = pauseUntil(pause)
    if (height.toLong <= until) notes :+= s"the pause box's R4 is $until: payouts need HEIGHT above it"
    val minD = o.minDiff.getOrElse(BigInt(0)); val dep = o.depth.getOrElse(if (isVault) VAULT_DEPTH else POOL_DEPTH)
    val onTop = rst.tipWork - rec.cumWork; val needW = (if (hd.diff > minD) hd.diff else minD) * dep
    if (onTop < needW) notes :+= s"depth: the work on top of the header is $onTop; DEPTH $dep with MIN_DIFF $minD needs $needW"
    val regs: Regs = if (isVault)
      Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> treeC(grow), R5 -> treeC(newPaid), R6 -> LongConstant(grow.size.toLong), R7 -> LongArrayConstant(Array(cs2, cu2)))
    else Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> treeC(newPaid), R5 -> treeC(grow), R6 -> LongConstant(grow.size.toLong), R7 -> LongArrayConstant(Array(cs2, cu2)))
    val selfToks = toks(self.additionalTokens)
    val (out, pay, checks) = if (isVault) {
      need(self.value - amount > 0, "the Vault holds less than the amount")
      val o2 = new ErgoBoxCandidate(self.value - amount, self.ergoTree, height, self.additionalTokens, regs)
      val p = new ErgoBoxCandidate(amount, payTree, height, mkToks(Seq()), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]())
      (o2, p, Seq(s"Vault value falls by exactly the amount ($amount)" -> (self.value - o2.value == amount),
        "the payment holds exactly the amount and no token" -> (p.value == amount && p.additionalTokens.length == 0),
        "Vault tokens carried unchanged" -> (toks(o2.additionalTokens) == selfToks)))
    } else {
      need(selfToks.size == 2, "Pool box: not exactly two tokens")
      need(selfToks(1)._2 - amount > 0, "the Pool would be left with no wYOLO; the contract keeps at least one unit")
      need(payValue > 0, "payValue must be above 0")
      val o2 = new ErgoBoxCandidate(self.value, self.ergoTree, height, mkToks(Seq(selfToks(0), (selfToks(1)._1, selfToks(1)._2 - amount))), regs)
      val p = new ErgoBoxCandidate(payValue, payTree, height, mkToks(Seq((selfToks(1)._1, amount))), Map())
      (o2, p, Seq(s"Pool wYOLO falls by exactly the amount ($amount)" -> (selfToks(1)._2 - toks(o2.additionalTokens)(1)._2 == amount),
        "the payment's only token is wYOLO at exactly the amount" -> (toks(p.additionalTokens) == Seq((selfToks(1)._1, amount))),
        "Pool NFT entry unchanged, no third token" -> (toks(o2.additionalTokens).head == selfToks.head && toks(o2.additionalTokens).size == 2),
        "Pool ERG unchanged" -> (o2.value == self.value)))
    }
    val vars: Vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(1.toByte), 1.toByte -> ByteArrayConstant(hd.bytes),
      2.toByte -> ByteArrayConstant(lookupProof(prover(best), hd.id)), 3.toByte -> ByteArrayConstant(lookupProof(prover(rst.allEntries), hd.id)),
      4.toByte -> ByteArrayConstant(srcBytes), 5.toByte -> ByteArrayConstant(stateProof),
      6.toByte -> ByteArrayConstant(k), 7.toByte -> ByteArrayConstant(lookupProof(prover(srcRows), k)), 8.toByte -> ByteArrayConstant(insProof))
    notes = s"${if (isVault) "release of return" else "claim of lock"} $n: $amount to recipient hash ${hex(row.slice(0, 32))}, proven at header ${hex(hd.id).take(16)}.. (height ${hd.height})" +:
      notes :+ s"relay under $rf; pause box under the $pc pause_v0.es"
    notes = notes ++ rs.notes
    build(Spec(if (isVault) "release" else "claim", if (isVault) "yolo" else "ergo", Seq(In(self, vars, if (isVault) "Vault" else "Pool")),
      Seq(relay, pause), Seq(out, pay), height, o, notes = notes), checks)
  }

  // ---------- pause box: set (two of three keys) and refresh (no signature) ----------
  def pauseSet(self: ErgoBox, until: Long, chain: String, height: Int, add: Long, o: Opts): Built = pauseSpend(self, until, false, chain, height, add, o)
  def pauseRefresh(self: ErgoBox, chain: String, height: Int, o: Opts): Built = pauseSpend(self, pauseUntil(self), true, chain, height, 0L, o)
  def pauseSpend(self: ErgoBox, newUntil: Long, refresh: Boolean, chain: String, height: Int, add: Long, o: Opts): Built = {
    val derived = chainOfPause(self, "pause box")
    need(chain == derived, s"chain: $chain given, but the pause box's script has MAX_PAUSE_BLOCKS ${MAX_OF_CHAIN(derived)}, the $derived one")
    need(self.additionalRegisters.keySet == Set(R4), "pause box: registers are not exactly R4")
    need(add >= 0, "add is not negative")
    val until = pauseUntil(self)
    val out = new ErgoBoxCandidate(self.value + add, self.ergoTree, height, self.additionalTokens, Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> LongConstant(newUntil)))
    val checks = Seq("pause box value not reduced" -> (out.value >= self.value), "pause box tokens carried unchanged" -> (toks(out.additionalTokens) == toks(self.additionalTokens)),
      "only R4 on the successor" -> (out.additionalRegisters.keySet == Set(R4)))
    val notes = Seq(if (refresh) s"refresh: R4 stays $until; open only to a box created more than 525,600 blocks before HEIGHT (this one at ${self.creationHeight})"
                    else s"set R4 from $until to $newUntil: needs two of the three signer keys, which this builder does not hold; their verify cost is not counted in the cost")
    build(Spec(if (refresh) "pause-refresh" else "pause-set", chain, Seq(In(self, Map(), "pause")), Seq(), Seq(out), height, o,
      want = if (refresh) "true" else "2of3", notes = notes, locked = add), checks)
  }

  // ---------- command line ----------
  val COMMON = Set("expect", "span", "costLimit", "out")
  val KEYS: Map[String, Set[String]] = Map(
    "compile" -> (Set("dir", "file") ++ ALL_NAMES),
    "start-vault" -> Set("dir", "RELAY_NFT", "POOL_NFT", "PAUSE_NFT", "DEPTH", "vaultNft", "value", "height", "mintFrom", "out"),
    "start-pool" -> Set("dir", "RELAY_NFT", "VAULT_NFT", "PAUSE_NFT", "DEPTH", "poolNft", "wyolo", "supply", "emission", "value", "height", "mintFrom", "confirmLocked", "out"),
    "start-pause" -> Set("dir", "MAX_PAUSE_BLOCKS", "SIGNER_1", "SIGNER_2", "SIGNER_3", "chain", "pauseNft", "value", "height", "mintFrom", "confirmLocked", "testValue", "out"),
    "start-relay" -> Set("dir", "file", "FLOOR", "relayNft", "headers", "start", "value", "height", "mintFrom", "confirmLocked", "out"),
    "relay-update" -> (COMMON ++ Set("self", "chain", "kind", "headers", "start", "done", "next", "height", "take", "add", "confirmLocked", "dir", "relayFloor")),
    "lock" -> (COMMON ++ Set("self", "locks", "paid", "amount", "recipientTree", "recipient", "relay", "pause", "poolNft", "height")),
    "return" -> (COMMON ++ Set("self", "returns", "paid", "amount", "recipientTree", "recipient", "relay", "pause", "vaultNft", "height", "dir", "relayFloor")),
    "claim" -> (COMMON ++ Set("self", "paid", "returns", "relay", "relayHeaders", "relayStart", "relayDone", "pause", "header", "src",
      "srcLocks", "stateProof", "n", "payTree", "payValue", "height", "depth", "minDiff", "dir", "relayFloor")),
    "release" -> (COMMON ++ Set("self", "locks", "paid", "relay", "relayHeaders", "relayStart", "relayDone", "pause", "header", "src",
      "srcReturns", "stateProof", "n", "payTree", "height", "depth", "minDiff")),
    "pause-set" -> (COMMON ++ Set("self", "chain", "until", "height", "add", "confirmLocked")),
    "pause-refresh" -> (COMMON ++ Set("self", "chain", "height")),
    "pair-check" -> (Set("dir", "vaultNft", "poolNft", "relayYNft", "relayENft", "pauseYNft", "pauseENft", "wyolo") ++ SIGNER_NAMES ++
      Set("vault", "pauseY", "relayY", "relayYFile", "pool", "pauseE", "relayE", "relayEFile", "relayEFloor")))

  def parseArgs(xs: Seq[String]): Map[String, String] = {
    val kv = xs.zipWithIndex.map { case (x, n) => val i = x.indexOf('='); need(i > 0, s"argument ${n + 1} is not key=value"); x.substring(0, i) -> x.substring(i + 1) }
    need(kv.map(_._1).distinct.size == kv.size, "a key is given twice")
    kv.map { case (k, v) => k -> (if (v.startsWith("@")) Try(Source.fromFile(v.drop(1)).getLines().map(_.trim).filter(_.nonEmpty).mkString(","))
      .getOrElse(throw BuildError(s"$k: cannot read the file named")) else v) }.toMap
  }
  // The command's result: a compile or pair-check report, or a built spec. Shared by main and the self-test.
  def run(cmd: String, a: Map[String, String]): Either[String, Built] = {
    need(KEYS.contains(cmd), s"unknown command $cmd")
    val unknown = a.keySet -- KEYS(cmd); need(unknown.isEmpty, s"$cmd: unknown key(s) ${unknown.toSeq.sorted.mkString(", ")}")
    def s(k: String): String = a.getOrElse(k, throw BuildError(s"$cmd: $k is needed"))
    def l(k: String): Long = { need(s(k).matches("-?[0-9]{1,19}"), s"$k: not a whole number"); s(k).toLong }
    def lo(k: String, d: Long): Long = if (a.contains(k)) l(k) else d
    def height: Int = { val h = l("height"); need(h > 0 && h < Int.MaxValue, "height out of range"); h.toInt }
    def names: Map[String, String] = a.filterKeys(ALL_NAMES.contains).toMap
    def opts: Opts = {
      need(a.get("expect").forall(_ == "refuse"), "expect: only expect=refuse is known")
      Opts(a.get("expect").contains("refuse"), lo("span", 20L).toInt, a.get("costLimit").map(_ => l("costLimit")),
        a.get("depth").map(_ => l("depth").toInt), a.get("minDiff").map(m => { need(m.matches("[0-9]{1,80}"), "minDiff: a whole number"); BigInt(m) }),
        a.get("confirmLocked").map(_ => l("confirmLocked")))
    }
    def chain: String = { val c = s("chain"); need(c == "yolo" || c == "ergo", "chain: yolo or ergo"); c }
    // relay-update, return, claim: TEST ONLY relayFloor, always with dir; dir alone is refused (never silently ignored).
    def testFloor: Option[TestFloor] = (a.get("relayFloor"), a.get("dir")) match {
      case (None, None) => None
      case (Some(f), Some(d)) => Some(TestFloor(d, normalize("FLOOR", f)))
      case (Some(_), None) => throw BuildError(s"$cmd: relayFloor needs dir, the folder of the .es files")
      case (None, Some(_)) => throw BuildError(s"$cmd: dir is taken only with relayFloor (TEST ONLY)")
    }
    def relayState(hk: String, sk: String, dk: String): State = rebuildRelay(loadHeaders(list(s(hk))), s(sk), list(a.getOrElse(dk, "")))
    def recipientTree: ErgoTree = {
      val t = parseTree(s("recipientTree"), "recipientTree")
      a.get("recipient").foreach(r => need(hex(hexArg(r, "recipient")) == hex(Blake2b256(t.bytes)),
        s"recipient: $r is not the blake2b256 of recipientTree (${hex(Blake2b256(t.bytes))})"))
      t
    }
    cmd match {
      case "compile" => Left(compileReport(compileFile(s("dir"), s("file"), names)))
      case "start-vault" => Right(startVault(compileFile(s("dir"), "vault_v0.es", names), s("vaultNft"), l("value"), height, a.get("mintFrom")))
      case "start-pool" => Right(startPool(compileFile(s("dir"), "pool_v0.es", names), s("poolNft"), s("wyolo"), l("supply"), l("value"), height, l("emission"), a.get("mintFrom"), opts))
      case "start-pause" =>
        val testValue = a.get("testValue") match { case None => false; case Some("yes") => true; case _ => throw BuildError("testValue: only testValue=yes") }
        Right(startPause(compileFile(s("dir"), "pause_v0.es", names), s("pauseNft"), l("value"), height, chain, a.get("mintFrom"), opts, testValue))
      case "start-relay" => Right(startRelay(compileFile(s("dir"), s("file"), names), s("relayNft"), byId(loadHeaders(list(s("headers"))), s("start")), l("value"), height, a.get("mintFrom"), opts))
      case "relay-update" =>
        val hs = loadHeaders(list(s("headers")))
        val kind = s("kind"); need(kind == "single" || kind == "batch", "kind: single or batch")
        Right(relayUpdate(parseBox(s("self"), "self"), rebuildRelay(hs, s("start"), list(a.getOrElse("done", ""))), list(s("next")).map(byId(hs, _)),
          kind == "batch", chain, height, lo("take", 0L), lo("add", 0L), opts.copy(relayFloor = testFloor))._1)
      case "lock" => Right(lock(parseBox(s("self"), "self"), recordRows(a.getOrElse("locks", ""), "locks"), paidRows(a.getOrElse("paid", ""), "paid"),
        l("amount"), recipientTree, height, opts, Peers(parseBox(s("relay"), "relay"), parseBox(s("pause"), "pause"), s("poolNft"))))
      case "return" => Right(returnTo(parseBox(s("self"), "self"), recordRows(a.getOrElse("returns", ""), "returns"), paidRows(a.getOrElse("paid", ""), "paid"),
        l("amount"), recipientTree, height, opts.copy(relayFloor = testFloor), Peers(parseBox(s("relay"), "relay"), parseBox(s("pause"), "pause"), s("vaultNft"))))
      case "claim" | "release" =>
        val isVault = cmd == "release"
        val hs = loadHeaders(list(s("relayHeaders")))
        val rst = rebuildRelay(hs, s("relayStart"), list(a.getOrElse("relayDone", "")))
        val treeHex = hexArg(s("payTree"), "payTree")
        val payTree = Try(sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(treeHex)).getOrElse(throw BuildError("payTree: not an ErgoTree"))
        val self = parseBox(s("self"), "self"); val relay = parseBox(s("relay"), "relay"); val pause = parseBox(s("pause"), "pause")
        val src = hexArg(s("src"), "src"); val proof = hexArg(s("stateProof"), "stateProof")
        if (isVault) Right(release(self, recordRows(a.getOrElse("locks", ""), "locks"), paidRows(a.getOrElse("paid", ""), "paid"), relay, rst, pause,
          byId(hs, s("header")), src, recordRows(s("srcReturns"), "srcReturns"), proof, l("n"), payTree, height, opts))
        else Right(claim(self, paidRows(a.getOrElse("paid", ""), "paid"), recordRows(a.getOrElse("returns", ""), "returns"), relay, rst, pause,
          byId(hs, s("header")), src, recordRows(s("srcLocks"), "srcLocks"), proof, l("n"), payTree, lo("payValue", 1000000L), height, opts.copy(relayFloor = testFloor)))
      case "pause-set" => Right(pauseSet(parseBox(s("self"), "self"), l("until"), chain, height, lo("add", 0L), opts))
      case "pause-refresh" => Right(pauseRefresh(parseBox(s("self"), "self"), chain, height, opts))
      case "pair-check" =>
        val cs = pairCheck(s("dir"), Seq("vaultNft", "poolNft", "relayYNft", "relayENft", "pauseYNft", "pauseENft", "wyolo").map(k => k -> s(k)).toMap,
          SIGNER_NAMES.map(s), Seq("vault", "pauseY", "relayY", "pool", "pauseE", "relayE").map(k => k -> parseBox(s(k), k)).toMap, s("relayYFile"), s("relayEFile"),
          a.get("relayEFloor"))
        if (cs.forall(_._2)) Left(pairReport(cs)) else throw BuildError("pair-check failed:\n" + pairReport(cs))
    }
  }

  // The whole command line: exit code, standard output, standard error. main prints them; the self-test reads them.
  def runMain(args: Seq[String]): (Int, String, String) = VersionContext.withVersions(3, 3) {
    if (args.isEmpty || !KEYS.contains(args.head))
      (2, "", "usage: <command> key=value ...; commands: " + KEYS.keys.toSeq.sorted.mkString(", ") + " (see the notes at the top of PegBuild.scala)\n")
    else Try { val a = parseArgs(args.tail); (a, run(args.head, a)) } match {
      case Failure(BuildError(m)) => (1, "", "REFUSED: " + m + "\n")
      case Failure(e) => (1, "", "ERROR: " + e.getClass.getSimpleName + " " + Option(e.getMessage).getOrElse("") + "\n")
      case Success((_, Left(text))) => (0, text + "\n", "")
      case Success((a, Right(b))) =>
        val rep = report(b)
        if (!b.printable) (1, "", rep)
        else a.get("out") match {
          case Some(p) => val w = new java.io.PrintWriter(p); try w.println(json(b)) finally w.close(); (0, "", rep + s"spec written to $p\n")
          case None => (0, json(b) + "\n", rep)
        }
    }
  }
  def main(args: Array[String]): Unit = {
    val (code, out, err) = runMain(args.toSeq)
    System.err.print(err); print(out); System.out.flush()
    if (code != 0) sys.exit(code)
  }
}
