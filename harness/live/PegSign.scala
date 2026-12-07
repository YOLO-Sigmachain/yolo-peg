// PegSign: completes and signs one PegBuild spec. It never sends a transaction and never talks to a node: whoever runs
// it hands it every box as bytes, the node's tip height, the fee and the payer's script. It adds the payer's funding
// inputs after the spec's inputs, a fee output and one change output last, signs, verifies every input as a node would
// at HEIGHT tip + 1, and prints the signed transaction as node JSON with a ledger. Uses sigma-state only (its prover,
// verifier, transaction types, JSON codecs and the wallet key derivation in org.ergoplatform.sdk); no appkit.
//
// Run from harness/ (offline, so nothing is fetched):
//   scala-cli --power run --server=false --offline --main-class PegSign RelayHarness.scala PegHarness.scala live/PegBuild.scala live/PegSign.scala -- <command> key=value ...
//
// Commands:
//   keygen       keyFile n prefix        write n fresh random secrets to keyFile, which is created with mode 600 and never
//                                        overwritten; print only each key's public key, P2PK tree and address
//   pubkeys      keyFile prefix          print the public keys, P2PK trees and addresses of a key file (never a secret)
//   addr         mnemonicStdin=yes prefix   print the master and EIP-3 index 0 addresses of the mnemonic read from
//                                        standard input (addresses only)
//   proof-check  header box proof        does the state proof show these box bytes under the box's id in the header's
//                                        state root? (PegBuild.stateLookup; header is the header's bytes)
//   sign         spec boxes funding fee tip payerTree fundTokens (keyFile | mnemonicStdin=yes expectAddress prefix)
//                [pauseKeyFile pauseUse] [allowTokenFunding=yes] [confirmLocked] [prefix] [out]
//
//   prefix       the network prefix byte for addresses: 16 for the YOLO testnet, 0 for Ergo mainnet.
//   spec         a PegBuild spec file (or a spec of the same shape made by the driver for split and mint-token).
//   boxes        a file of the whole bytes (hex, one per line) of every input and data input box the spec names. The
//                signer computes each box's id from its bytes and matches them to the spec.
//   funding      a file of the whole bytes (hex, one per line) of the payer's candidate funding boxes. Each must be
//                under payerTree. If the spec mints, the box it mints from must be one of them.
//   fee          nanoERG for the fee output (the node's standard fee script); tip the node's current full height.
//   payerTree    the payer's P2PK ErgoTree hex; the change goes to it and the payer key must be its key.
//   fundTokens   required: the tokens the funding must bring, as id:amount,... (empty when none). It must equal the
//                spec's token need recomputed here; whoever runs the signer states it from its own records.
//   keyFile      a key file (raw secrets, "label hex" lines); the one key whose P2PK tree is payerTree pays.
//   mnemonicStdin=yes  the payer's mnemonic is read from standard input (never an argument, never an environment
//                variable); expectAddress must equal the master or EIP-3 index 0 address it derives under prefix.
//   pauseKeyFile, pauseUse   pause-set only: the key file of the pause keys and the two labels (or key positions:
//                1 is the first key; comments and blank lines are not counted) to sign with, e.g. pauseUse=1,2.
//   allowTokenFunding=yes    a funding box holding a token not in fundTokens may be used; its tokens go to the
//                change. Without it such boxes are never selected.
//   confirmLocked  required on the ergo chain when the spec's permanentlyLocked is above 0.05 ERG; must equal it.
//   out          also write the printed JSON to this file.
//
// Secrets: a key file path, or the phrase on standard input; never a command-line value. No secret is printed,
// and every error message is scrubbed of the phrase and of every secret read. Exit 0 only when a transaction (or, for
// keygen, pubkeys, addr and proof-check, their public output) was printed; 1 refused; 2 usage.

import org.ergoplatform._
import org.ergoplatform.sdk.{JavaHelpers, SecretString}
import org.ergoplatform.sdk.wallet.Constants
import scorex.crypto.hash.Blake2b256
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.data.{AvlTreeData, ProveDlog}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.GroupElementSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader
import sigmastate.interpreter.ProverInterpreter
import io.circe.{ACursor, Decoder, Json}
import io.circe.syntax._
import java.nio.file.{Files, Paths, StandardOpenOption}
import java.nio.file.attribute.PosixFilePermissions
import scala.util.{Failure, Success, Try}
import RelayHarness.{G, coll, hex, unhex}

object PegSign {
  object Codecs extends org.ergoplatform.sdk.JsonCodecs
  import Codecs._

  case class SignError(msg: String) extends Exception(msg)
  def req(c: Boolean, msg: => String): Unit = if (!c) throw SignError(msg)

  val MAX_TX_BYTES = 98304          // the node's default maxTransactionSize
  val MAX_BOX_BYTES = 4096          // SigmaConstants.MaxBoxSize
  val MIN_FEE = 1000000L            // the node's default minimal fee (0.001)
  val MAX_FEE = 100000000L          // a sanity bound: a fee above 0.1 is a mistake
  val MAX_FUNDING_INPUTS = 30
  val PREFIXES = Set(0, 16, 32)

  // ---------- scrubbing: every secret read is registered here, and no text leaves the program unscrubbed ----------
  private var scrubList = Vector[String]()
  def registerSecret(s: String): Unit = if (s.nonEmpty) scrubList = (scrubList :+ s).sortBy(-_.length)
  def scrub(s: String): String = scrubList.foldLeft(s)((acc, x) => acc.replace(x, "[secret]"))

  // ---------- keys ----------
  case class Key(label: String, secret: DLogProverInput) {
    def pk: ProveDlog = secret.publicImage
    def pkHex: String = hex(GroupElementSerializer.toBytes(pk.value))
    def tree: ErgoTree = ErgoTree.fromSigmaBoolean(pk)
  }
  def address(pk: ProveDlog, prefix: Int): String = {
    val enc = ErgoAddressEncoder(prefix.toByte); enc.toString(P2PKAddress(pk)(enc))
  }
  def prefixArg(a: Map[String, String]): Int = {
    val p = a.getOrElse("prefix", throw SignError("prefix is needed (16 for the YOLO testnet, 0 for Ergo mainnet)"))
    req(p.matches("[0-9]{1,3}") && PREFIXES.contains(p.toInt), "prefix: 0 (Ergo mainnet), 16 (Ergo testnet) or 32 (the YOLO testnet)"); p.toInt
  }
  def checkPrivate(path: String, what: String): Unit = {
    val p = Paths.get(path)
    req(Files.isRegularFile(p), s"$what: not a file")
    val perms = Try(PosixFilePermissions.toString(Files.getPosixFilePermissions(p))).getOrElse("?????????")
    req(perms.drop(3) == "------", s"$what: readable or writable by others (mode $perms); chmod 600 it")
  }
  // A key file: "label hex" lines, # comments. No line's content ever appears in a message.
  def readKeyFile(path: String, what: String): Vector[Key] = {
    checkPrivate(path, what)
    val lines = Try { val s = scala.io.Source.fromFile(path); try s.getLines().toVector finally s.close() }.getOrElse(throw SignError(s"$what: cannot be read"))
    val keys = lines.zipWithIndex.filter { case (l, _) => l.trim.nonEmpty && !l.trim.startsWith("#") }.map { case (l, i) =>
      val p = l.trim.split("\\s+")
      if (p.length == 2) registerSecret(p(1))
      req(p.length == 2 && p(1).matches("[0-9a-f]{64}") && p(0).matches("[A-Za-z0-9_.-]{1,40}"), s"$what: line ${i + 1} is not 'label hex64'")
      val w = new java.math.BigInteger(1, unhex(p(1)))
      req(w.signum > 0 && w.compareTo(sigma.crypto.CryptoConstants.groupOrder) < 0, s"$what: line ${i + 1}: the secret is out of range")
      Key(p(0), DLogProverInput(w))
    }
    req(keys.nonEmpty, s"$what: holds no key")
    req(keys.map(_.label).distinct.size == keys.size, s"$what: a label is used twice")
    keys
  }
  def keygen(a: Map[String, String]): String = {
    val path = a.getOrElse("keyFile", throw SignError("keyFile is needed"))
    val n = a.getOrElse("n", throw SignError("n is needed")); req(n.matches("[0-9]{1,2}") && n.toInt >= 1 && n.toInt <= 20, "n: 1 to 20")
    val prefix = prefixArg(a)
    val keys = (1 to n.toInt).map { i =>
      var s = DLogProverInput.random(); while (s.w.signum == 0) s = DLogProverInput.random()
      Key(s"k$i", s)
    }
    val text = "# PegSign key file: raw secrets, one per line as \"label hex\". Never print, copy or commit this file.\n" +
      keys.map(k => k.label + " " + hex(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, k.secret.w))).mkString("", "\n", "\n")
    keys.foreach(k => registerSecret(hex(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, k.secret.w))))
    val p = Paths.get(path)
    Try(Files.createFile(p, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) match {
      case Failure(_: java.nio.file.FileAlreadyExistsException) => throw SignError(s"keyFile: $path exists; keygen never overwrites a key file")
      case Failure(e) => throw SignError(s"keyFile: cannot create it (${e.getClass.getSimpleName})")
      case Success(_) =>
    }
    Files.write(p, text.getBytes("UTF-8"), StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)
    pubJson(keys, prefix)
  }
  def pubJson(keys: Seq[Key], prefix: Int): String =
    keys.map(k => Json.obj("label" -> k.label.asJson, "publicKey" -> k.pkHex.asJson, "p2pkTree" -> hex(k.tree.bytes).asJson,
      "address" -> address(k.pk, prefix).asJson, "prefix" -> prefix.asJson)).asJson.spaces2

  // The mnemonic: read from standard input, whitespace collapsed; both keys derived; nothing printed.
  case class Wallet(master: Key, eip3: Key)
  // How standard input is read. PegSignSelfTest replaces it in its own process to hand in a TEST mnemonic; no argument,
  // environment variable or file reaches it.
  var stdinRead: () => String = () => new String(System.in.readAllBytes(), "UTF-8")
  def wallet(flag: String): Wallet = {
    req(flag == "yes", "mnemonicStdin: only =yes (the phrase comes on standard input, never as an argument)")
    val raw = Try(stdinRead()).getOrElse("")
    val phrase = raw.trim.split("\\s+").filter(_.nonEmpty).mkString(" ")
    registerSecret(raw); registerSecret(raw.trim); registerSecret(phrase)
    raw.split("\n").map(_.trim).foreach(registerSecret)
    req(phrase.split(" ").length >= 12, "standard input does not hold a mnemonic of at least 12 words")
    val master = JavaHelpers.seedToMasterKey(SecretString.create(phrase), SecretString.empty(), java.lang.Boolean.FALSE)
    val eip3 = master.derive(Constants.eip3DerivationPath)
    Seq(master, eip3).foreach(k => registerSecret(hex(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, k.privateInput.w))))
    Wallet(Key("master", master.privateInput), Key("eip3-0", eip3.privateInput))
  }

  // ---------- reading files ----------
  def readLines(path: String, what: String): Vector[String] =
    Try { val s = scala.io.Source.fromFile(path); try s.getLines().map(_.trim).filter(l => l.nonEmpty && !l.startsWith("#")).toVector finally s.close() }
      .getOrElse(throw SignError(s"$what: cannot read $path"))
  def readBoxes(path: String, what: String): Vector[ErgoBox] = {
    val bs = readLines(path, what).map(l => Try(PegBuild.parseBox(l, what)).getOrElse(throw SignError(s"$what: a line is not the bytes of a box")))
    req(bs.map(b => hex(b.id)).distinct.size == bs.size, s"$what: a box is given twice")
    bs
  }

  // ---------- the spec ----------
  case class SpecIn(boxId: String, ext: ContextExtension)
  case class Spec(action: String, chain: String, height: Int, expectRefuse: Boolean, labels: Seq[String], acceptedThrough: Option[Int],
                  costLimit: Long, locked: Long, nContract: Int, mint: Option[String], mintAmount: Option[Long], inputs: Seq[SpecIn],
                  dataIds: Seq[String], outputs: Seq[ErgoBoxCandidate], fundValue: Long, fundTokens: Seq[(String, Long)])
  def field[T: Decoder](c: ACursor, k: String): T = c.downField(k).as[T].getOrElse(throw SignError(s"spec: field $k is missing or not of its type"))
  def readSpec(path: String): Spec = {
    val text = Try(new String(Files.readAllBytes(Paths.get(path)), "UTF-8")).getOrElse(throw SignError("spec: cannot be read"))
    val j = io.circe.parser.parse(text).getOrElse(throw SignError("spec: not JSON"))
    val c = j.hcursor
    val chain = field[String](c, "chain"); req(chain == "yolo" || chain == "ergo", "spec: chain is not yolo or ergo")
    val expect = field[String](c, "expect"); req(expect == "accept" || expect == "refuse", "spec: expect is not accept or refuse")
    val interp = c.downField("interpreter")
    val labels = interp.downField("inputs").as[Vector[Json]].getOrElse(Vector()).map(x => x.hcursor.downField("input").as[String].getOrElse("?"))
    val through = interp.downField("acceptedThroughHeight").as[Int].toOption
    val costLimit = interp.downField("costLimit").as[Long].toOption.getOrElse(PegBuild.COST_LIMIT(chain))
    val mint = c.downField("mintFirstInput").as[String].toOption
    val ins = field[Vector[Json]](c, "inputs").map { x =>
      val h = x.hcursor
      SpecIn(field[String](h, "boxId"), h.downField("extension").as[ContextExtension](contextExtensionDecoder).getOrElse(throw SignError("spec: an input's extension does not decode")))
    }
    val data = field[Vector[Json]](c, "dataInputs").map(x => field[String](x.hcursor, "boxId"))
    val outs = field[Vector[Json]](c, "outputs").map(x => x.as[ErgoBoxCandidate](ergoBoxCandidateDecoder).getOrElse(throw SignError("spec: an output does not decode")))
    val f = c.downField("funding")
    val ftoks = field[Vector[Json]](f, "tokens").map(t => (field[String](t.hcursor, "tokenId"), field[Long](t.hcursor, "amount")))
    val s = Spec(field[String](c, "action"), chain, field[Int](c, "height"), expect == "refuse", labels, through, costLimit,
      field[Long](c, "permanentlyLocked"), field[Int](c, "contractInputs"), mint, c.downField("mintAmount").as[Long].toOption, ins, data, outs,
      field[Long](f, "value"), ftoks)
    req(s.height > 0, "spec: height out of range")
    req(!s.expectRefuse || s.nContract >= 1, "spec: expect=refuse with no contract input: there is nothing a node would refuse; never marked check-only")
    req((s.inputs.map(_.boxId) ++ s.dataIds).forall(_.matches("[0-9a-f]{64}")), "spec: a box id is not 64 hex characters")
    req(s.inputs.size == s.nContract + s.mint.size, s"spec: contractInputs ${s.nContract} with ${s.mint.size} mint input(s), but ${s.inputs.size} inputs")
    s.mint.foreach(m => req(s.inputs.head.boxId == m && s.inputs.head.ext.values.isEmpty, "spec: the mint box is not the first input with an empty extension"))
    req(s.outputs.nonEmpty, "spec: no output")
    req(s.inputs.map(_.boxId).distinct.size == s.inputs.size, "spec: an input is named twice")
    s
  }

  // ---------- the interpreter, as a node runs it ----------
  def preHeader(height: Int) = CPreHeader(4.toByte, coll(new Array[Byte](32)), 1700000000000L, 100000000L, height, G.groupGenerator, coll(new Array[Byte](3)))
  def context(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], boxes: IndexedSeq[ErgoBox], data: IndexedSeq[ErgoBox], i: Int, ext: ContextExtension,
              height: Int, costLimit: Long): ErgoLikeContext =
    new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header](sigma.HeaderRType), preHeader(height), data, boxes, tx, i, ext,
      org.ergoplatform.validation.ValidationRules.currentSettings, costLimit, 0L, 3.toByte)
  def prover(keys: Seq[DLogProverInput]) = new ErgoLikeInterpreter() with ProverInterpreter { override type CTX = ErgoLikeContext; override val secrets = keys }
  val verifier = new ErgoLikeInterpreter() { override type CTX = ErgoLikeContext }
  def rootOf(e: Throwable): Throwable = Iterator.iterate[Throwable](e)(_.getCause).takeWhile(_ != null).toList.last
  // Scrubbed before it is cut short: a secret cut in half no longer matches the scrub list.
  def why(e: Throwable): String = { val r = rootOf(e); r.getClass.getSimpleName + " " + scrub(Option(r.getMessage).getOrElse("")).take(120) }

  // ---------- the final check of a signed transaction ----------
  // What the check holds the transaction to beyond the transaction itself: inputs [0, nMint) are the mint box, the next
  // nContract are contract inputs, the rest the payer's funding; the fee output is second to last and the change last.
  case class TxRules(payerTree: ErgoTree, fee: Long, nMint: Int, nContract: Int, expectRefuse: Boolean, labels: Seq[String], costLimit: Long,
                     chain: String, mint: Option[String], mintedAmount: Option[Long], refuseTo: Int, pauseKeys: Seq[DLogProverInput],
                     maxTxBytes: Int = MAX_TX_BYTES)
  case class Verified(lines: Vector[String], txCost: Long, sizeBytes: Int, byInterpreter: Boolean)
  def same(a: ErgoTree, b: ErgoTree): Boolean = java.util.Arrays.equals(a.bytes, b.bytes)
  // Every rule of the node that a signed transaction must meet, and the spec's expectation (accept, or refuse over the
  // whole span). Refuses (SignError) at the first rule broken; the structural rules come before the scripts, so a
  // tampered transaction is refused for what was tampered with. printedId is the id that will be printed.
  def verifyTx(tx: ErgoLikeTransaction, inBoxes: IndexedSeq[ErgoBox], dataBoxes: IndexedSeq[ErgoBox], h1: Int, r: TxRules, printedId: String): Verified = {
    val outs = tx.outputCandidates
    req(inBoxes.size == tx.inputs.size && inBoxes.indices.forall(i => hex(inBoxes(i).id) == hex(tx.inputs(i).boxId)), "the input boxes are not the transaction's inputs")
    req(dataBoxes.size == tx.dataInputs.size && dataBoxes.indices.forall(i => hex(dataBoxes(i).id) == hex(tx.dataInputs(i).boxId)), "the data input boxes are not the transaction's data inputs")
    req(inBoxes.map(b => hex(b.id)).distinct.size == inBoxes.size, "an input is spent twice")
    val isPayer: IndexedSeq[Boolean] = inBoxes.indices.map(i => i < r.nMint || i >= r.nMint + r.nContract)
    inBoxes.indices.filterNot(isPayer).foreach(i => req(!same(inBoxes(i).ergoTree, r.payerTree), s"contract input $i ${hex(inBoxes(i).id)} is under the payer's own script"))
    inBoxes.indices.filter(isPayer).foreach(i => req(same(inBoxes(i).ergoTree, r.payerTree), s"payer input $i is not under payerTree"))
    req(r.fee >= MIN_FEE && r.fee <= MAX_FEE, s"fee: ${r.fee} is outside $MIN_FEE to $MAX_FEE")
    req(outs.size >= 3, "fewer than three outputs: the spec's, the fee and the change")
    val feeOut = outs(outs.size - 2)
    req(same(feeOut.ergoTree, PegBuild.FEE_TREE) && feeOut.value == r.fee && feeOut.additionalTokens.isEmpty, s"the fee output is not second to last, under the fee script, holding exactly the fee ${r.fee}")
    req(same(outs.last.ergoTree, r.payerTree), "the change is not the last output, to payerTree")
    outs.zipWithIndex.foreach { case (o, i) =>
      val z = candSize(o)
      req(o.creationHeight <= h1, s"output $i's creation height is above the tip plus one")
      req(z <= MAX_BOX_BYTES, s"output $i is $z bytes, above $MAX_BOX_BYTES")
      req(o.value >= PegBuild.PER_BYTE * z, s"output $i holds ${o.value}, below ${PegBuild.PER_BYTE} per byte for $z bytes")
      req(PegBuild.toks(o.additionalTokens).forall(_._2 > 0), s"output $i has a token amount of 0 or less")
    }
    req(inBoxes.map(_.value).sum == outs.map(_.value).sum, "value in is not value out")
    val allIn = PegBuild.sums(inBoxes.flatMap(toksOf)); val allOut = PegBuild.sums(outs.flatMap(o => PegBuild.toks(o.additionalTokens)))
    (allIn.keySet ++ allOut.keySet).foreach { id =>
      if (r.mint.contains(id)) req(!allIn.contains(id) && allOut.get(id) == r.mintedAmount && id == hex(inBoxes(0).id), s"the minted token $id is not input 0's id, or its amount is off")
      else req(allIn.getOrElse(id, 0L) == allOut.getOrElse(id, 0L), s"token $id: ${allIn.getOrElse(id, 0L)} in, ${allOut.getOrElse(id, 0L)} out (never burned, never made)")
    }
    // --- the scripts, as a node verifies them
    val msg = tx.messageToSign
    def ext(i: Int): ContextExtension = tx.inputs(i).spendingProof.extension
    def label(i: Int): String = if (isPayer(i)) "payer" else r.labels.lift(i - r.nMint).getOrElse("contract")
    def verifyAt(i: Int, h: Int): Either[String, (Boolean, Long)] =
      Try(verifier.verify(inBoxes(i).ergoTree, context(tx, inBoxes, dataBoxes, i, ext(i), h, r.costLimit), tx.inputs(i).spendingProof, msg)).flatten match {
        case Success(x) => Right(x); case Failure(e) => Left(why(e)) }
    val costs = scala.collection.mutable.ArrayBuffer[Long]()
    var lines = Vector[String]()
    var byInterpreter = false
    inBoxes.indices.foreach { i =>
      if (isPayer(i) || !r.expectRefuse) verifyAt(i, h1) match {
        case Right((true, c)) => costs += c; lines :+= s"input $i ${label(i)}: verified at HEIGHT $h1 (cost $c)"
        case Right((false, _)) => throw SignError(s"input $i: the verifier refuses it at HEIGHT $h1")
        case Left(w) => throw SignError(s"input $i: the verifier fails at HEIGHT $h1: $w")
      } else {
        for (h <- h1 to r.refuseTo) verifyAt(i, h) match {
          case Right((true, _)) => throw SignError(s"expect=refuse, but the verifier ACCEPTS contract input $i at HEIGHT $h: not printed")
          case Left(w) if w.startsWith("CostLimitException") => throw SignError(s"expect=refuse, but contract input $i is stopped only by the cost limit at HEIGHT $h: cost is the reason, not the action")
          case _ =>
        }
        lines :+= s"input $i ${label(i)}: REFUSED by the verifier at every HEIGHT from $h1 to ${r.refuseTo}, as the spec expects"
        // A contract input that needs signatures (a pause set): the empty proof the node is sent proves nothing, as a
        // node refuses a missing signature whatever the contract says. The prover with the two pause keys must fail at
        // every HEIGHT of the span.
        if (r.pauseKeys.nonEmpty) {
          for (h <- h1 to r.refuseTo) prover(r.pauseKeys).prove(inBoxes(i).ergoTree, context(tx, inBoxes, dataBoxes, i, ext(i), h, r.costLimit), msg) match {
            case Success(_) => throw SignError(s"expect=refuse, but the two pause keys CAN prove contract input $i at HEIGHT $h: the node would accept it signed; not printed")
            case Failure(_) =>
          }
          byInterpreter = true
          lines :+= s"input $i ${label(i)}: the prover with the two pause keys fails at every HEIGHT from $h1 to ${r.refuseTo}; this refusal is established by the interpreter, not by the node's check"
        }
      }
    }
    val p = PegBuild.COST_PARAMS(r.chain)
    val inT = inBoxes.map(_.additionalTokens.length).sum; val outT = outs.map(_.additionalTokens.length).sum
    val txCost = 10000L + inBoxes.size * p.inputCost + dataBoxes.size * p.dataInputCost + outs.size * p.outputCost + (inT + allIn.size + outT + allOut.size) * p.tokenAccess + costs.sum
    if (!r.expectRefuse) req(txCost <= r.costLimit, s"transaction cost $txCost is above the limit ${r.costLimit}")
    val size = ErgoLikeTransaction.serializer.toBytes(tx).length
    req(size <= r.maxTxBytes, s"transaction is $size bytes, above ${r.maxTxBytes}")
    req(hex(Blake2b256(msg)) == printedId, "transaction id is not the hash of its message")
    Verified(lines, txCost, size, byInterpreter)
  }

  // ---------- the funding: which payer boxes, and the change ----------
  def amountOf(b: ErgoBox, id: String): Long = toksOf(b).filter(_._1 == id).map(_._2).sum
  def toksOf(b: ErgoBox): Seq[(String, Long)] = PegBuild.toks(b.additionalTokens)
  def candSize(c: ErgoBoxCandidate): Int = PegBuild.boxSize(c)

  case class Signed(json: String, report: String)

  def sign(a: Map[String, String]): Signed = VersionContext.withVersions(3, 3) {
    def s(k: String): String = a.getOrElse(k, throw SignError(s"sign: $k is needed"))
    def num(k: String): Long = { req(s(k).matches("[0-9]{1,19}"), s"$k: not a whole number"); s(k).toLong }
    val spec = readSpec(s("spec"))
    val tip = num("tip"); req(tip > 0 && tip < Int.MaxValue - 100, "tip out of range")
    val fee = num("fee")
    val payerTree = Try(PegBuild.parseTree(s("payerTree"), "payerTree")).getOrElse(throw SignError("payerTree: not an ErgoTree"))
    val allowTokens = a.get("allowTokenFunding") match { case None => false; case Some("yes") => true; case _ => throw SignError("allowTokenFunding: only =yes") }
    val fundToks: Seq[(String, Long)] = {
      val t = s("fundTokens")
      val xs = if (t.isEmpty) Seq() else t.split(",", -1).toSeq.map { x =>
        val p = x.split(":", -1)
        req(p.length == 2 && p(0).matches("[0-9a-f]{64}") && p(1).matches("[0-9]{1,18}") && p(1).toLong > 0, s"fundTokens: '$x' is not tokenId:amount")
        (p(0), p(1).toLong)
      }
      req(xs.map(_._1).distinct.size == xs.size, "fundTokens: a token is named twice")
      xs.sortBy(_._1)
    }
    val prefixOpt = if (a.contains("prefix")) Some(prefixArg(a)) else None
    var notes = Vector[String]()

    // --- the payer key: exactly one source
    req(a.contains("keyFile") != a.contains("mnemonicStdin"), "sign: give either keyFile or mnemonicStdin, not both and not neither")
    val payer: Key = if (a.contains("keyFile")) {
      val ks = readKeyFile(s("keyFile"), "keyFile").filter(k => java.util.Arrays.equals(k.tree.bytes, payerTree.bytes))
      req(ks.size == 1, s"keyFile: ${if (ks.isEmpty) "no key" else "more than one key"} in it has payerTree as its P2PK tree")
      ks.head
    } else {
      val want = s("expectAddress"); val prefix = prefixOpt.getOrElse(throw SignError("sign: prefix is needed with mnemonicStdin"))
      val w = wallet(s("mnemonicStdin"))
      val k = Seq(w.master, w.eip3).find(k => address(k.pk, prefix) == want)
        .getOrElse(throw SignError(s"the mnemonic's master and EIP-3 index 0 addresses under prefix $prefix are not expectAddress $want: refused"))
      req(java.util.Arrays.equals(k.tree.bytes, payerTree.bytes), "the mnemonic's key for expectAddress is not payerTree's key")
      notes :+= s"payer: the mnemonic's ${k.label} key, address ${address(k.pk, prefix)}"
      k
    }
    // --- pause keys, for a pause set only
    val pauseKeys: Seq[Key] = if (spec.action == "pause-set") {
      val ks = readKeyFile(s("pauseKeyFile"), "pauseKeyFile")
      val use = s("pauseUse").split(",").map(_.trim).filter(_.nonEmpty).toVector
      req(use.distinct.size == use.size, "pauseUse: a key named twice")
      val chosen = use.map(u => ks.find(_.label == u).orElse(if (u.matches("[0-9]{1,2}") && u.toInt >= 1 && u.toInt <= ks.size) Some(ks(u.toInt - 1)) else None)
        .getOrElse(throw SignError(s"pauseUse: $u is not a label or key position of the pause key file")))
      req(chosen.size == 2, s"pauseUse: a pause set is signed by exactly two of the three pause keys; ${chosen.size} named")
      // A label and a key position, or two labels over one secret, can name one key twice: compare the keys themselves.
      req(chosen.map(_.pkHex).distinct.size == chosen.size, "pauseUse: the two names are the same key")
      chosen
    } else {
      req(!a.contains("pauseKeyFile") && !a.contains("pauseUse"), s"pauseKeyFile and pauseUse are for a pause-set spec only (this is ${spec.action})")
      Seq()
    }

    // --- heights
    req(spec.height <= tip + 1, s"spec height ${spec.height} is above the tip plus one (${tip + 1})")
    req(spec.height >= tip - 2, s"spec height ${spec.height} is more than 2 below the tip $tip: rebuild it")
    spec.acceptedThrough.foreach(t => req(tip + 1 <= t, s"the tip plus one (${tip + 1}) is past the spec's acceptedThroughHeight $t: rebuild it"))

    // --- the boxes the spec names, matched by the ids their bytes hash to
    val known = readBoxes(s("boxes"), "boxes").map(b => hex(b.id) -> b).toMap
    val nm = spec.mint.size
    val contract = spec.inputs.drop(nm).map(i => known.getOrElse(i.boxId, throw SignError(s"boxes: no box with id ${i.boxId} (input of the spec)")))
    val data = spec.dataIds.map(id => known.getOrElse(id, throw SignError(s"boxes: no box with id $id (data input of the spec)")))
    contract.foreach(b => req(!java.util.Arrays.equals(b.ergoTree.bytes, payerTree.bytes), s"contract input ${hex(b.id)} is under the payer's own script"))
    // A pause key that is no signer of the box being spent cannot prove it, whatever the action: a refusal seen with
    // such a key says nothing about the contract.
    pauseKeys.foreach(k => req(contract.exists(b => hex(b.ergoTree.bytes).contains(k.pkHex)), s"pauseUse: key ${k.label} is not a signer of the pause box"))

    // --- what the spec says the funding must bring, recomputed
    val cIn = contract.map(_.value).sum; val sOut = spec.outputs.map(_.value).sum
    req(sOut - cIn == spec.fundValue, s"spec funding value ${spec.fundValue} is not outputs ${sOut} minus contract inputs $cIn")
    val tC = PegBuild.sums(contract.flatMap(toksOf)); val tS = PegBuild.sums(spec.outputs.flatMap(o => PegBuild.toks(o.additionalTokens)))
    val needToks = tS.toSeq.map { case (id, n) => (id, n - tC.getOrElse(id, 0L)) }.filter(t => t._2 > 0 && !spec.mint.contains(t._1)).sortBy(_._1)
    req(needToks == spec.fundTokens.sortBy(_._1), s"spec funding tokens ${spec.fundTokens} are not what the outputs need beyond the contract inputs $needToks")
    def tokList(ts: Seq[(String, Long)]): String = if (ts.isEmpty) "(none)" else ts.map(t => t._1 + ":" + t._2).mkString(",")
    req(fundToks == needToks, s"fundTokens ${tokList(fundToks)} is not the spec's token need ${tokList(needToks)}: refused")
    tC.foreach { case (id, n) => req(tS.getOrElse(id, 0L) >= n, s"a contract input's token $id would reach the change: the spec's outputs carry fewer than the contract inputs") }

    // --- the minted token
    val mintedAmount = spec.mint.map(m => tS.getOrElse(m, 0L))
    spec.mint.foreach { m =>
      req(!tC.contains(m), "the minted token is already in a contract input")
      req(mintedAmount.exists(_ > 0), "the minted token is in no output")
      spec.mintAmount.foreach(x => req(mintedAmount.contains(x), s"the minted amount ${mintedAmount.get} is not the spec's mintAmount $x"))
      if (spec.mintAmount.isEmpty) req(mintedAmount.contains(1L), s"a start mints an NFT: the minted amount is ${mintedAmount.get}, not 1")
    }
    // --- the permanent lock
    val gate = spec.chain == "ergo" && spec.locked > PegBuild.LOCK_GATE
    a.get("confirmLocked").foreach(v => req(v == spec.locked.toString, s"confirmLocked $v is not the spec's permanentlyLocked ${spec.locked}"))
    req(!gate || a.contains("confirmLocked"), s"the spec locks ${spec.locked} nanoERG for good on Ergo (above ${PegBuild.LOCK_GATE}): confirmLocked=${spec.locked} is required")

    // --- the payer's candidate boxes
    val cands0 = readBoxes(s("funding"), "funding")
    cands0.foreach(b => req(java.util.Arrays.equals(b.ergoTree.bytes, payerTree.bytes), s"funding: box ${hex(b.id)} is not under payerTree"))
    val specIds = (spec.inputs.map(_.boxId) ++ spec.dataIds).toSet
    // A box holding any token not in fundTokens is class 2: never selected without allowTokenFunding=yes.
    val required = fundToks.toMap
    def clazz(b: ErgoBox): Int = if (b.additionalTokens.isEmpty) 0 else if (toksOf(b).forall(t => required.contains(t._1))) 1 else 2
    val mintBox: Option[ErgoBox] = spec.mint.map { m =>
      val b = cands0.find(x => hex(x.id) == m).getOrElse(throw SignError(s"the mint box $m is not among the payer's funding boxes"))
      req(clazz(b) == 0 || allowTokens, s"the mint box $m holds tokens: allowTokenFunding=yes is needed (they go to the change)")
      b
    }
    val tooNew = cands0.filter(b => b.creationHeight > spec.height && !mintBox.contains(b))
    if (tooNew.nonEmpty) notes :+= s"${tooNew.size} funding box(es) created above height ${spec.height} left out"
    val pool = cands0.filterNot(b => mintBox.contains(b) || specIds.contains(hex(b.id)) || b.creationHeight > spec.height)
    var skippedDirty = false
    var chosen = Vector[ErgoBox]()
    def fundIn: Vector[ErgoBox] = mintBox.toVector ++ chosen
    for ((id, amt) <- needToks) {
      val order = pool.filter(b => amountOf(b, id) > 0).sortBy(b => (clazz(b), -amountOf(b, id), hex(b.id)))
      for (b <- order if fundIn.map(amountOf(_, id)).sum < amt && !chosen.contains(b)) {
        if (clazz(b) == 2 && !allowTokens) skippedDirty = true else chosen :+= b
      }
      val have = fundIn.map(amountOf(_, id)).sum
      req(have >= amt, s"funding is short: token $id needs $amt, the payer's boxes bring $have" +
        (if (skippedDirty) " (boxes holding other tokens were left out; allowTokenFunding=yes would use them)" else ""))
    }
    def changeOf(fund: Vector[ErgoBox]): (Long, Seq[(String, Long)]) = {
      val v = fund.map(_.value).sum - spec.fundValue - fee
      val tin = PegBuild.sums((contract ++ fund).flatMap(toksOf)); val left = tin.toSeq.map { case (id, n) => (id, n - tS.getOrElse(id, 0L)) }
      req(left.forall(_._2 >= 0), "a token in the outputs is not brought by the inputs")
      (v, left.filter(_._2 > 0).sortBy(_._1))
    }
    def changeBox(v: Long, ts: Seq[(String, Long)]) = new ErgoBoxCandidate(math.max(v, 0L), payerTree, spec.height, PegBuild.mkToks(ts), Map[ErgoBox.NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]())
    def enough(fund: Vector[ErgoBox]): Boolean = fund.nonEmpty && { val (v, ts) = changeOf(fund); v >= PegBuild.PER_BYTE * candSize(changeBox(v, ts)) }
    val byValue = pool.filterNot(chosen.contains).sortBy(b => (clazz(b), -b.value, hex(b.id)))
    val it = byValue.iterator
    while (!enough(fundIn) && it.hasNext) {
      val b = it.next()
      if (clazz(b) == 2 && !allowTokens) skippedDirty = true
      else if (clazz(b) == 1 && needToks.isEmpty) skippedDirty = true
      else chosen :+= b
    }
    req(fundIn.size <= MAX_FUNDING_INPUTS, s"funding needs more than $MAX_FUNDING_INPUTS boxes; split the payer's boxes first")
    req(enough(fundIn), {
      val (v, ts) = changeOf(fundIn)
      s"funding is short: the spec needs ${spec.fundValue} plus the fee $fee plus a change box of at least ${PegBuild.PER_BYTE * candSize(changeBox(v, ts))}; " +
        s"the payer's usable boxes bring ${fundIn.map(_.value).sum}" + (if (skippedDirty) " (boxes holding other tokens were left out; allowTokenFunding=yes would use them)" else "") })
    val (changeValue, changeToks) = changeOf(fundIn)
    if (fundIn.exists(b => clazz(b) == 2)) notes :+= "funding uses a box holding other tokens (allowTokenFunding=yes): they go to the change"

    // --- the transaction
    val inBoxes: IndexedSeq[ErgoBox] = (mintBox.toVector ++ contract ++ chosen).toIndexedSeq
    val exts: IndexedSeq[ContextExtension] = (spec.mint.toVector.map(_ => ContextExtension.empty) ++ spec.inputs.drop(nm).map(_.ext) ++ chosen.map(_ => ContextExtension.empty)).toIndexedSeq
    val isPayer: IndexedSeq[Boolean] = inBoxes.indices.map(i => i < nm || i >= nm + contract.size)
    val feeBox = new ErgoBoxCandidate(fee, PegBuild.FEE_TREE, spec.height, PegBuild.mkToks(Seq()), Map[ErgoBox.NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]())
    val change = changeBox(changeValue, changeToks)
    val outs: IndexedSeq[ErgoBoxCandidate] = (spec.outputs :+ feeBox :+ change).toIndexedSeq
    val dataBoxes = data.toIndexedSeq
    val utx = new UnsignedErgoLikeTransaction(inBoxes.indices.map(i => new UnsignedInput(inBoxes(i).id, exts(i))), dataBoxes.map(d => DataInput(d.id)), outs)
    val msg = utx.messageToSign
    val h1 = (tip + 1).toInt
    val limit = spec.costLimit

    // --- the one height rule that needs the spec; every other rule of the node is held in verifyTx after signing
    req(inBoxes.forall(_.creationHeight <= spec.height), s"an input was created above the spec's height ${spec.height}")

    // --- sign: P2PK inputs with the payer key only; a pause set with the two pause keys only; other contract inputs
    // with no key (they reduce to true, and the prover's proof is empty)
    val proofs: IndexedSeq[ProverResult] = inBoxes.indices.map { i =>
      val ctx = context(utx, inBoxes, dataBoxes, i, exts(i), h1, limit)
      if (isPayer(i)) prover(Seq(payer.secret)).prove(inBoxes(i).ergoTree, ctx, msg) match {
        case Success(p) => ProverResult(p.proof, p.extension)
        case Failure(e) => throw SignError(s"input $i (payer): cannot be signed: ${why(e)}")
      } else if (spec.expectRefuse) {
        // A pause set the node must refuse is tried with the two pause keys, so that the refusal is the contract's and
        // not a missing signature; every other contract input with no key.
        prover(pauseKeys.map(_.secret)).prove(inBoxes(i).ergoTree, ctx, msg) match {
          case Success(_) => throw SignError(s"expect=refuse, but contract input $i is provable at HEIGHT $h1: the node would accept it")
          case Failure(_) => ProverResult(Array[Byte](), exts(i))
        }
      } else prover(pauseKeys.map(_.secret)).prove(inBoxes(i).ergoTree, ctx, msg) match {
        case Success(p) => ProverResult(p.proof, p.extension)
        case Failure(e) => throw SignError(s"contract input $i (${spec.labels.lift(i - nm).getOrElse("?")}): cannot be proven at HEIGHT $h1: ${why(e)}")
      }
    }
    val tx = new ErgoLikeTransaction(inBoxes.indices.map(i => Input(inBoxes(i).id, proofs(i))), utx.dataInputs, outs)
    req(java.util.Arrays.equals(tx.messageToSign, msg), "the signed transaction's message differs from the one signed")
    req(proofs.indices.forall(i => proofs(i).extension.values == exts(i).values), "a proof's context extension differs from the spec's")

    // --- the final check, as a node would make it at HEIGHT tip + 1 (see verifyTx)
    val freshness = spec.labels.map(l => PegBuild.FRESHNESS.getOrElse(l, 0)).foldLeft(0)(math.max)
    val refuseTo = math.max(h1, spec.height + freshness)
    val rules = TxRules(payerTree, fee, nm, contract.size, spec.expectRefuse, spec.labels, limit, spec.chain, spec.mint, mintedAmount, refuseTo,
      pauseKeys.map(_.secret))
    val v = verifyTx(tx, inBoxes, dataBoxes, h1, rules, tx.id)
    val txCost = v.txCost; val verified = v.lines
    if (v.byInterpreter) notes :+= "the refusal of this pause set is established by the interpreter (the prover with the two pause keys), not by the node's check: the node is sent an empty proof, which it refuses whatever the contract says"

    // --- the ledger
    def whoIn(i: Int): String = if (i < nm) "payer (mint box)" else if (isPayer(i)) "payer" else "contract: " + spec.labels.lift(i - nm).getOrElse("?")
    def whoOut(o: ErgoBoxCandidate, i: Int): String =
      if (i == outs.size - 1) "payer (change)" else if (i == outs.size - 2) "fee"
      else if (java.util.Arrays.equals(o.ergoTree.bytes, payerTree.bytes)) "payer"
      else contract.indexWhere(b => java.util.Arrays.equals(b.ergoTree.bytes, o.ergoTree.bytes)) match {
        case -1 => "other (recipient or new contract)"; case k => "contract: " + spec.labels.lift(k).getOrElse("?") + " (same script)" }
    val outBoxes = tx.outputs
    def tj(ts: Seq[(String, Long)]): Json = ts.map(t => Json.obj("tokenId" -> t._1.asJson, "amount" -> t._2.asJson)).asJson
    val payerInV = inBoxes.indices.filter(isPayer).map(inBoxes(_).value).sum
    val payerOutV = outs.filter(o => java.util.Arrays.equals(o.ergoTree.bytes, payerTree.bytes)).map(_.value).sum
    val payerTokIn = PegBuild.sums(inBoxes.indices.filter(isPayer).flatMap(i => toksOf(inBoxes(i))))
    val payerTokOut = PegBuild.sums(outs.filter(o => java.util.Arrays.equals(o.ergoTree.bytes, payerTree.bytes)).flatMap(o => PegBuild.toks(o.additionalTokens)))
    def tm(m: Map[String, Long]): Json = Json.obj(m.toSeq.sortBy(_._1).map { case (k, v) => k -> v.asJson }: _*)
    val sendTo = if (spec.expectRefuse) "check-only" else "send"
    val ledger = Json.obj(
      "inputs" -> inBoxes.indices.map(i => Json.obj("index" -> i.asJson, "boxId" -> hex(inBoxes(i).id).asJson, "value" -> inBoxes(i).value.asJson,
        "tokens" -> tj(toksOf(inBoxes(i))), "whose" -> whoIn(i).asJson)).asJson,
      "dataInputs" -> dataBoxes.map(d => hex(d.id).asJson).asJson,
      "outputs" -> outs.indices.map(i => Json.obj("index" -> i.asJson, "boxId" -> hex(outBoxes(i).id).asJson, "value" -> outs(i).value.asJson,
        "tokens" -> tj(PegBuild.toks(outs(i).additionalTokens)), "whose" -> whoOut(outs(i), i).asJson)).asJson,
      "fee" -> fee.asJson, "payerNetOutflow" -> (payerInV - payerOutV).asJson,
      "payerTokensIn" -> tm(payerTokIn), "payerTokensOut" -> tm(payerTokOut),
      "minted" -> spec.mint.map(m => Json.obj("tokenId" -> m.asJson, "amount" -> mintedAmount.getOrElse(0L).asJson)).asJson,
      "permanentlyLocked" -> spec.locked.asJson, "sizeBytes" -> v.sizeBytes.asJson, "cost" -> txCost.asJson, "costLimit" -> limit.asJson,
      "verified" -> verified.asJson)
    val outJson = Json.obj("action" -> spec.action.asJson, "chain" -> spec.chain.asJson, "specHeight" -> spec.height.asJson, "tip" -> tip.asJson,
      "sendTo" -> sendTo.asJson, "txId" -> tx.id.asInstanceOf[String].asJson, "outputIds" -> outBoxes.map(b => hex(b.id)).asJson,
      "firstInput" -> hex(inBoxes(0).id).asJson, "tx" -> tx.asJson(ergoLikeTransactionEncoder), "ledger" -> ledger, "notes" -> notes.asJson)
    val text = scrub(outJson.noSpaces)
    val report = new StringBuilder
    report ++= s"== ${spec.action} on ${spec.chain}: ${if (spec.expectRefuse) "CHECK-ONLY (the node must refuse it; never send)" else "signed"}, tx ${tx.id} ==\n"
    inBoxes.indices.foreach(i => report ++= f"in  $i%2d ${hex(inBoxes(i).id)} ${inBoxes(i).value}%15d ${toksOf(inBoxes(i)).map(t => t._1.take(8) + ".." + ":" + t._2).mkString(" ")}  ${whoIn(i)}%n")
    dataBoxes.indices.foreach(i => report ++= s"data $i ${hex(dataBoxes(i).id)}\n")
    outs.indices.foreach(i => report ++= f"out $i%2d ${hex(outBoxes(i).id)} ${outs(i).value}%15d ${PegBuild.toks(outs(i).additionalTokens).map(t => t._1.take(8) + ".." + ":" + t._2).mkString(" ")}  ${whoOut(outs(i), i)}%n")
    report ++= s"fee $fee; payer net outflow ${payerInV - payerOutV}; payer tokens in ${payerTokIn}; out ${payerTokOut}\n"
    report ++= s"size ${v.sizeBytes} bytes; cost $txCost (limit $limit); permanently locked ${spec.locked}\n"
    verified.foreach(v => report ++= v + "\n"); notes.foreach(n => report ++= "note: " + n + "\n")
    a.get("out").foreach(o => Files.write(Paths.get(o), (text + "\n").getBytes("UTF-8")))
    Signed(text, scrub(report.toString))
  }

  // ---------- command line ----------
  val KEYS: Map[String, Set[String]] = Map(
    "keygen" -> Set("keyFile", "n", "prefix"),
    "pubkeys" -> Set("keyFile", "prefix"),
    "addr" -> Set("mnemonicStdin", "prefix"),
    "proof-check" -> Set("header", "box", "proof"),
    "sign" -> Set("spec", "boxes", "funding", "fee", "tip", "payerTree", "fundTokens", "keyFile", "mnemonicStdin", "expectAddress", "prefix", "pauseKeyFile",
      "pauseUse", "allowTokenFunding", "confirmLocked", "out"))
  // Values that are paths, names or public data. A value that looks like a phrase or a raw secret is refused outright.
  def parseArgs(cmd: String, xs: Seq[String]): Map[String, String] = {
    val kv = xs.zipWithIndex.map { case (x, n) => val i = x.indexOf('='); req(i > 0, s"argument ${n + 1} is not key=value"); x.substring(0, i) -> x.substring(i + 1) }
    req(kv.map(_._1).distinct.size == kv.size, "a key is given twice")
    val unknown = kv.map(_._1).toSet -- KEYS(cmd); req(unknown.isEmpty, s"$cmd: unknown key(s) ${unknown.toSeq.sorted.mkString(", ")}")
    kv.foreach { case (k, v) => req(v.split("\\s+").length < 6, s"$k: a value with spaces is refused (secrets never come on the command line)") }
    kv.toMap
  }
  def runMain(args: Seq[String]): (Int, String, String) = VersionContext.withVersions(3, 3) {
    if (args.isEmpty || !KEYS.contains(args.head)) (2, "", "usage: <command> key=value ...; commands: " + KEYS.keys.toSeq.sorted.mkString(", ") + " (see the notes at the top of PegSign.scala)\n")
    else Try {
      val a = parseArgs(args.head, args.tail)
      args.head match {
        case "keygen" => (keygen(a) + "\n", "keygen: secrets written to the key file (mode 600); only public keys printed\n")
        case "pubkeys" => (pubJson(readKeyFile(a.getOrElse("keyFile", throw SignError("keyFile is needed")), "keyFile"), prefixArg(a)) + "\n", "")
        case "addr" =>
          val w = wallet(a.getOrElse("mnemonicStdin", throw SignError("mnemonicStdin=yes is needed"))); val p = prefixArg(a)
          (Json.obj("master" -> address(w.master.pk, p).asJson, "eip3_0" -> address(w.eip3.pk, p).asJson, "prefix" -> p.asJson).noSpaces + "\n", "")
        case "proof-check" =>
          val hb = PegBuild.hexArg(a.getOrElse("header", throw SignError("header is needed")), "header")
          val h = RelayHarness.H(0, Blake2b256(hb), hb, "proof")
          val hd = RelayHarness.H(Try(h.parsed.height).getOrElse(throw SignError("header: not the bytes of a header")), h.id, hb, "proof")
          val box = PegBuild.parseBox(a.getOrElse("box", throw SignError("box is needed")), "box")
          val proof = PegBuild.hexArg(a.getOrElse("proof", throw SignError("proof is needed")), "proof")
          val ok = PegBuild.stateLookup(hd, box.id, proof).exists(v => java.util.Arrays.equals(v, PegBuild.boxBytes(box)))
          req(ok, s"the proof does NOT show box ${hex(box.id)} with these bytes in the state of header ${hex(hd.id)} (height ${hd.height})")
          (Json.obj("ok" -> true.asJson, "header" -> hex(hd.id).asJson, "height" -> hd.height.asJson, "boxId" -> hex(box.id).asJson,
            "stateRoot" -> hex(hd.parsed.stateRoot.digest.toArray).asJson).noSpaces + "\n", "")
        case "sign" => val r = sign(a); (r.json + "\n", r.report)
      }
    } match {
      case Success((out, err)) => (0, scrub(out), scrub(err))
      case Failure(SignError(m)) => (1, "", "REFUSED: " + scrub(m) + "\n")
      case Failure(PegBuild.BuildError(m)) => (1, "", "REFUSED: " + scrub(m) + "\n")
      case Failure(e) => (1, "", "ERROR: " + why(e) + "\n")
    }
  }
  def main(args: Array[String]): Unit = {
    val (code, out, err) = runMain(args.toSeq)
    System.err.print(err); print(out); System.out.flush()
    if (code != 0) sys.exit(code)
  }
}
