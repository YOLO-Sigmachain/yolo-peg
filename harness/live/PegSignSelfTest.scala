// PegSignSelfTest: PegSign against specs that PegBuild makes, with TEST keys only (made here by PegSign keygen in a
// fresh temporary folder) and a TEST mnemonic handed in through PegSign.stdinRead. No node, no network, no real key.
// Every printed transaction is read back from its JSON with sigma-state's own decoder and every input verified again
// here, independently of the signer's own check.
//
// Run from harness/:
//   scala-cli --power run --server=false --offline --main-class PegSignSelfTest RelayHarness.scala PegHarness.scala live/PegBuild.scala live/PegSign.scala live/PegSignSelfTest.scala -- .. ergo-headers-fork.txt yolo-state-proofs.txt

import org.ergoplatform._
import scorex.crypto.hash.Blake2b256
import sigma.VersionContext
import sigma.ast._
import sigma.data.ProveDlog
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import io.circe.Json
import java.nio.file.{Files, Path}
import scala.io.Source
import scala.util.{Failure, Success, Try}
import RelayHarness.{H, State, compile, hex, unhex, prover, lookupProof, rebuilt, start, tokens}
import PegBuild._

object PegSignSelfTest {
  var pass = 0; var fail = 0
  def line(name: String, ok: Boolean, why: String = ""): Unit = {
    if (ok) pass += 1 else fail += 1
    println(f"${if (ok) "PASS" else "FAIL"} | $name%-78s | ${why.replace("\n", " / ").take(170)}")
  }
  val TEST_PHRASE = "TEST abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid"

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val dir = args(0)
    val ergo = loadHeaders(Seq(args(1)))
    val proofRows = Source.fromFile(args(2)).getLines().filter(_.trim.nonEmpty).map(_.trim.split(" ")).toVector
    def e(h: Int): H = ergo.find(x => x.height == h && x.tag == "main").get
    val tmp: Path = Files.createTempDirectory("peg-sign-test")
    def file(name: String, text: String): String = { val p = tmp.resolve(name); Files.write(p, text.getBytes("UTF-8")); p.toString }
    val Y = 10000; val E = 1925000

    // ================= keys =================
    println("== Keys: keygen, TEST only ==")
    val payerKF = tmp.resolve("payer.keys").toString; val pauseKF = tmp.resolve("pause.keys").toString
    val (c1, o1, _) = PegSign.runMain(Seq("keygen", s"keyFile=$payerKF", "n=1", "prefix=32"))
    val (c2, o2, _) = PegSign.runMain(Seq("keygen", s"keyFile=$pauseKF", "n=3", "prefix=0"))
    val payerKeys = PegSign.readKeyFile(payerKF, "payer"); val pauseKeys = PegSign.readKeyFile(pauseKF, "pause")
    val secretsHex = (payerKeys ++ pauseKeys).map(k => hex(org.bouncycastle.util.BigIntegers.asUnsignedByteArray(32, k.secret.w)))
    val mode = java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(java.nio.file.Paths.get(payerKF)))
    line("keygen: exit 0, the key file is mode rw-------", c1 == 0 && c2 == 0 && mode == "rw-------", mode)
    line("keygen: the output holds the public keys and addresses, and no secret", o1.contains(payerKeys(0).pkHex) &&
      o2.contains(PegSign.address(pauseKeys(2).pk, 0)) && !secretsHex.exists(s => o1.contains(s) || o2.contains(s)))
    val (c3, _, e3) = PegSign.runMain(Seq("keygen", s"keyFile=$payerKF", "n=1", "prefix=32"))
    line("keygen: an existing key file is never overwritten", c3 == 1 && e3.contains("never overwrites") &&
      PegSign.readKeyFile(payerKF, "payer").map(_.pkHex) == payerKeys.map(_.pkHex), e3)
    val payer = payerKeys(0); val payerTree = payer.tree; val payerHex = hex(payerTree.bytes)
    val (c4, o4, _) = PegSign.runMain(Seq("pubkeys", s"keyFile=$pauseKF", "prefix=0"))
    line("pubkeys: three public keys, no secret", c4 == 0 && pauseKeys.forall(k => o4.contains(k.pkHex)) && !secretsHex.exists(o4.contains))
    val loose = file("loose.keys", "x " + "1" * 64 + "\n")
    Files.setPosixFilePermissions(java.nio.file.Paths.get(loose), java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"))
    line("a key file readable by others is refused", Try(PegSign.readKeyFile(loose, "loose")).isFailure)
    val spaced = PegSign.runMain(Seq("addr", "mnemonicStdin=" + TEST_PHRASE, "prefix=0"))
    line("a value with spaces on the command line is refused (a phrase never comes as an argument)",
      spaced._1 == 1 && spaced._3.contains("spaces") && !spaced._3.contains("abandon"), spaced._3)
    val oldEnv = PegSign.runMain(Seq("addr", "mnemonicEnv=PEG_TEST_MNEMONIC", "prefix=0"))
    line("mnemonicEnv is not a key any more: the phrase comes only on standard input", oldEnv._1 == 1 && oldEnv._3.contains("unknown key"), oldEnv._3)

    // ================= contracts and boxes (TEST ids, synthetic chain boxes) =================
    def payerBox(tag: String, value: Long, h: Int, ts: Seq[(String, Long)] = Seq(), tree: ErgoTree = payerTree): ErgoBox =
      new ErgoBox(value, tree, mkToks(ts), Map[ErgoBox.NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](),
        scorex.util.bytesToId(Blake2b256(("TEST payer box " + tag).getBytes)), 0.toShort, h)
    val mintVaultBox = payerBox("mint vault", 2 * COIN, Y - 5)
    val mintPoolBox = payerBox("mint pool", 2 * COIN, E - 5)
    val wyolo = hex(Blake2b256("TEST wYOLO".getBytes)); val SUPPLY = 177291451L * COIN
    val wyoloBox = payerBox("wyolo", COIN, E - 5, Seq((wyolo, SUPPLY)))
    val vaultNft = hex(mintVaultBox.id); val poolNft = hex(mintPoolBox.id)
    val relayYNft = hex(Blake2b256("TEST relay y".getBytes)); val relayENft = hex(Blake2b256("TEST relay e".getBytes))
    val pauseYNft = hex(Blake2b256("TEST pause y".getBytes)); val pauseENft = hex(Blake2b256("TEST pause e".getBytes))
    val keys = pauseKeys.map(_.pkHex)
    def pauseArgs(w: String) = Map("MAX_PAUSE_BLOCKS" -> w, "SIGNER_1" -> keys(0), "SIGNER_2" -> keys(1), "SIGNER_3" -> keys(2))
    val vaultC = compileFile(dir, "vault_v0.es", Map("RELAY_NFT" -> relayYNft, "POOL_NFT" -> poolNft, "PAUSE_NFT" -> pauseYNft))
    val poolC = compileFile(dir, "pool_v0.es", Map("RELAY_NFT" -> relayENft, "VAULT_NFT" -> vaultNft, "PAUSE_NFT" -> pauseENft))
    val pauseYC = compileFile(dir, "pause_v0.es", pauseArgs("20160L")); val pauseEC = compileFile(dir, "pause_v0.es", pauseArgs("5040L"))
    val relayYC = compileFile(dir, "relay_y_v0.es", Map()); val relayEC = compileFile(dir, "relay_e_v0.es", Map())
    var mined = 0
    def mine(b: Built, i: Int = 0): ErgoBox = { mined += 1; toBox(b.spec.outs(i), s"TEST mined $mined", i) }
    val relayY0 = mine(startRelay(relayYC, relayYNft, e(1924816), COIN, Y, Some(relayYNft), Opts()))
    val pauseY0 = mine(startPause(pauseYC, pauseYNft, COIN, Y, "yolo", Some(pauseYNft), Opts()))
    val pauseE0 = mine(startPause(pauseEC, pauseENft, COIN, E, "ergo", Some(pauseENft), Opts(confirmLocked = Some(COIN))))

    // ---- running the signer on a built spec
    var n = 0
    case class Run(code: Int, out: String, err: String, json: Option[Json], tx: Option[ErgoLikeTransaction])
    // fundTokens: by default the builder's own token need of the spec (what a driver states from its records); "-" leaves it out.
    def signRun(b: Built, boxes: Seq[ErgoBox], funding: Seq[ErgoBox], tip: Int, extra: Seq[String] = Seq(), fee: Long = 1000000L,
                key: Seq[String] = Seq(s"keyFile=$payerKF"), tree: String = payerHex, specText: Option[String] = None, fundToks: Option[String] = None): Run = {
      n += 1
      val ft = fundToks.getOrElse(b.done.fundTokens.map(t => t._1 + ":" + t._2).mkString(","))
      val sp = file(s"spec-$n.json", specText.getOrElse(json(b)))
      val bp = file(s"boxes-$n.txt", boxes.map(x => hex(boxBytes(x))).mkString("\n") + "\n")
      val fp = file(s"funding-$n.txt", funding.map(x => hex(boxBytes(x))).mkString("\n") + "\n")
      val (c, o, er) = PegSign.runMain(Seq("sign", s"spec=$sp", s"boxes=$bp", s"funding=$fp", s"fee=$fee", s"tip=$tip", s"payerTree=$tree") ++
        (if (ft == "-") Seq() else Seq(s"fundTokens=$ft")) ++ key ++ extra)
      val j = if (c == 0) io.circe.parser.parse(o).toOption else None
      val tx = j.flatMap(x => x.hcursor.downField("tx").as[ErgoLikeTransaction](PegSign.Codecs.ergoLikeTransactionDecoder).toOption)
      Run(c, o, er, j, tx)
    }
    def ledgerLong(r: Run, k: String): Long = r.json.flatMap(_.hcursor.downField("ledger").downField(k).as[Long].toOption).getOrElse(Long.MinValue)
    def str(r: Run, k: String): String = r.json.flatMap(_.hcursor.downField(k).as[String].toOption).getOrElse("")
    // Verify every input of the decoded transaction again, here, at HEIGHT tip + 1.
    def reverify(r: Run, ins: Seq[ErgoBox], data: Seq[ErgoBox], tip: Int, expectContractRefused: Set[Int] = Set()): (Boolean, String) = r.tx match {
      case None => (false, "no transaction")
      case Some(tx) => Try {
        val byId = ins.map(b => hex(b.id) -> b).toMap
        val boxes = tx.inputs.map(i => byId(hex(i.boxId))).toIndexedSeq
        val dbs = tx.dataInputs.map(d => data.find(x => hex(x.id) == hex(d.boxId)).get).toIndexedSeq
        val res = tx.inputs.indices.map { i =>
          val ctx = PegSign.context(tx, boxes, dbs, i, tx.inputs(i).spendingProof.extension, tip + 1, 4900000L)
          Try(PegSign.verifier.verify(boxes(i).ergoTree, ctx, tx.inputs(i).spendingProof, tx.messageToSign)).flatten.map(_._1).getOrElse(false)
        }
        val ok = tx.inputs.indices.forall(i => if (expectContractRefused.contains(i)) !res(i) else res(i))
        (ok && str(r, "txId") == (tx.id: String), s"inputs verified: ${res.mkString(",")}; id ${tx.id.take(12)}..")
      }.getOrElse((false, "reverify threw"))
    }
    def noSecret(r: Run): Boolean = !secretsHex.exists(s => r.out.contains(s) || r.err.contains(s)) && !r.out.contains(TEST_PHRASE) && !r.err.contains(TEST_PHRASE) &&
      !r.out.contains("abandon ability able") && !r.err.contains("abandon ability able")
    def tokensBalanced(r: Run, ins: Seq[ErgoBox], mint: Option[String] = None): Boolean = r.tx.exists { tx =>
      val byId = ins.map(b => hex(b.id) -> b).toMap
      val tin = sums(tx.inputs.flatMap(i => toks(byId(hex(i.boxId)).additionalTokens))); val tout = sums(tx.outputs.flatMap(o => toks(o.additionalTokens)))
      (tin.keySet ++ tout.keySet).forall(id => if (mint.contains(id)) !tin.contains(id) else tin.getOrElse(id, 0L) == tout.getOrElse(id, 0L)) &&
        tx.inputs.map(i => byId(hex(i.boxId)).value).sum == tx.outputs.map(_.value).sum
    }

    // ================= 1. a start with a mint =================
    println("\n== A start spec that mints: start-vault on YOLO ==")
    val vS = startVault(vaultC, vaultNft, COIN, Y, Some(vaultNft))
    val bigY = payerBox("big yolo", 1000 * COIN, Y - 10)
    val r1 = signRun(vS, Seq(), Seq(bigY, mintVaultBox), Y)
    line("start-vault: signed (exit 0), sendTo send", r1.code == 0 && str(r1, "sendTo") == "send", r1.err)
    val v1 = reverify(r1, Seq(mintVaultBox, bigY), Seq(), Y); line("start-vault: decoded from its node JSON, every input verifies again", v1._1, v1._2)
    line("start-vault: input 0 is the mint box; the minted token's id is its id, amount 1, in output 0",
      r1.tx.exists(tx => hex(tx.inputs(0).boxId) == vaultNft && toks(tx.outputs(0).additionalTokens) == Seq((vaultNft, 1L))))
    line("start-vault: outputs are the spec's, then the fee, then the change last (to the payer)", r1.tx.exists(tx => tx.outputs.size == 3 &&
      hex(tx.outputs(1).ergoTree.bytes) == hex(FEE_TREE.bytes) && hex(tx.outputs(2).ergoTree.bytes) == payerHex && tx.outputs(1).value == 1000000L))
    line("start-vault: payer net outflow is the Vault's 1 YOLO plus the fee", ledgerLong(r1, "payerNetOutflow") == COIN + 1000000L, ledgerLong(r1, "payerNetOutflow").toString)
    line("start-vault: tokens balanced (the minted one excepted); no secret in any output", tokensBalanced(r1, Seq(mintVaultBox, bigY), Some(vaultNft)) && noSecret(r1))
    val r1b = signRun(vS, Seq(), Seq(bigY), Y)
    line("start-vault: the mint box missing from the payer's boxes is refused", r1b.code == 1 && r1b.err.contains("mint box"), r1b.err)
    val vault0 = r1.tx.get.outputs(0)

    // ================= 2. a plain funded lock =================
    println("\n== A plain funded lock on YOLO ==")
    val recTree = ErgoTree.fromSigmaBoolean(ProveDlog(DLogProverInput(BigInt(99).bigInteger).publicImage.value))   // a TEST recipient on Ergo
    val lockAmt = 100 * COIN
    val lS = lock(vault0, Vector(), Vector(), lockAmt, recTree, Y + 1, Opts(), Peers(relayY0, pauseY0, poolNft))
    val fundY = payerBox("fund yolo", 500 * COIN, Y)
    val r2 = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 1)
    line("lock: signed (exit 0)", r2.code == 0, r2.err)
    val v2 = reverify(r2, Seq(vault0, fundY), Seq(relayY0, pauseY0), Y + 1); line("lock: decoded from its node JSON, every input verifies again", v2._1, v2._2)
    line("lock: the Vault first with its context variables, the funding box after it", r2.tx.exists(tx => hex(tx.inputs(0).boxId) == hex(vault0.id) &&
      tx.inputs(0).spendingProof.extension.values.size == 3 && tx.inputs(0).spendingProof.proof.isEmpty && hex(tx.inputs(1).boxId) == hex(fundY.id)))
    line("lock: payer net outflow is the amount plus the fee", ledgerLong(r2, "payerNetOutflow") == lockAmt + 1000000L, ledgerLong(r2, "payerNetOutflow").toString)
    line("lock: the ledger gives size and cost; cost within the YOLO limit", ledgerLong(r2, "sizeBytes") > 0 && ledgerLong(r2, "cost") > 10000 && ledgerLong(r2, "cost") <= 1000000L,
      s"size ${ledgerLong(r2, "sizeBytes")}, cost ${ledgerLong(r2, "cost")}")
    line("lock: tokens balanced; no secret in any output", tokensBalanced(r2, Seq(vault0, fundY)) && noSecret(r2))
    val vault1 = r2.tx.get.outputs(0)

    // heights
    val r2a = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 4)
    line("stale height: spec built for the tip 3 blocks back is refused", r2a.code == 1 && r2a.err.contains("more than 2 below the tip"), r2a.err)
    val r2b = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y - 1)
    line("height above the tip plus one is refused", r2b.code == 1 && r2b.err.contains("above the tip plus one"), r2b.err)
    val through = Try(lS.through.get).getOrElse(0)
    val lateSpec = json(lS).replace("\"acceptedThroughHeight\":" + through, "\"acceptedThroughHeight\":" + (Y + 1))
    val r2c = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 1, specText = Some(lateSpec))
    line("the tip plus one past the spec's acceptedThroughHeight is refused", r2c.code == 1 && r2c.err.contains("acceptedThroughHeight"), r2c.err)
    val newBox = payerBox("too new", 500 * COIN, Y + 5)
    val r2d = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(newBox), Y + 1)
    line("a funding box created above the spec's height is left out (here: then short)", r2d.code == 1 && r2d.err.contains("funding is short"), r2d.err)
    val r2e = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 1, specText = Some(json(lS).replace("\"funding\":{\"value\":" + lockAmt, "\"funding\":{\"value\":" + (lockAmt - 1))))
    line("a spec whose funding value is off by one is refused", r2e.code == 1 && r2e.err.contains("funding value"), r2e.err)
    val r2f = signRun(lS, Seq(relayY0, pauseY0), Seq(fundY), Y + 1)
    line("an input box missing from the boxes file is refused", r2f.code == 1 && r2f.err.contains("input of the spec"), r2f.err)

    // ================= 3. short funding; a token box =================
    println("\n== Funding: short, and a box holding another token ==")
    val small = payerBox("small", 10 * COIN, Y)
    val r3 = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(small), Y + 1)
    line("short funding: refused, nothing printed", r3.code == 1 && r3.out.isEmpty && r3.err.contains("funding is short"), r3.err)
    val prize = hex(Blake2b256("TEST valuable token".getBytes))
    val tokBox = payerBox("token box", 400 * COIN, Y, Seq((prize, 7L)))
    val r3a = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(tokBox, small), Y + 1)
    line("a box holding another token is not used by default (refused as short)", r3a.code == 1 && r3a.err.contains("allowTokenFunding"), r3a.err)
    val r3b = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(tokBox, small), Y + 1, extra = Seq("allowTokenFunding=yes"))
    line("with allowTokenFunding=yes: signed", r3b.code == 0, r3b.err)
    line("  every unit of the other token reaches the change, none burned", r3b.tx.exists(tx => toks(tx.outputs.last.additionalTokens) == Seq((prize, 7L)) &&
      hex(tx.outputs.last.ergoTree.bytes) == payerHex) && tokensBalanced(r3b, Seq(vault0, tokBox, small)))
    val v3 = reverify(r3b, Seq(vault0, tokBox, small), Seq(relayY0, pauseY0), Y + 1); line("  decoded, every input verifies again", v3._1, v3._2)
    val r3c = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(tokBox, fundY), Y + 1)
    line("a token box beside a clean one: the clean one is chosen, the token box untouched", r3c.code == 0 &&
      r3c.tx.exists(tx => !tx.inputs.exists(i => hex(i.boxId) == hex(tokBox.id)) && tx.outputs.forall(o => o.additionalTokens.isEmpty || toks(o.additionalTokens).forall(_._1 != prize))))
    val stranger = payerBox("stranger", 500 * COIN, Y, tree = recTree)
    val r3d = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(stranger), Y + 1)
    line("a funding box not under payerTree is refused", r3d.code == 1 && r3d.err.contains("not under payerTree"), r3d.err)

    // ================= 3b. fundTokens, and expect=refuse with nothing to refuse =================
    println("\n== fundTokens: required, and equal to the spec's token need ==")
    val r3e = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 1, fundToks = Some("-"))
    line("fundTokens left out: refused", r3e.code == 1 && r3e.err.contains("fundTokens is needed"), r3e.err)
    val r3f = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY, tokBox), Y + 1, fundToks = Some(s"$prize:7"))
    line("fundTokens naming a token the spec does not need: refused", r3f.code == 1 && r3f.err.contains("is not the spec's token need"), r3f.err)
    val r3g = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 1, fundToks = Some(s"$prize:7,$prize:7"))
    line("fundTokens naming a token twice: refused", r3g.code == 1 && r3g.err.contains("named twice"), r3g.err)
    // A spec that asks the funding for an unrelated token the payer holds (its outputs carry it to a stranger).
    val strangerTree = ErgoTree.fromSigmaBoolean(ProveDlog(DLogProverInput(BigInt(777).bigInteger).publicImage.value))
    val prizeSpec = s"""{"action":"split","chain":"yolo","height":${Y + 1},"expect":"accept","interpreter":{"inputs":[]},"permanentlyLocked":0,"contractInputs":0,
      "inputs":[],"dataInputs":[],"outputs":[{"value":1000000,"ergoTree":"${hex(strangerTree.bytes)}","creationHeight":${Y + 1},"assets":[{"tokenId":"$prize","amount":7}],"additionalRegisters":{}}],
      "funding":{"value":1000000,"tokens":[{"tokenId":"$prize","amount":7}]}}"""
    val r3h = signRun(lS, Seq(), Seq(fundY, tokBox), Y + 1, specText = Some(prizeSpec), fundToks = Some(""))
    line("a spec asking the funding for an unrelated token, fundTokens empty: refused, nothing printed",
      r3h.code == 1 && r3h.out.isEmpty && r3h.err.contains("is not the spec's token need"), r3h.err)
    val r3i = signRun(lS, Seq(), Seq(tokBox, fundY), Y + 1, specText = Some(prizeSpec), fundToks = Some(""), extra = Seq("allowTokenFunding=yes"))
    line("  the same with allowTokenFunding=yes: still refused (fundTokens is the gate, not the box choice)", r3i.code == 1 && r3i.err.contains("is not the spec's token need"), r3i.err)
    val emptyRefuse = prizeSpec.replace("\"expect\":\"accept\"", "\"expect\":\"refuse\"").replace(",\"assets\":[{\"tokenId\":\"" + prize + "\",\"amount\":7}]", ",\"assets\":[]")
      .replace("\"tokens\":[{\"tokenId\":\"" + prize + "\",\"amount\":7}]", "\"tokens\":[]")
    val r3j = signRun(lS, Seq(), Seq(fundY), Y + 1, specText = Some(emptyRefuse), fundToks = Some(""))
    line("expect=refuse with no contract input (a valid split relabelled): refused, never printed check-only",
      r3j.code == 1 && r3j.out.isEmpty && r3j.err.contains("no contract input"), r3j.err)

    // ================= 3c. verifyTx: each final check fails on its own =================
    println("\n== verifyTx: every final check refuses a transaction tampered for it ==")
    def boxesOf(ids: Seq[String], pool: Seq[ErgoBox]): IndexedSeq[ErgoBox] = ids.map(i => pool.find(b => hex(b.id) == i).get).toIndexedSeq
    def insOf(tx: ErgoLikeTransaction, pool: Seq[ErgoBox]) = boxesOf(tx.inputs.map(i => hex(i.boxId)), pool)
    def dataOf(tx: ErgoLikeTransaction, pool: Seq[ErgoBox]) = boxesOf(tx.dataInputs.map(i => hex(i.boxId)), pool)
    def vt(tx: ErgoLikeTransaction, ins: IndexedSeq[ErgoBox], data: IndexedSeq[ErgoBox], h1: Int, rules: PegSign.TxRules, id: Option[String] = None): Either[String, PegSign.Verified] =
      Try(PegSign.verifyTx(tx, ins, data, h1, rules, id.getOrElse(tx.id: String))) match {
        case Success(v) => Right(v); case Failure(PegSign.SignError(m)) => Left(m); case Failure(e) => Left("THREW " + e) }
    def refusedFor(name: String, r: Either[String, PegSign.Verified], words: String): Unit =
      line(name, r.left.exists(_.contains(words)), r.fold(identity, _ => "ACCEPTED"))
    def cand(o: ErgoBoxCandidate, value: Long, ts: Option[Seq[(String, Long)]] = None): ErgoBoxCandidate =
      new ErgoBoxCandidate(value, o.ergoTree, o.creationHeight, ts.map(mkToks).getOrElse(o.additionalTokens), o.additionalRegisters)
    def withOuts(tx: ErgoLikeTransaction, f: IndexedSeq[ErgoBoxCandidate] => IndexedSeq[ErgoBoxCandidate]) = new ErgoLikeTransaction(tx.inputs, tx.dataInputs, f(tx.outputCandidates))
    // output i takes d more, the change d less: value still balanced
    def shift(tx: ErgoLikeTransaction, i: Int, d: Long) = withOuts(tx, os => os.indices.map(k =>
      if (k == i) cand(os(k), os(k).value + d) else if (k == os.size - 1) cand(os(k), os(k).value - d) else os(k)))
    val lockTx = r2.tx.get; val lockIns = insOf(lockTx, Seq(vault0, fundY)); val lockData = dataOf(lockTx, Seq(relayY0, pauseY0))
    val lockRules = PegSign.TxRules(payerTree, 1000000L, 0, 1, false, Seq("Vault"), lS.spec.costLimit, "yolo", None, None, Y + 2, Seq())
    val ctl = vt(lockTx, lockIns, lockData, Y + 2, lockRules)
    line("verifyTx: the signed lock, as printed, passes", ctl.isRight, ctl.left.getOrElse(""))
    val ip = lockTx.inputs(1); val pb = ip.spendingProof.proof.clone(); pb(10) = (pb(10) ^ 1).toByte
    val tampered = new ErgoLikeTransaction(lockTx.inputs.updated(1, Input(ip.boxId, ProverResult(pb, ip.spendingProof.extension))), lockTx.dataInputs, lockTx.outputCandidates)
    refusedFor("verifyTx: one byte of the payer's proof flipped: refused", vt(tampered, lockIns, lockData, Y + 2, lockRules), "input 1: the verifier")
    val tokTx = r3b.tx.get; val tokIns = insOf(tokTx, Seq(vault0, tokBox, small))
    val burnt = withOuts(tokTx, os => os.init :+ cand(os.last, os.last.value, Some(Seq())))
    refusedFor("verifyTx: the other token dropped from the change (burned): refused", vt(burnt, tokIns, dataOf(tokTx, Seq(relayY0, pauseY0)), Y + 2, lockRules), s"token $prize: 7 in, 0 out")
    val unbalanced = withOuts(lockTx, os => os.init :+ cand(os.last, os.last.value - 1))
    refusedFor("verifyTx: the change one nanoERG short (value unbalanced): refused", vt(unbalanced, lockIns, lockData, Y + 2, lockRules), "value in is not value out")
    val lowFee = shift(lockTx, lockTx.outputCandidates.size - 2, 500L - 1000000L)
    refusedFor("verifyTx: a fee of 500 (below the least fee): refused", vt(lowFee, lockIns, lockData, Y + 2, lockRules.copy(fee = 500L)), "fee: 500 is outside")
    refusedFor("verifyTx: a fee of 0.2 coin (above the sanity bound): refused", vt(lockTx, lockIns, lockData, Y + 2, lockRules.copy(fee = 200000000L)), "fee: 200000000 is outside")
    refusedFor("verifyTx: the fee output not holding the stated fee: refused", vt(shift(lockTx, lockTx.outputCandidates.size - 2, 1L), lockIns, lockData, Y + 2, lockRules), "the fee output")
    refusedFor("verifyTx: a contract input under the payer's own script: refused", vt(lockTx, lockIns, lockData, Y + 2, lockRules.copy(payerTree = vault0.ergoTree)), "under the payer's own script")
    val fullCost = ctl.map(_.txCost).getOrElse(0L)
    refusedFor("verifyTx: cost one above the limit: refused", vt(lockTx, lockIns, lockData, Y + 2, lockRules.copy(costLimit = fullCost - 1)), "transaction cost")
    refusedFor("verifyTx: size above the limit: refused", vt(lockTx, lockIns, lockData, Y + 2, lockRules.copy(maxTxBytes = 100)), "bytes, above 100")
    refusedFor("verifyTx: an id that is not the hash of the message: refused", vt(lockTx, lockIns, lockData, Y + 2, lockRules, Some("00" * 32)), "not the hash of its message")
    refusedFor("verifyTx: an output under the per-byte minimum: refused", vt(shift(lockTx, 0, 1000L - lockTx.outputCandidates(0).value), lockIns, lockData, Y + 2, lockRules), "output 0 holds 1000, below")
    refusedFor("verifyTx: a transaction marked expect=refuse that the verifier accepts: refused", vt(lockTx, lockIns, lockData, Y + 2, lockRules.copy(expectRefuse = true, refuseTo = Y + 3)), "ACCEPTS contract input 0")
    refusedFor("verifyTx: input boxes that are not the transaction's: refused", vt(lockTx, lockIns.reverse, lockData, Y + 2, lockRules), "not the transaction's inputs")

    // ================= 4. Ergo: a Pool start (mint, wYOLO from the payer, confirmLocked) =================
    println("\n== Ergo: start-pool, minting the Pool NFT, wYOLO brought by the payer, 1 ERG locked for good ==")
    val pS = startPool(poolC, poolNft, wyolo, SUPPLY, COIN, E, SUPPLY, Some(poolNft), Opts(confirmLocked = Some(COIN)))
    val bigE = payerBox("big ergo", 5 * COIN, E - 3)
    val r4 = signRun(pS, Seq(), Seq(mintPoolBox, wyoloBox, bigE), E, fee = 2000000L)
    line("start-pool without confirmLocked: refused", r4.code == 1 && r4.err.contains("confirmLocked"), r4.err)
    val r4b = signRun(pS, Seq(), Seq(mintPoolBox, wyoloBox, bigE), E, fee = 2000000L, extra = Seq(s"confirmLocked=${COIN - 1}"))
    line("start-pool with confirmLocked one nano off: refused", r4b.code == 1 && r4b.err.contains("confirmLocked"), r4b.err)
    val r4c = signRun(pS, Seq(), Seq(mintPoolBox, wyoloBox, bigE), E, fee = 2000000L, extra = Seq(s"confirmLocked=$COIN"))
    line("start-pool with confirmLocked: signed", r4c.code == 0, r4c.err)
    val v4 = reverify(r4c, Seq(mintPoolBox, wyoloBox, bigE), Seq(), E); line("  decoded, every input verifies again", v4._1, v4._2)
    line("  the Pool holds the NFT and the whole wYOLO supply; tokens balanced", r4c.tx.exists(tx => toks(tx.outputs(0).additionalTokens) == Seq((poolNft, 1L), (wyolo, SUPPLY))) &&
      tokensBalanced(r4c, Seq(mintPoolBox, wyoloBox, bigE), Some(poolNft)))
    line("  payer net outflow: the Pool's 1 ERG plus the fee; wYOLO out of the payer", ledgerLong(r4c, "payerNetOutflow") == COIN + 2000000L &&
      r4c.json.exists(_.hcursor.downField("ledger").downField("payerTokensIn").downField(wyolo).as[Long].toOption.contains(SUPPLY)), ledgerLong(r4c, "payerNetOutflow").toString)
    val pool0 = r4c.tx.get.outputs(0)

    // ================= 5. claim, and a second claim the node must refuse =================
    println("\n== Ergo: claim lock 0, then the same claim again (expect=refuse, check-only) ==")
    val other = compile("{ sigmaProp(HEIGHT > 1) }")
    def proveIn(src: ErgoBox, base: H, depth: Int, relayTree: ErgoTree, nft: String, value: Long): (H, Array[Byte], ErgoBox, State) = {
      val neighbours = (1 to 12).map { i =>
        val nb = new ErgoBox(1000000L * i, other, tokens(), Map(), scorex.util.bytesToId(Blake2b256(s"n$i".getBytes)), 0.toShort, 1)
        (nb.id.asInstanceOf[Array[Byte]], boxBytes(nb)) }
      val entries = neighbours.take(6) ++ Seq((src.id.asInstanceOf[Array[Byte]], boxBytes(src))) ++ neighbours.drop(6)
      val root = prover(entries).digest
      val hd = rebuilt(base, bs => { System.arraycopy(root, 0, bs, 97, 33); bs })
      val cum = BigInt("987654321987654321")
      val st = start(hd.id, hd.height.toLong, hd.nBits, cum).copy(tipWork = cum + hd.diff * depth)
      val relay = new ErgoBox(value, relayTree, mkToks(Seq((nft, 1L))), st.registers, scorex.util.bytesToId(Blake2b256(("relay at " + hex(hd.id)).getBytes)), 0.toShort, 100)
      (hd, lookupProof(prover(entries), src.id.asInstanceOf[Array[Byte]]), relay, st)
    }
    val yoloBase = H(proofRows(0)(0).toInt, unhex(proofRows(0)(1)), unhex(proofRows(0)(2)), "yolo")
    val (hd, proof, relayE, rst) = proveIn(vault1, yoloBase, 720, relayEC.tree, relayENft, 6 * COIN)
    val locks: Rows = Vector((key(0), Blake2b256(recTree.bytes) ++ RelayHarness.long8(lockAmt)))
    val cS = claim(pool0, Vector(), Vector(), relayE, rst, pauseE0, hd, boxBytes(vault1), locks, proof, 0, recTree, 1000000L, E + 10, Opts())
    val fundE = payerBox("fund ergo", 2 * COIN, E)
    val r5 = signRun(cS, Seq(pool0, relayE, pauseE0), Seq(fundE), E + 10, fee = 2000000L)
    line("claim lock 0: signed", r5.code == 0, r5.err)
    val v5 = reverify(r5, Seq(pool0, fundE), Seq(relayE, pauseE0), E + 10); line("  decoded, every input verifies again", v5._1, v5._2)
    line("  the payment holds exactly the lock's wYOLO; tokens balanced; payer pays the payment box and the fee",
      r5.tx.exists(tx => toks(tx.outputs(1).additionalTokens) == Seq((wyolo, lockAmt))) && tokensBalanced(r5, Seq(pool0, fundE)) &&
        ledgerLong(r5, "payerNetOutflow") == 1000000L + 2000000L, ledgerLong(r5, "payerNetOutflow").toString)
    val r5b = signRun(cS, Seq(pool0, relayE), Seq(fundE), E + 10, fee = 2000000L)
    line("claim with the pause box (data input 1) missing from the boxes file: refused", r5b.code == 1 && r5b.err.contains("data input of the spec"), r5b.err)
    val r5c = signRun(cS, Seq(pool0, relayE, pauseE0), Seq(fundE), E + 10, fee = 2000000L,
      specText = Some(json(cS).replace("\"assets\":[{\"tokenId\":\"" + poolNft + "\",\"amount\":1},{\"tokenId\":\"" + wyolo + "\",\"amount\":" + (SUPPLY - lockAmt) + "}]",
        "\"assets\":[{\"tokenId\":\"" + poolNft + "\",\"amount\":1},{\"tokenId\":\"" + wyolo + "\",\"amount\":" + (SUPPLY - lockAmt - 1) + "}]")))
    line("a claim spec edited to drop one wYOLO unit from the Pool: refused (it would reach the change)", r5c.code == 1 && r5c.err.contains("reach the change"), r5c.err)
    val pool1 = r5.tx.get.outputs(0)
    val paid: Rows = Vector((paidKey(key(0), locks(0)._2), locks(0)._2))
    val c2S = claim(pool1, paid, Vector(), relayE, rst, pauseE0, hd, boxBytes(vault1), locks, proof, 0, recTree, 1000000L, E + 11, Opts(expectRefuse = true))
    line("  the builder prints the second claim only as expect=refuse", c2S.printable && c2S.spec.opts.expectRefuse, c2S.whyNot)
    val r6 = signRun(c2S, Seq(pool1, relayE, pauseE0), Seq(fundE), E + 11, fee = 2000000L)
    line("second claim: printed, sendTo check-only", r6.code == 0 && str(r6, "sendTo") == "check-only", r6.err)
    val v6 = reverify(r6, Seq(pool1, fundE), Seq(relayE, pauseE0), E + 11, expectContractRefused = Set(0))
    line("  decoded: the Pool input (empty proof, its context variables) REFUSED; the P2PK input verifies", v6._1 &&
      r6.tx.exists(tx => tx.inputs(0).spendingProof.proof.isEmpty && tx.inputs(0).spendingProof.extension.values.size == 9), v6._2)
    line("  the signer's report names the refusal span", r6.err.contains("REFUSED by the verifier at every HEIGHT from"), r6.err.split("\n").find(_.contains("REFUSED")).getOrElse(""))
    val r6b = signRun(cS, Seq(pool0, relayE, pauseE0), Seq(fundE), E + 10, fee = 2000000L,
      specText = Some(json(cS).replace("\"expect\":\"accept\"", "\"expect\":\"refuse\"")))
    line("a valid claim relabelled expect=refuse: refused (the contract would accept it)", r6b.code == 1 && r6b.err.contains("provable"), r6b.err)

    // ================= 6. pause set: two of three keys =================
    println("\n== Pause set on YOLO: two of the three TEST pause keys ==")
    val psS = pauseSet(pauseY0, Y + 200, "yolo", Y + 2, 0, Opts())
    val fundP = payerBox("fund pause", 5 * COIN, Y)
    val r7 = signRun(psS, Seq(pauseY0), Seq(fundP), Y + 2, extra = Seq(s"pauseKeyFile=$pauseKF", "pauseUse=1,2"))
    line("pause set with keys 1 and 2: signed", r7.code == 0, r7.err)
    val v7 = reverify(r7, Seq(pauseY0, fundP), Seq(), Y + 2); line("  decoded, every input verifies again (the pause input carries a real 2-of-3 proof)",
      v7._1 && r7.tx.exists(_.inputs(0).spendingProof.proof.nonEmpty), v7._2)
    val r7b = signRun(psS, Seq(pauseY0), Seq(fundP), Y + 2, extra = Seq(s"pauseKeyFile=$pauseKF", "pauseUse=k2,k3"))
    line("pause set with keys k2 and k3 by label: signed and verified", r7b.code == 0 && reverify(r7b, Seq(pauseY0, fundP), Seq(), Y + 2)._1, r7b.err)
    val r7c = signRun(psS, Seq(pauseY0), Seq(fundP), Y + 2, extra = Seq(s"pauseKeyFile=$pauseKF", "pauseUse=1"))
    line("pause set with one key alone: refused", r7c.code == 1 && r7c.err.contains("exactly two"), r7c.err)
    val r7c2 = signRun(psS, Seq(pauseY0), Seq(fundP), Y + 2, extra = Seq(s"pauseKeyFile=$pauseKF", "pauseUse=k1,1"))
    line("pause set naming key 1 twice, by label and by key position: refused", r7c2.code == 1 && r7c2.err.contains("the same key"), r7c2.err)
    // And the interpreter itself: one key cannot produce the proof.
    val oneKey = Try {
      val d = psS.done; val ctx = PegSign.context(d.tx, d.ins, IndexedSeq(), 0, ContextExtension.empty, Y + 3, 1000000L)
      PegSign.prover(Seq(pauseKeys(0).secret)).prove(d.ins(0).ergoTree, ctx, d.tx.messageToSign).get }
    line("  the prover with one pause key cannot prove the pause input", oneKey.isFailure, oneKey.failed.map(e => PegSign.why(e)).getOrElse("proved!"))
    val r7d = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 1, extra = Seq(s"pauseKeyFile=$pauseKF", "pauseUse=1,2"))
    line("pause keys offered for a lock: refused (pause keys sign a pause set only)", r7d.code == 1 && r7d.err.contains("pause-set spec only"), r7d.err)
    line("no pause or payer secret in any pause output", noSecret(r7) && noSecret(r7b) && noSecret(r7c))

    // A pause set the node must refuse: the empty proof proves nothing (a node refuses a missing signature anyway), so
    // the prover with the two pause keys must fail at every HEIGHT of the span.
    val psFar = pauseSet(pauseY0, -2, "yolo", Y + 2, 0, Opts(expectRefuse = true))
    val r7e = signRun(psFar, Seq(pauseY0), Seq(fundP), Y + 2, extra = Seq(s"pauseKeyFile=$pauseKF", "pauseUse=1,2"))
    line("pause set to -2, expect=refuse: printed check-only", r7e.code == 0 && str(r7e, "sendTo") == "check-only", r7e.err.split("\n").filter(_.contains("REFUSED")).mkString(" / "))
    line("  the output says the refusal is established by the interpreter, not by the node's check",
      r7e.err.contains("established by the interpreter, not by the node's check") && r7e.out.contains("established by the interpreter"), r7e.err.split("\n").find(_.contains("prover")).getOrElse(""))
    // Keys that are no signers of this pause box cannot prove it either: that must not pass as a refusal by the contract.
    val otherKF = tmp.resolve("other.keys").toString; PegSign.runMain(Seq("keygen", s"keyFile=$otherKF", "n=3", "prefix=0"))
    val r7e2 = signRun(psFar, Seq(pauseY0), Seq(fundP), Y + 2, extra = Seq(s"pauseKeyFile=$otherKF", "pauseUse=1,2"))
    line("the same spec with two keys that are not this pause box's signers: refused, nothing printed",
      r7e2.code == 1 && r7e2.out.isEmpty && r7e2.err.contains("is not a signer of the pause box"), r7e2.err)
    val tipP = Y + 2; val h1P = tipP + 1
    val psNear = pauseSet(pauseY0, (tipP + 20160).toLong, "yolo", tipP, 0, Opts())
    val edited = json(psNear).replace("\"expect\":\"accept\"", "\"expect\":\"refuse\"")
      .replace(ser(LongConstant((tipP + 20160).toLong)), ser(LongConstant((h1P + 1 + 20160).toLong)))
    val r7f = signRun(psNear, Seq(pauseY0), Seq(fundP), tipP, extra = Seq(s"pauseKeyFile=$pauseKF", "pauseUse=1,2"), specText = Some(edited))
    line(s"a pause set the two keys can prove at HEIGHT ${h1P + 1} (not at $h1P), marked expect=refuse: refused, nothing printed",
      edited.contains(ser(LongConstant((h1P + 1 + 20160).toLong))) && r7f.code == 1 && r7f.out.isEmpty && r7f.err.contains(s"CAN prove contract input 0 at HEIGHT ${h1P + 1}"), r7f.err)

    // ================= 7. a mnemonic payer =================
    println("\n== A mnemonic payer (TEST phrase handed in through stdinRead) ==")
    val stdinBefore = PegSign.stdinRead
    PegSign.stdinRead = () => TEST_PHRASE + "\n"
    val w = PegSign.wallet("yes")
    val mTree = w.eip3.tree; val mAddr = PegSign.address(w.eip3.pk, 32)
    val (ca, oa, ea) = PegSign.runMain(Seq("addr", "mnemonicStdin=yes", "prefix=32"))
    line("addr: master and EIP-3 index 0 addresses, and nothing else", ca == 0 && oa.contains(mAddr) && oa.contains(PegSign.address(w.master.pk, 32)) &&
      !oa.contains("abandon") && !ea.contains("abandon"), oa.trim)
    val fundM = payerBox("fund mnemonic", 500 * COIN, Y, tree = mTree)
    val mKey = Seq("mnemonicStdin=yes", "prefix=32")
    val r8 = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundM), Y + 1, key = mKey :+ s"expectAddress=$mAddr", tree = hex(mTree.bytes))
    line("mnemonic payer whose EIP-3 address is expectAddress: signed", r8.code == 0, r8.err)
    val v8 = reverify(r8, Seq(vault0, fundM), Seq(relayY0, pauseY0), Y + 1); line("  decoded, every input verifies again", v8._1, v8._2)
    val wrongAddr = PegSign.address(payer.pk, 32)
    val r9 = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundM), Y + 1, key = mKey :+ s"expectAddress=$wrongAddr", tree = hex(mTree.bytes))
    line("mnemonic whose addresses are not expectAddress: refused", r9.code == 1 && r9.err.contains("not expectAddress"), r9.err)
    line("  the phrase is absent from every output of every mnemonic run", noSecret(r8) && noSecret(r9) && !oa.contains(TEST_PHRASE))
    // A phrase driven into error paths: a message that carries it past the length an error is cut to, a refused spec,
    // and a read that fails with the phrase in its message. It is absent from every output.
    val cut = PegSign.why(new RuntimeException("x" * 110 + " " + TEST_PHRASE))
    line("why(): a long message holding the phrase is scrubbed before it is cut (no fragment survives)",
      !cut.contains("TEST ab") && !cut.contains("abandon") && cut.contains("[secr"), cut.takeRight(40))
    // A phrase read over two lines with doubled spaces: the form it is normalised to is scrubbed too, not only its lines.
    val phrase2 = "TESTTWO cable dragon eager fabric galaxy hazard island jungle kettle ladder magnet"
    PegSign.stdinRead = () => "  TESTTWO cable  dragon\neager fabric galaxy hazard island jungle kettle ladder magnet\n"
    val w2 = Try(PegSign.wallet("yes"))
    val cut2 = PegSign.why(new RuntimeException("x " + phrase2))
    line("a phrase read over two lines with doubled spaces: its normalised form is scrubbed", w2.isSuccess && !cut2.contains("cable dragon") && !cut2.contains("magnet"), cut2.takeRight(60))
    PegSign.stdinRead = () => TEST_PHRASE + "\n"
    val r9d = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundM), Y + 1, key = mKey :+ s"expectAddress=$mAddr", tree = hex(mTree.bytes),
      specText = Some("{\"notes\": \"" + TEST_PHRASE + "\"}"))
    line("a refused spec with the phrase on standard input and in the spec file: no word of it in any output", r9d.code == 1 && noSecret(r9d), r9d.err)
    PegSign.stdinRead = () => throw new RuntimeException("TEST read failed: " + TEST_PHRASE)
    val r9e = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundM), Y + 1, key = mKey :+ s"expectAddress=$mAddr", tree = hex(mTree.bytes))
    line("a failing read whose message holds the phrase: refused, the message never shown", r9e.code == 1 && noSecret(r9e) && !r9e.err.contains("read failed"), r9e.err)
    PegSign.stdinRead = () => "TEST boom"
    val r9b = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundM), Y + 1, key = mKey :+ s"expectAddress=$mAddr", tree = hex(mTree.bytes))
    line("standard input that does not hold a mnemonic: refused, its text not echoed", r9b.code == 1 && !r9b.err.contains("boom"), r9b.err)
    PegSign.stdinRead = stdinBefore
    val r9c = signRun(lS, Seq(vault0, relayY0, pauseY0), Seq(fundY), Y + 1, key = Seq(s"keyFile=$payerKF", "mnemonicStdin=yes"))
    line("keyFile and mnemonicStdin together: refused", r9c.code == 1 && r9c.err.contains("not both"), r9c.err)

    // ================= 8. proof-check =================
    println("\n== proof-check: the builder's state lookup on a state proof ==")
    val (cp, op, _) = PegSign.runMain(Seq("proof-check", s"header=${hex(hd.bytes)}", s"box=${hex(boxBytes(vault1))}", s"proof=${hex(proof)}"))
    line("proof-check: the proof shows the Vault box in the header's state", cp == 0 && op.contains("\"ok\":true"), op.trim.take(120))
    val (cn, _, en) = PegSign.runMain(Seq("proof-check", s"header=${hex(hd.bytes)}", s"box=${hex(boxBytes(vault0))}", s"proof=${hex(proof)}"))
    line("proof-check: another box's bytes against the same proof is refused", cn == 1 && en.contains("does NOT show"), en)

    // The TEST key files and specs go with the temporary folder.
    Try(Files.walk(tmp).sorted(java.util.Comparator.reverseOrder[Path]()).forEach(p => Files.delete(p)))
    println(s"\nTOTAL: $pass passed, $fail failed")
    if (fail > 0) sys.exit(1)
  }
}
