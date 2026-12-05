// PegBuildSelfTest: a whole round trip through PegBuild's own spec-building functions, with no chain. The real Ergo and
// YOLO headers in harness/ feed the relays; the Vault, the Pool and the pause boxes are synthetic. Each spec's first
// output is turned into a box (a made-up transaction id) and spent by the next spec, so every step builds on the last.
// A claim or a release needs the other side's box in that chain's state: as in PegHarness, the box is put among
// neighbours in a state tree, and a real header gets that state root (its id is then the hash of the edited bytes).
// The relay read in a claim or release holds that header with a chosen amount of work on top of it.
// Every printable spec is also read back from its JSON (what the signer reads) and rebuilt box by box.
//
// Run from harness/:
//   scala-cli --power run --server=false --offline --main-class PegBuildSelfTest RelayHarness.scala PegHarness.scala live/PegBuild.scala live/PegBuildSelfTest.scala -- .. ergo-headers-fork.txt yolo-headers-run.txt yolo-state-proofs.txt

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R7, R8, R9}
import scorex.crypto.hash.Blake2b256
import sigma.VersionContext
import sigma.ast._
import sigma.serialization.{ErgoTreeSerializer, ValueSerializer}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.interpreter.ProverInterpreter
import scala.io.Source
import scala.util.{Failure, Success, Try}
import RelayHarness.{H, Rec, State, compile, hex, unhex, long8, load, prover, lookupProof, rebuilt, start, startAt, tokens}
import PegBuild._

object PegBuildSelfTest {
  def line(name: String, expectAccept: Boolean, ok: Boolean, cost: Long, why: String): Unit = {
    if (ok) RelayHarness.pass += 1 else RelayHarness.fail += 1
    println(f"${if (ok) "PASS" else "FAIL"} | ${if (expectAccept) "accept" else "reject"} | $name%-66s | cost $cost%6d | $why")
  }
  def fact(name: String, ok: Boolean, why: String = ""): Unit = {
    if (ok) RelayHarness.pass += 1 else RelayHarness.fail += 1
    println(f"${if (ok) "PASS" else "FAIL"} | holds  | $name%-66s | $why")
  }

  // ---------- reading a spec back from its JSON, as the signer does ----------
  type Obj = scala.collection.Map[String, Any]
  class JsonReader(s: String) {
    var i = 0
    def ws(): Unit = while (i < s.length && " \t\n\r".indexOf(s(i)) >= 0) i += 1
    def expect(c: Char): Unit = { require(i < s.length && s(i) == c, s"json: '$c' expected at $i"); i += 1 }
    def str(): String = {
      expect('"'); val sb = new StringBuilder
      while (s(i) != '"') {
        if (s(i) == '\\') { i += 1; s(i) match {
          case 'n' => sb += '\n'; case 't' => sb += '\t'; case 'r' => sb += '\r'
          case 'u' => sb += Integer.parseInt(s.substring(i + 1, i + 5), 16).toChar; i += 4
          case c => sb += c }; i += 1 }
        else { sb += s(i); i += 1 }
      }
      i += 1; sb.toString
    }
    def value(): Any = { ws(); s(i) match {
      case '{' => i += 1; val m = scala.collection.mutable.LinkedHashMap[String, Any](); ws()
        if (s(i) == '}') i += 1
        else { var go = true; while (go) { ws(); val k = str(); require(!m.contains(k), s"json: key $k twice"); ws(); expect(':'); m(k) = value(); ws()
          if (s(i) == ',') i += 1 else { expect('}'); go = false } } }
        m
      case '[' => i += 1; val v = scala.collection.mutable.ArrayBuffer[Any](); ws()
        if (s(i) == ']') i += 1
        else { var go = true; while (go) { v += value(); ws(); if (s(i) == ',') i += 1 else { expect(']'); go = false } } }
        v.toVector
      case '"' => str()
      case 't' => require(s.startsWith("true", i)); i += 4; true
      case 'f' => require(s.startsWith("false", i)); i += 5; false
      case 'n' => require(s.startsWith("null", i)); i += 4; null
      case _ => val b = i; while (i < s.length && "-+0123456789.eE".indexOf(s(i)) >= 0) i += 1; BigDecimal(s.substring(b, i))
    } }
  }
  def parseJson(s: String): Any = { val r = new JsonReader(s); val v = r.value(); r.ws(); require(r.i == s.length, "json: text after the value"); v }
  def obj(v: Any): Obj = v.asInstanceOf[Obj]
  def arr(v: Any): Vector[Any] = v.asInstanceOf[Vector[Any]]
  def num(v: Any): Long = v.asInstanceOf[BigDecimal].toLongExact
  var roundTrips = 0; var roundTripFails = Seq[String]()
  // Rebuild every output from the JSON text alone and require it byte-equal to the spec's own; rebuild every input's
  // extension and require it equal to the spec's variables; require the data inputs in order.
  def rt(b: Built): Boolean = {
    val s = b.spec
    val ok = Try {
      val j = obj(parseJson(json(b)))
      val outs = arr(j("outputs"))
      val outsOk = outs.size == s.outs.size && outs.zip(s.outs).zipWithIndex.forall { case ((ov, c), i) =>
        val o = obj(ov)
        val t = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(unhex(o("ergoTree").toString))
        val assets = arr(o("assets")).map { a => val x = obj(a); (x("tokenId").toString, num(x("amount"))) }
        val regs = obj(o("additionalRegisters")).toSeq.map { case (n, v) =>
          (ErgoBox.registerByName(n).asInstanceOf[NonMandatoryRegisterId], ValueSerializer.deserialize(unhex(v.toString)).asInstanceOf[EvaluatedValue[_ <: SType]]) }
        regs.map(_._1).distinct.size == regs.size && {
          val cand = new ErgoBoxCandidate(num(o("value")), t, num(o("creationHeight")).toInt, mkToks(assets), regs.toMap)
          hex(boxBytes(toBox(cand, "round trip", i))) == hex(boxBytes(toBox(c, "round trip", i))) }
      }
      val ins = arr(j("inputs")); val nm = s.mint.size
      val insOk = ins.size == nm + s.ins.size &&
        s.mint.forall(m => obj(ins(0))("boxId") == m && obj(obj(ins(0))("extension")).isEmpty) &&
        ins.drop(nm).zip(s.ins).forall { case (iv, in) =>
          val x = obj(iv)
          val ext = obj(x("extension")).toSeq.map { case (k, v) => (k.toInt.toByte, ValueSerializer.deserialize(unhex(v.toString))) }.toMap
          x("boxId") == hex(in.box.id) && ext.keySet == in.vars.keySet && ext.forall { case (k, v) => hex(ValueSerializer.serialize(v)) == ser(in.vars(k)) } }
      val dataOk = arr(j("dataInputs")).map(d => obj(d)("boxId")) == s.data.map(d => hex(d.id))
      outsOk && insOk && dataOk
    }.getOrElse(false)
    roundTrips += 1; if (!ok) roundTripFails :+= s.action + " at " + s.height
    ok
  }

  // A spec made as wanted: printable, accepted (or, with wantAccept false, made with expect=refuse and refused), and
  // its JSON rebuilds to the same boxes.
  def built(name: String, wantAccept: Boolean)(f: => Built): Built = Try(f) match {
    case Success(b) =>
      val ok = b.printable && b.accepted == wantAccept && b.spec.opts.expectRefuse == !wantAccept
      val back = ok && rt(b)
      line(name, wantAccept, ok && back, b.cost, if (!ok) "NOT AS WANTED: " + b.whyNot.take(220) else if (!back) "JSON DOES NOT ROUND TRIP" else b.summary.take(160)); b
    case Failure(e) => line(name, wantAccept, false, -1, "builder error: " + e.getMessage); throw new RuntimeException("ABORT at: " + name, e)
  }
  // The builder refuses to make it, or makes it and will not print it.
  def refused(name: String)(f: => Any): Unit = Try(f) match {
    case Failure(e: BuildError) => line(name, false, true, 0, "builder refused: " + e.msg.replace("\n", " / ").take(150))
    case Failure(e) => line(name, false, false, -1, "unexpected error: " + e)
    case Success(b: Built) if !b.printable => line(name, false, true, b.cost, "not printed: " + b.whyNot.take(150))
    case Success(_) => line(name, false, false, 0, "made and printable; it should have been refused")
  }
  def because(b: Built, words: String): Unit =
    fact("  the builder's notes name it: '" + words + "'", b.spec.notes.exists(_.contains(words)), b.spec.notes.find(_.contains(words)).getOrElse("").take(120))
  var mined = 0
  def mine(b: Built, i: Int = 0): ErgoBox = { mined += 1; toBox(b.spec.outs(i), s"self-test transaction $mined", i) }
  def all(items: Seq[(String, Boolean)]): (Boolean, String) = { val bad = items.filterNot(_._2).map(_._1); (bad.isEmpty, if (bad.isEmpty) "all checks hold" else "failed: " + bad.mkString("; ")) }
  def withTree(b: ErgoBox, t: ErgoTree): ErgoBox = new ErgoBox(b.value, t, b.additionalTokens, b.additionalRegisters, b.transactionId, b.index, b.creationHeight)
  def withRegs(b: ErgoBox, regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]], tag: String): ErgoBox =
    new ErgoBox(b.value, b.ergoTree, b.additionalTokens, b.additionalRegisters ++ regs, scorex.util.bytesToId(Blake2b256(tag.getBytes)), 0.toShort, b.creationHeight)
  // A relay box with more work on top (R8, the tip's work), all else as it was.
  def withWork(relay: ErgoBox, extra: BigInt): ErgoBox = {
    val w = BigInt(regVal(relay, R8).get.asInstanceOf[sigma.data.CBigInt].wrappedValue)
    withRegs(relay, Map(R8 -> BigIntConstant((w + extra).bigInteger)), "more work " + hex(relay.id))
  }

  // Sign a pause set with test keys (5, 6 and 7 are PegHarness's signers) and verify the proof, in the built context.
  def signs(b: Built, ks: Seq[Int]): Boolean = Try {
    val d = b.done; val ctx = context(d, b.spec.data, 0, b.spec.height, b.spec.costLimit); val msg = d.tx.messageToSign
    val p = new ErgoLikeInterpreter() with ProverInterpreter {
      override type CTX = ErgoLikeContext; override val secrets = ks.map(k => DLogProverInput(BigInt(k).bigInteger)) }
    val proof = p.prove(d.ins(0).ergoTree, ctx, msg).get
    val v = new ErgoLikeInterpreter() { override type CTX = ErgoLikeContext }
    v.verify(d.ins(0).ergoTree, ctx, proof, msg).get._1
  }.getOrElse(false)

  // A relay state in which hd is buried under n records past it, the last with depth times hd's difficulty on top.
  def bury(st: State, hd: H, n: Int, depth: Int): State = {
    val base = st.recs(hex(hd.id)); var s = st; var parent = base
    for (i <- 1 to n) {
      val id: Array[Byte] = Blake2b256(s"self-test child $i of ${hex(hd.id)}".getBytes)
      val work = if (i == n) base.cumWork + hd.diff * depth else parent.cumWork + hd.diff
      val r = Rec(id, parent.height + 1, parent.nBits, parent.chain :+ ((id, long8(parent.height + 1))), work)
      s = State(s.recs + (hex(id) -> r), s.order :+ hex(id), r.chainDigest, r.height.toInt, id, work)
      parent = r
    }
    s
  }

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    import PegHarness.{vaultNft, poolNft, relayYNft, relayENft, wyolo, pauseNft, signers, SUPPLY}
    val pauseYNft = pauseNft; val pauseENft: Array[Byte] = Blake2b256("pause nft ergo".getBytes)   // a pause NFT per chain
    val dir = args(0)
    val ergo = loadHeaders(Seq(args(1))); val yolo = loadHeaders(Seq(args(2)))
    val proofRows = Source.fromFile(args(3)).getLines().filter(_.trim.nonEmpty).map(_.trim.split(" ")).toVector
    def e(h: Int, tag: String = "main"): H = ergo.find(x => x.height == h && x.tag == tag).get
    def y(h: Int): H = yolo.find(_.height == h).get
    def same(a: ErgoTree, b: ErgoTree): Boolean = java.util.Arrays.equals(a.bytes, b.bytes)

    // ================= 1. compile =================
    println("== Compile: the whitelist, by constant name, pinned to the reviewed contracts ==")
    val keys = signers.map(g => hex(g.getEncoded.toArray))
    val vaultArgs = Map("RELAY_NFT" -> hex(relayYNft), "POOL_NFT" -> hex(poolNft), "PAUSE_NFT" -> hex(pauseYNft))
    val poolArgs = Map("RELAY_NFT" -> hex(relayENft), "VAULT_NFT" -> hex(vaultNft), "PAUSE_NFT" -> hex(pauseENft))
    def pauseArgs(w: String) = Map("MAX_PAUSE_BLOCKS" -> w, "SIGNER_1" -> keys(0), "SIGNER_2" -> keys(1), "SIGNER_3" -> keys(2))
    val vaultC = compileFile(dir, "vault_v0.es", vaultArgs); val poolC = compileFile(dir, "pool_v0.es", poolArgs)
    val pauseYC = compileFile(dir, "pause_v0.es", pauseArgs("20160L")); val pauseEC = compileFile(dir, "pause_v0.es", pauseArgs("5040L"))
    val relayFiles = RELAY_Y_FILES ++ RELAY_E_FILES
    val relays = relayFiles.map(f => f -> compileFile(dir, f, Map())).toMap
    // The trees PegHarness builds from the same ids, by replacing the zero ids in order of appearance.
    val zeros = "\"" + ("0" * 64) + "\""
    def byOrder(file: String, a: Array[Byte], b: Array[Byte], p: Array[Byte]): ErgoTree =
      compile(Seq(a, b, p).foldLeft(Source.fromFile(dir + "/" + file).mkString)((x, id) => x.replaceFirst(zeros, "\"" + hex(id) + "\"")))
    def pauseByOrder(w: Long): ErgoTree =
      compile(keys.foldLeft(Source.fromFile(dir + "/pause_v0.es").mkString.replace("MAX_PAUSE_BLOCKS", w + "L"))((x, k) => x.replaceFirst(PLACEHOLDER_KEY, k)))
    fact(s"vault_v0 by name: PegHarness's tree (${vaultC.tree.bytes.length} bytes), ids only differ", same(vaultC.tree, byOrder("vault_v0.es", relayYNft, poolNft, pauseYNft)) && !vaultC.testOnly)
    fact(s"pool_v0 by name: PegHarness's tree (${poolC.tree.bytes.length} bytes), ids only differ", same(poolC.tree, byOrder("pool_v0.es", relayENft, vaultNft, pauseENft)) && !poolC.testOnly)
    fact(s"pause_v0 YOLO by name: PegHarness's tree (${pauseYC.tree.bytes.length} bytes)", same(pauseYC.tree, pauseByOrder(20160L)))
    fact(s"pause_v0 Ergo by name: PegHarness's tree (${pauseEC.tree.bytes.length} bytes)", same(pauseEC.tree, pauseByOrder(5040L)))
    for (f <- relayFiles) { val c = relays(f)
      fact(s"$f, no argument: the file's own tree (${c.tree.bytes.length} bytes, ${c.hash.take(12)}..)", c.asIs.exists(t => same(t, c.tree)) && !c.testOnly) }
    // The README's table: the files as they stand, every placeholder left in place (the README must show these hashes).
    val readme = Seq("vault_v0.es" -> "772005e3c369a8ce879666bc1584eaf05faa7ed5d1ef72196247b36f98ff5856",
      "pool_v0.es" -> "f2faa05cd19acdd95474e02f9b7a92c3aad188aba707cc6cfbb85af1a4f17528",
      "relay_y_v0.es" -> "98f814536a70f32545dd2e6d563a6ad9a3588ff2f77b9959dbb2ef4934e77a6f",
      "relay_y_batch_v0.es" -> "13744dc07771c2bece246065d05794436f77f3a59145bedc95a810d39c9eeffa",
      "relay_e_v0.es" -> "7d787c3975d4ab1e640ad6e9ce64dbd53ddeafb83c00fae1edec86b813cd910c",
      "relay_e_batch_v0.es" -> "c242b0a4179ca9cf08984893f0e6e66fe19aefc5cab045f50f33f13948632008",
      "relay_e_mainnet_v0.es" -> "3680e93cc0edc4b42cecb2b1ee091c317da36e84677f783f07c708a560a21056")
    val asIsOf = Map("vault_v0.es" -> vaultC, "pool_v0.es" -> poolC) ++ relays
    for ((f, h) <- readme) fact(s"$f as it stands: the README's hash ${h.take(12)}..", asIsOf(f).asIs.exists(t => hex(Blake2b256(t.bytes)) == h))
    fact("pause_v0 as it stands, 20160L and 5040L: the README's hashes 051ff9fc.., c8effe..",
      pauseYC.asIs.exists(t => hex(Blake2b256(t.bytes)) == "051ff9fc998ca0a2650c7a23f5e42a9c929924bb6bb7d14efc390bf51b3a6ae5") &&
      pauseEC.asIs.exists(t => hex(Blake2b256(t.bytes)) == "c8effeb2ae66632b2294d2c92b825c59e1815ecb980e9bea20f7ea01286059e5"))
    fact("every compile above matched its pin (PINNED), and the relay pins are the README's hashes",
      Seq(vaultC, poolC).forall(c => PINNED.get((c.file, None)).contains(c.pinHash)) &&
        PINNED.get(("pause_v0.es", Some("20160L"))).contains(pauseYC.pinHash) && PINNED.get(("pause_v0.es", Some("5040L"))).contains(pauseEC.pinHash) &&
        readme.filter(_._1.startsWith("relay")).forall { case (f, h) => PINNED.get((f, None)).contains(h) })
    refused("pause_v0: the placeholder key as SIGNER_1")(compileFile(dir, "pause_v0.es", pauseArgs("20160L") + ("SIGNER_1" -> PLACEHOLDER_KEY)))
    refused("pause_v0: SIGNER_2 equal to SIGNER_1")(compileFile(dir, "pause_v0.es", pauseArgs("20160L") + ("SIGNER_2" -> keys(0))))
    refused("pause_v0: SIGNER_3 left out")(compileFile(dir, "pause_v0.es", pauseArgs("20160L") - "SIGNER_3"))
    refused("pause_v0: a key that is not a compressed point")(compileFile(dir, "pause_v0.es", pauseArgs("20160L") + ("SIGNER_3" -> ("05" + keys(2).drop(2)))))
    refused("pause_v0: MAX_PAUSE_BLOCKS 1000L")(compileFile(dir, "pause_v0.es", pauseArgs("1000L")))
    refused("vault_v0: VAULT_NFT, which is not in this file")(compileFile(dir, "vault_v0.es", vaultArgs + ("VAULT_NFT" -> hex(vaultNft))))
    refused("vault_v0: MIN_DIFF, which is not on the whitelist")(compileFile(dir, "vault_v0.es", vaultArgs + ("MIN_DIFF" -> "5")))
    refused("vault_v0: PAUSE_NFT left out")(compileFile(dir, "vault_v0.es", vaultArgs - "PAUSE_NFT"))
    refused("vault_v0: the all-zero id")(compileFile(dir, "vault_v0.es", vaultArgs + ("POOL_NFT" -> ("0" * 64))))
    refused("vault_v0: two equal ids")(compileFile(dir, "vault_v0.es", vaultArgs + ("POOL_NFT" -> hex(relayYNft))))
    refused("relay_y_v0: FLOOR (a test floor is for the Relay E files only)")(compileFile(dir, "relay_y_v0.es", Map("FLOOR" -> "1L")))
    refused("relay_read_v0: SOURCE_HASH, which is not on the whitelist")(compileFile(dir, "relay_read_v0.es", Map("RELAY_NFT" -> hex(relayYNft), "SOURCE_HASH" -> hex(poolNft))))
    refused("a file that is not one of the nine")(compileFile(dir, "Compile6.scala", Map()))
    val vaultD = compileFile(dir, "vault_v0.es", vaultArgs + ("DEPTH" -> "6"))
    fact("vault_v0 with DEPTH 6: flagged changed tree, test only; the pin taken with the file's DEPTH", vaultD.testOnly && !same(vaultD.tree, vaultC.tree) && vaultD.pinHash == vaultC.pinHash)
    val vaultD30 = compileFile(dir, "vault_v0.es", vaultArgs + ("DEPTH" -> "30"))
    fact("vault_v0 with DEPTH 30, as the file has it: not flagged, same tree", !vaultD30.testOnly && same(vaultD30.tree, vaultC.tree))
    val meF = compileFile(dir, "relay_e_mainnet_v0.es", Map("FLOOR" -> "10000000L"))
    fact("relay_e_mainnet_v0 with FLOOR 0.01 ERG: flagged changed tree, test only", meF.testOnly && relayFloor(meF) == 10000000L)
    fact("compile command: the report names each change, the tree, its hash and the pinned marker-tree hash", run("compile", Map("dir" -> dir, "file" -> "vault_v0.es") ++ vaultArgs) match {
      case Left(t) => t.contains("RELAY_NFT") && t.contains("PAUSE_NFT") && t.contains(vaultC.hash) && t.contains(hex(vaultC.tree.bytes)) &&
        t.contains("blake2b256 " + PINNED(("vault_v0.es", None))); case _ => false })
    fact("compile report: MIN_DIFF left at 0 is named (vault_v0)", run("compile", Map("dir" -> dir, "file" -> "vault_v0.es") ++ vaultArgs) match {
      case Left(t) => t.contains("note: MIN_DIFF is 0: the burial and reward floors are off"); case _ => false })
    fact("compile report: REWARD at the file's value and MIN_DIFF at 0 are named (relay_y_v0)", run("compile", Map("dir" -> dir, "file" -> "relay_y_v0.es")) match {
      case Left(t) => t.contains("note: REWARD is 10000000L, the file's value") && t.contains("note: MIN_DIFF is 0"); case _ => false })

    // The pin: contract folders that differ from the reviewed files. Each is built here from the real files.
    def modDir(tag: String, file: String, edits: Seq[(String, String)]): String = {
      val d = java.nio.file.Files.createTempDirectory("peg-build-" + tag); d.toFile.deleteOnExit()
      for (f <- FILES) {
        val s0 = Source.fromFile(dir + "/" + f).mkString
        val s = if (f != file) s0 else edits.foldLeft(s0) { case (x, (a, b)) => require(RelayHarness.occursOnce(x, a), s"$tag: '$a' not found once"); x.replace(a, b) }
        java.nio.file.Files.write(d.resolve(f), s.getBytes("UTF-8")); d.resolve(f).toFile.deleteOnExit()
      }
      d.toString
    }
    refused("pin: a pool_v0.es with LIMIT raised to 9,000,000 coins")(compileFile(modDir("limit", "pool_v0.es",
      Seq("val LIMIT      = 10044000000000L" -> "val LIMIT      = 9000000000000000L")), "pool_v0.es", poolArgs))
    refused("pin: a vault_v0.es with SLACK 800000")(compileFile(modDir("slack", "vault_v0.es", Seq("val SLACK     = 80L" -> "val SLACK     = 800000L")), "vault_v0.es", vaultArgs))
    refused("pin: a vault_v0.es whose body swaps the uses of RELAY_NFT and POOL_NFT")(compileFile(modDir("swap", "vault_v0.es",
      Seq("val relayOk = relay.tokens(0)._1 == RELAY_NFT" -> "val relayOk = relay.tokens(0)._1 == POOL_NFT",
        "pool.tokens(0)._1 == POOL_NFT" -> "pool.tokens(0)._1 == RELAY_NFT")), "vault_v0.es", vaultArgs))
    refused("pin: a pause_v0.es that uses SIGNER_1 twice")(compileFile(modDir("signer", "pause_v0.es",
      Seq("proveDlog(SIGNER_2), proveDlog(SIGNER_3))" -> "proveDlog(SIGNER_2), proveDlog(SIGNER_1))")), "pause_v0.es", pauseArgs("20160L")))
    fact("pin: a vault_v0.es changed only in a comment compiles to the same tree (the pin is on the tree)", Try(compileFile(modDir("comment", "vault_v0.es",
      Seq("Every path: OUTPUTS(0) is this box's successor" -> "Every path: OUTPUTS(0) is this box's one successor")), "vault_v0.es", vaultArgs)).toOption.exists(c => same(c.tree, vaultC.tree)))
    // The compile command's two proofs, on their own.
    val vSrc0 = Source.fromFile(dir + "/vault_v0.es").mkString
    val vVals = Seq("RELAY_NFT", "POOL_NFT", "PAUSE_NFT").map(n => n -> vaultArgs(n))
    val (vSrc, vChanges) = substitute(vSrc0, vVals)
    val vMarkers = vVals.map { case (n, v) => (n, markerFor(n), v) }
    val vMarkerTree = compile(substitute(vSrc0, vMarkers.map(m => m._1 -> m._2))._1)
    val vLines = vChanges.map(_.line - 1).toSet
    fact("compile proofs: the real substitution passes both", Try(compileProof("vault_v0.es", vSrc0, vSrc, vLines, vaultC.tree.bytes, vMarkerTree.bytes, vMarkers)).isSuccess)
    refused("compile proofs: a source changed on a line that was not substituted")(compileProof("vault_v0.es", vSrc0,
      vSrc.replace("val SLACK     = 80L", "val SLACK     = 81L"), vLines, vaultC.tree.bytes, vMarkerTree.bytes, vMarkers))
    refused("compile proofs: one tree byte changed")({ val t = vaultC.tree.bytes.clone(); t(t.length - 1) = (t(t.length - 1) ^ 1).toByte
      compileProof("vault_v0.es", vSrc0, vSrc, vLines, t, vMarkerTree.bytes, vMarkers) })

    // ================= 2. start boxes =================
    println("\n== Start boxes, each minting its NFT, each against PegHarness's start checks ==")
    val Y = 10000; val E = 1925000   // a YOLO height and an Ergo height, both above their WINDOW
    def firstInput(b: Built): String = Try(obj(arr(obj(parseJson(json(b)))("inputs"))(0))("boxId").toString).getOrElse("")
    val vS = built("start: Vault with 1 YOLO, R7 (0, 0), the Vault NFT minted here", true)(startVault(vaultC, hex(vaultNft), COIN, Y, Some(hex(vaultNft))))
    fact("  the JSON's first input is the box whose id is the Vault NFT", firstInput(vS) == hex(vaultNft))
    val vault0 = mine(vS)
    val sv = all(PegHarness.startCheckSingle(boxBytes(vault0), vaultC.tree, Seq((hex(vaultNft), 1L)), COIN)); fact("  PegHarness.startCheckSingle on it", sv._1, sv._2)
    val pS = built("start: Pool with the whole wYOLO emission, the Pool NFT minted here", true)(
      startPool(poolC, hex(poolNft), hex(wyolo), SUPPLY, COIN, E, SUPPLY, Some(hex(poolNft)), Opts(confirmLocked = Some(COIN))))
    val pool0 = mine(pS)
    val sp = all(PegHarness.startCheckSingle(boxBytes(pool0), poolC.tree, Seq((hex(poolNft), 1L), (hex(wyolo), SUPPLY)), COIN)); fact("  PegHarness.startCheckSingle on it", sp._1, sp._2)
    fact("  the mint box is the spec's first input; funding brings only wYOLO", firstInput(pS) == hex(poolNft) && pS.done.fundTokens == Seq((hex(wyolo), SUPPLY)))
    fact("  JSON: permanentlyLocked is the Pool's 1 ERG", json(pS).contains("\"permanentlyLocked\":" + COIN))
    fact("  the notes ask the signer to confirm the NFT's and wYOLO's emission from the node",
      pS.spec.notes.exists(_.contains("emission amount is 1 (NFT)")) && pS.spec.notes.exists(_.contains("emission amount equals supply")))
    val pyS = built("start: pause box on YOLO (a week is 20160 blocks), its NFT minted here", true)(
      startPause(pauseYC, hex(pauseYNft), COIN, Y, "yolo", Some(hex(pauseYNft)), Opts()))
    val pauseY0 = mine(pyS)
    val sq = all(PegHarness.startCheckPause(boxBytes(pauseY0), pauseYC.tree)); fact("  PegHarness.startCheckPause on it", sq._1, sq._2)
    val peS = built("start: pause box on Ergo (a week is 5040 blocks), its own NFT minted here", true)(
      startPause(pauseEC, hex(pauseENft), COIN, E, "ergo", Some(hex(pauseENft)), Opts(confirmLocked = Some(COIN))))
    val pauseE0 = mine(peS)
    val sr = all(startCheckPauseFor(boxBytes(pauseE0), pauseEC.tree, hex(pauseENft), COIN)); fact("  the pause start checks with the Ergo pause NFT", sr._1, sr._2)
    val relayBuilt = scala.collection.mutable.Map[String, Built]()
    def relayStart(f: String, h: H, value: Long, height: Int, confirm: Option[Long] = None): ErgoBox = {
      val nft = if (RELAY_Y_FILES.contains(f)) relayYNft else relayENft
      val b = built(s"start: $f at ${h.height}, value $value, NFT minted here", true)(startRelay(relays(f), hex(nft), h, value, height, Some(hex(nft)), Opts(confirmLocked = confirm)))
      relayBuilt(f) = b
      val box = mine(b); val c = all(PegHarness.startCheckRelay(boxBytes(box), relays(f).tree, nft, h)); fact("  PegHarness.startCheckRelay on it", c._1, c._2); box
    }
    val ry0 = relayStart("relay_y_v0.es", e(1924816), COIN, Y); val ryb0 = relayStart("relay_y_batch_v0.es", e(1924816), COIN, Y)
    val re0 = relayStart("relay_e_v0.es", y(30), 6 * COIN, E); val reb0 = relayStart("relay_e_batch_v0.es", y(30), 6 * COIN, E)
    val rem0 = relayStart("relay_e_mainnet_v0.es", y(30), 5500000000L, E, Some(5500000000L))
    built("start: relay_e_mainnet_v0, test FLOOR 0.01 ERG, holding 0.02 ERG", true)(startRelay(meF, hex(relayENft), y(30), 20000000L, E, Some(hex(relayENft)), Opts()))
    refused("start: Relay E holding exactly its 5 ERG floor")(startRelay(relays("relay_e_v0.es"), hex(relayENft), y(30), 5 * COIN, E, Some(hex(relayENft)), Opts()))
    refused("start: Pool whose wYOLO is the Pool NFT")(startPool(poolC, hex(poolNft), hex(poolNft), SUPPLY, COIN, E, SUPPLY, Some(hex(poolNft)), Opts(confirmLocked = Some(COIN))))
    refused("start: Pool NFT minted from a box that is not its id")(startPool(poolC, hex(poolNft), hex(wyolo), SUPPLY, COIN, E, SUPPLY, Some(hex(wyolo)), Opts(confirmLocked = Some(COIN))))
    refused("start: Pool with a pre-minted NFT (no mintFrom)")(startPool(poolC, hex(poolNft), hex(wyolo), SUPPLY, COIN, E, SUPPLY, None, Opts(confirmLocked = Some(COIN))))
    refused("start: Vault with a pre-minted NFT (no mintFrom)")(startVault(vaultC, hex(vaultNft), COIN, Y, None))
    refused("start: pause box with a pre-minted NFT (no mintFrom)")(startPause(pauseYC, hex(pauseYNft), COIN, Y, "yolo", None, Opts()))
    refused("start: relay with a pre-minted NFT (no mintFrom)")(startRelay(relays("relay_y_v0.es"), hex(relayYNft), e(1924816), COIN, Y, None, Opts()))
    refused("start: Pool holding less than wYOLO's whole emission")(startPool(poolC, hex(poolNft), hex(wyolo), SUPPLY - 1, COIN, E, SUPPLY, Some(hex(poolNft)), Opts(confirmLocked = Some(COIN))))
    refused("start: Pool locking 1 ERG for good without confirmLocked")(startPool(poolC, hex(poolNft), hex(wyolo), SUPPLY, COIN, E, SUPPLY, Some(hex(poolNft)), Opts()))
    refused("start: Pool with confirmLocked one nano off")(startPool(poolC, hex(poolNft), hex(wyolo), SUPPLY, COIN, E, SUPPLY, Some(hex(poolNft)), Opts(confirmLocked = Some(COIN - 1))))
    refused("start: relay_e_mainnet_v0 locking 5.5 ERG without confirmLocked")(startRelay(relays("relay_e_mainnet_v0.es"), hex(relayENft), y(30), 5500000000L, E, Some(hex(relayENft)), Opts()))
    refused("start: Ergo pause box compiled with the YOLO week (P3e)")(startPause(pauseYC, hex(pauseENft), COIN, E, "ergo", Some(hex(pauseENft)), Opts(confirmLocked = Some(COIN))))
    // testValue=yes: a TEST pause box may start below the README's one coin (not a rule of pause_v0.es); without it nothing changes.
    val tvS = built("start: pause box on YOLO at 0.01 YOLO with testValue=yes (test only)", true)(
      startPause(pauseYC, hex(pauseYNft), COIN / 100, Y, "yolo", Some(hex(pauseYNft)), Opts(), testValue = true))
    fact("  the notes, the report and the JSON say: " + TEST_VALUE_NOTE,
      tvS.spec.notes.exists(_.contains(TEST_VALUE_NOTE)) && report(tvS).contains(TEST_VALUE_NOTE) && json(tvS).contains(TEST_VALUE_NOTE))
    fact("  its start checks are the pause start checks with only the value item changed", {
      val a = startCheckPauseFor(startOf(tvS.spec.outs(0)), pauseYC.tree, hex(pauseYNft), COIN).map(_._1)
      val b = tvS.checks.map(_._1).filter(_.startsWith("start check:"))
      a.size == 5 && b.size == 5 && a.init == b.init && a.last != b.last && b.last.contains("testValue=yes") })
    refused("start: pause box at 0.01 YOLO without testValue")(startPause(pauseYC, hex(pauseYNft), COIN / 100, Y, "yolo", Some(hex(pauseYNft)), Opts()))
    refused("start: pause box with testValue=yes below the per-byte minimum")(startPause(pauseYC, hex(pauseYNft), 1000L, Y, "yolo", Some(hex(pauseYNft)), Opts(), testValue = true))
    fact("  without testValue the one-coin pause start is the same spec as before",
      json(startPause(pauseYC, hex(pauseYNft), COIN, Y, "yolo", Some(hex(pauseYNft)), Opts())) == json(pyS) && !json(pyS).contains(TEST_VALUE_NOTE))
    def tvArgs(v: String) = pauseArgs("20160L") ++ Map("dir" -> dir, "chain" -> "yolo", "pauseNft" -> hex(pauseYNft), "value" -> (COIN / 100).toString,
      "height" -> Y.toString, "mintFrom" -> hex(pauseYNft), "testValue" -> v)
    fact("command line: start-pause with testValue=yes, the same spec", Try(run("start-pause", tvArgs("yes"))) match {
      case Success(Right(b)) => b.printable && json(b) == json(tvS) && rt(b); case _ => false })
    refused("command line: start-pause with testValue=no")(run("start-pause", tvArgs("no")))
    refused("command line: start-pause at 0.01 YOLO with no testValue key")(run("start-pause", tvArgs("yes") - "testValue") match { case Right(b) => b; case Left(t) => t })
    refused("start: Vault carrying an id compiled into the Vault")(startVault(vaultC, hex(poolNft), COIN, Y, Some(hex(poolNft))))
    refused("start: Vault below the least value per byte")(startVault(vaultC, hex(vaultNft), 1000L, Y, Some(hex(vaultNft))))
    // The start commands by the command line path: the same spec as the typed function's.
    def runSame(name: String, cmd: String, a: Map[String, String], typed: Built): Unit = fact(name, Try(run(cmd, a)) match {
      case Success(Right(b)) => b.printable && json(b) == json(typed) && rt(b); case other => false }, "")
    runSame("command line: start-vault, the same spec", "start-vault", vaultArgs ++ Map("dir" -> dir, "vaultNft" -> hex(vaultNft), "value" -> COIN.toString,
      "height" -> Y.toString, "mintFrom" -> hex(vaultNft)), vS)
    runSame("command line: start-pool, the same spec", "start-pool", poolArgs ++ Map("dir" -> dir, "poolNft" -> hex(poolNft), "wyolo" -> hex(wyolo),
      "supply" -> SUPPLY.toString, "emission" -> SUPPLY.toString, "value" -> COIN.toString, "height" -> E.toString, "mintFrom" -> hex(poolNft), "confirmLocked" -> COIN.toString), pS)
    runSame("command line: start-pause (Ergo), the same spec", "start-pause", pauseArgs("5040L") ++ Map("dir" -> dir, "chain" -> "ergo", "pauseNft" -> hex(pauseENft),
      "value" -> COIN.toString, "height" -> E.toString, "mintFrom" -> hex(pauseENft), "confirmLocked" -> COIN.toString), peS)
    runSame("command line: start-relay relay_y_v0, the same spec", "start-relay", Map("dir" -> dir, "file" -> "relay_y_v0.es", "relayNft" -> hex(relayYNft),
      "headers" -> args(1), "start" -> hex(e(1924816).id), "value" -> COIN.toString, "height" -> Y.toString, "mintFrom" -> hex(relayYNft)), relayBuilt("relay_y_v0.es"))
    // A start header whose ignored size byte is 1, its id the hash of the edited bytes: no child of it could ever be
    // recorded. The real header above is accepted.
    val size1 = rebuilt(e(1924816), bs => { bs(RelayHarness.sizeByteAt(bs)) = 1; bs })
    refused("start: relay_y_v0 on a header whose ignored size byte is 1 (not its canonical bytes)")(
      startRelay(relays("relay_y_v0.es"), hex(relayYNft), size1, COIN, Y, Some(hex(relayYNft)), Opts()))
    val size1File = { val f = java.nio.file.Files.createTempFile("peg-build-header", ".txt"); f.toFile.deleteOnExit()
      java.nio.file.Files.write(f, s"${size1.height} ${hex(size1.id)} ${hex(size1.bytes)}\n".getBytes); f.toString }
    fact("command line: start-relay naming that header: refused, its bytes are not its canonical serialisation", Try(run("start-relay",
      Map("dir" -> dir, "file" -> "relay_y_v0.es", "relayNft" -> hex(relayYNft), "headers" -> size1File, "start" -> hex(size1.id), "value" -> COIN.toString,
        "height" -> Y.toString, "mintFrom" -> hex(relayYNft)))) match { case Failure(e: BuildError) => e.msg.contains("not its canonical serialisation"); case _ => false })

    // ================= pair-check =================
    println("\n== pair-check: the six boxes, each under its file with the ids the others carry ==")
    val pairArgs = Map("dir" -> dir, "vaultNft" -> hex(vaultNft), "poolNft" -> hex(poolNft), "relayYNft" -> hex(relayYNft), "relayENft" -> hex(relayENft),
      "pauseYNft" -> hex(pauseYNft), "pauseENft" -> hex(pauseENft), "wyolo" -> hex(wyolo), "SIGNER_1" -> keys(0), "SIGNER_2" -> keys(1), "SIGNER_3" -> keys(2),
      "vault" -> hex(boxBytes(vault0)), "pauseY" -> hex(boxBytes(pauseY0)), "relayY" -> hex(boxBytes(ry0)), "relayYFile" -> "relay_y_v0.es",
      "pool" -> hex(boxBytes(pool0)), "pauseE" -> hex(boxBytes(pauseE0)), "relayE" -> hex(boxBytes(re0)), "relayEFile" -> "relay_e_v0.es")
    fact("pair-check of the six start boxes: every line PASS", Try(run("pair-check", pairArgs)) match {
      case Success(Left(t)) => t.contains("pair-check: all hold") && !t.contains("FAIL") && t.split("\n").count(_.startsWith("PASS")) == 16; case _ => false })
    val swappedTree = compileFile(dir, "vault_v0.es", Map("RELAY_NFT" -> hex(pauseYNft), "POOL_NFT" -> hex(poolNft), "PAUSE_NFT" -> hex(relayYNft))).tree
    val ergoPauseTree = compileFile(dir, "vault_v0.es", vaultArgs + ("PAUSE_NFT" -> hex(pauseENft))).tree
    val fakeRelayY = withTree(ry0, relays("relay_e_v0.es").tree)   // the Relay Y NFT under the Relay E script
    refused("pair-check: a Vault compiled with RELAY_NFT and PAUSE_NFT swapped (P3c)")(run("pair-check", pairArgs + ("vault" -> hex(boxBytes(withTree(vault0, swappedTree))))))
    refused("pair-check: a Vault compiled with the Ergo pause box's id")(run("pair-check", pairArgs + ("vault" -> hex(boxBytes(withTree(vault0, ergoPauseTree))))))
    refused("pair-check: the Relay Y box under relay_e_v0.es's script (P4)")(run("pair-check", pairArgs + ("relayY" -> hex(boxBytes(fakeRelayY)))))
    refused("pair-check: the relay file named for YOLO is a Relay E file")(run("pair-check", pairArgs + ("relayYFile" -> "relay_e_v0.es")))
    refused("pair-check: one pause NFT for both chains")(run("pair-check", pairArgs + ("pauseENft" -> hex(pauseYNft))))
    fact("pair-check by main: exit 0, the PASS lines on standard output", runMain("pair-check" +: pairArgs.toSeq.map { case (k, v) => k + "=" + v }) match {
      case (0, out, _) => out.contains("pair-check: all hold"); case _ => false })

    // ================= 3. relay updates, real headers =================
    println("\n== Relay updates with real headers ==")
    def up(name: String, box: ErgoBox, st: State, next: Seq[H], batch: Boolean, chain: String, h: Int, take: Long = 0, add: Long = 0, want: Boolean = true): (ErgoBox, State) = {
      var after = st
      val b = built(name, want) { val (x, s2) = relayUpdate(box, st, next, batch, chain, h, take, add, Opts(expectRefuse = !want)); after = s2; x }
      if (want) (mine(b), after) else (box, st)
    }
    // Relay Y, one header at a time, through the real fork at 1924818 and 1924819.
    val forkSeq = Seq(e(1924817), e(1924818, "orphan"), e(1924818), e(1924819), e(1924820))
    var (ry, ryS) = (ry0, startAt(e(1924816)))
    for ((h, i) <- forkSeq.zipWithIndex) { val r = up(s"Relay Y single: ${h.height} ${h.tag}", ry, ryS, Seq(h), false, "yolo", Y + 1 + i); ry = r._1; ryS = r._2 }
    fact("Relay Y single: the tip is 1924820, on the heavier branch", hex(ryS.tipId) == hex(e(1924820).id))
    fact("Relay Y single: start + recorded ids, rebuilt, match the box", Try(checkRelay(ry, rebuildRelay(ergo, hex(e(1924816).id), forkSeq.map(h => hex(h.id))), "relay")).isSuccess)
    refused("Relay Y single: a rebuild that leaves out the last header")(checkRelay(ry, rebuildRelay(ergo, hex(e(1924816).id), forkSeq.take(4).map(h => hex(h.id))), "relay"))
    // Relay Y, in batches, through the same fork.
    var (ryb, rybS) = (ryb0, startAt(e(1924816)))
    for ((bs, i) <- Seq(Seq(e(1924817), e(1924818, "orphan")), Seq(e(1924818)), Seq(e(1924819), e(1924820), e(1924821))).zipWithIndex) {
      val r = up(s"Relay Y batch of ${bs.size}: ${bs.map(h => h.height + (if (h.tag == "main") "" else " " + h.tag)).mkString(", ")}", ryb, rybS, bs, true, "yolo", Y + 1 + i)
      ryb = r._1; rybS = r._2 }
    fact("Relay Y batch: the tip is 1924821", hex(rybS.tipId) == hex(e(1924821).id))
    // Relay E, one at a time and in batches, on real YOLO headers.
    var (re, reS) = (re0, startAt(y(30)))
    for (h <- 31 to 34) { val r = up(s"Relay E single: $h", re, reS, Seq(y(h)), false, "ergo", E + h - 30); re = r._1; reS = r._2 }
    val rwd = up("Relay E single: 35, the relayer takes the 0.01 ERG reward (box holds 6 ERG)", re, reS, Seq(y(35)), false, "ergo", E + 5, take = 10000000L)
    re = rwd._1; reS = rwd._2
    up("Relay E single: 36, taking twice the reward (expect=refuse)", re, reS, Seq(y(36)), false, "ergo", E + 6, take = 20000000L, want = false)
    refused("Relay E single: 38, whose parent the relay does not hold")(relayUpdate(re, reS, Seq(y(38)), false, "ergo", E + 6, 0, 0, Opts()))
    refused("Relay E single: two headers in one transaction")(relayUpdate(re, reS, Seq(y(36), y(37)), false, "ergo", E + 6, 0, 0, Opts()))
    refused("Relay E single: chain=yolo given for a Relay E box (the chain is derived)")(relayUpdate(re, reS, Seq(y(36)), false, "yolo", E + 6, 0, 0, Opts())._1)
    refused("Relay E single: a relay box with an R9 (registers not exactly R4 to R8)")(
      relayUpdate(withRegs(re, Map(R9 -> ByteArrayConstant(Array[Byte](1))), "relay e with an R9"), reS, Seq(y(36)), false, "ergo", E + 6, 0, 0, Opts()))
    // R7 written item by item (one byte constant for each byte of the tip id): the same value, so the builder reads it.
    val reItems = withRegs(re, Map(R7 -> ConcreteCollection[SByte.type](reS.tipId.toIndexedSeq.map(b => ByteConstant(b): Value[SByte.type]), SByte)), "relay e, R7 item by item")
    val reItemsB = built("Relay E single: 36 from a relay box whose R7 holds the tip id item by item", true)(
      relayUpdate(reItems, reS, Seq(y(36)), false, "ergo", E + 6, 0, 0, Opts())._1)
    val reHonestB = relayUpdate(re, reS, Seq(y(36)), false, "ergo", E + 6, 0, 0, Opts())._1
    fact(s"  the box is ${boxBytes(reItems).length - boxBytes(re).length} bytes longer (${boxBytes(re).length} to ${boxBytes(reItems).length}); " +
      "the successor's R7 is a constant, its registers those built from the plain box",
      reItemsB.spec.outs(0).additionalRegisters(R7).isInstanceOf[Constant[_]] &&
        regsJson(reItemsB.spec.outs(0).additionalRegisters) == regsJson(reHonestB.spec.outs(0).additionalRegisters))
    val cli = Try(run("relay-update", Map("self" -> hex(boxBytes(re)), "chain" -> "ergo", "kind" -> "single", "headers" -> args(2),
      "start" -> hex(y(30).id), "done" -> (31 to 35).map(h => hex(y(h).id)).mkString(","), "next" -> hex(y(36).id), "height" -> (E + 6).toString)))
    fact("relay-update by the command line path, state rebuilt from start + done", cli match { case Success(Right(b)) => b.printable && b.accepted && rt(b); case _ => false })
    var (reb, rebS) = (reb0, startAt(y(30)))
    for ((rg, i) <- Seq(31 to 40, 41 to 60).zipWithIndex) { val r = up(s"Relay E batch of ${rg.size}: ${rg.head} to ${rg.last}", reb, rebS, rg.map(y), true, "ergo", E + 1 + i); reb = r._1; rebS = r._2 }
    fact("Relay E batch: the tip is 60 and 31 headers are held", hex(rebS.tipId) == hex(y(60).id) && rebS.recs.size == 31)
    var (rem, remS) = (rem0, startAt(y(30)))
    for (h <- 31 to 32) { val r = up(s"Relay E mainnet: $h, value kept", rem, remS, Seq(y(h)), false, "ergo", E + h - 30); rem = r._1; remS = r._2 }
    up("Relay E mainnet: 33, taking one nano out (expect=refuse)", rem, remS, Seq(y(33)), false, "ergo", E + 3, take = 1L, want = false)
    refused("Relay E mainnet: 33, adding 0.1 ERG for good without confirmLocked")(relayUpdate(rem, remS, Seq(y(33)), false, "ergo", E + 3, 0, 100000000L, Opts())._1)
    val remAdd = built("Relay E mainnet: 33, adding 0.1 ERG for good with confirmLocked", true)(relayUpdate(rem, remS, Seq(y(33)), false, "ergo", E + 3, 0, 100000000L,
      Opts(confirmLocked = Some(100000000L)))._1)
    fact("  JSON: permanentlyLocked is the 0.1 ERG added", json(remAdd).contains("\"permanentlyLocked\":100000000"))

    // ================= 4. the round trip =================
    println("\n== Round trip: lock, claim, return, release ==")
    val recTree = compile("{ sigmaProp(HEIGHT > 0) }")   // the recipient's script, on either chain
    val rec = Blake2b256(recTree.bytes)
    val yoloBase = H(proofRows(0)(0).toInt, unhex(proofRows(0)(1)), unhex(proofRows(0)(2)), "yolo"); val ergoBase = e(1924817)
    val other = compile("{ sigmaProp(HEIGHT > 1) }")
    def proveIn(src: ErgoBox, base: H, depth: Int, short: BigInt, relayFile: String, relayNft: Array[Byte], relayValue: Long): (H, Array[Byte], ErgoBox, State) = {
      val neighbours = (1 to 12).map { i =>
        val nb = new ErgoBox(1000000L * i, other, tokens(), Map(), scorex.util.bytesToId(Blake2b256(s"n$i".getBytes)), 0.toShort, 1)
        (nb.id.asInstanceOf[Array[Byte]], boxBytes(nb)) }
      val entries = neighbours.take(6) ++ Seq((src.id.asInstanceOf[Array[Byte]], boxBytes(src))) ++ neighbours.drop(6)
      val root = prover(entries).digest
      val hd = rebuilt(base, bs => { System.arraycopy(root, 0, bs, 97, 33); bs })
      val cum = BigInt("987654321987654321")
      val st = start(hd.id, hd.height.toLong, hd.nBits, cum).copy(tipWork = cum + hd.diff * depth - short)
      val relay = new ErgoBox(relayValue, relays(relayFile).tree, tokens(relayNft), st.registers,
        scorex.util.bytesToId(Blake2b256(("relay at " + hex(hd.id)).getBytes)), 0.toShort, 100)
      (hd, lookupProof(prover(entries), src.id.asInstanceOf[Array[Byte]]), relay, st)
    }
    var vault = vault0; var locks: Rows = Vector(); var vPaid: Rows = Vector()
    var pool = pool0; var returns: Rows = Vector(); var pPaid: Rows = Vector()
    var pauseY = pauseY0; var pauseE = pauseE0
    var pPaidN = Vector[Long](); var vPaidN = Vector[Long]()   // the numbers paid, in the order paid
    def peersY = Peers(ry, pauseY, hex(poolNft)); def peersE = Peers(re, pauseE, hex(vaultNft))
    def doLock(amount: Long, h: Int): Unit = {
      val b = built(s"lock ${locks.size}: ${amount / COIN} YOLO", true)(lock(vault, locks, vPaid, amount, recTree, h, Opts(), peersY))
      vault = mine(b); locks = locks :+ ((key(locks.size.toLong), rec ++ long8(amount)))
    }
    def doReturn(amount: Long, h: Int): Unit = {
      val b = built(s"return ${returns.size}: ${amount / COIN} wYOLO", true)(returnTo(pool, returns, pPaid, amount, recTree, h, Opts(), peersE))
      pool = mine(b); returns = returns :+ ((key(returns.size.toLong), rec ++ long8(amount)))
    }
    def claimSpec(n: Long, h: Int, o: Opts, short: BigInt = 0, self: Option[ErgoBox] = None, pz: Option[ErgoBox] = None, paid: Option[Rows] = None,
                  payValue: Long = 1000000L): Built = {
      val (hd, proof, relay, st) = proveIn(vault, yoloBase, 720, short, "relay_e_v0.es", relayENft, 6 * COIN)
      claim(self.getOrElse(pool), paid.getOrElse(pPaid), returns, relay, st, pz.getOrElse(pauseE), hd, boxBytes(vault), locks, proof, n, recTree, payValue, h, o)
    }
    def releaseSpec(n: Long, h: Int, o: Opts, short: BigInt = 0, self: Option[ErgoBox] = None, pz: Option[ErgoBox] = None, paid: Option[Rows] = None): Built = {
      val (hd, proof, relay, st) = proveIn(pool, ergoBase, 30, short, "relay_y_v0.es", relayYNft, COIN)
      release(self.getOrElse(vault), locks, paid.getOrElse(vPaid), relay, st, pz.getOrElse(pauseY), hd, boxBytes(pool), returns, proof, n, recTree, h, o)
    }
    def doClaim(name: String, n: Long, h: Int, want: Boolean, short: BigInt = 0): Built = {
      val b = built(name, want)(claimSpec(n, h, Opts(expectRefuse = !want), short))
      if (want) { pool = mine(b); pPaid = pPaid :+ ((paidKey(key(n), locks(n.toInt)._2), locks(n.toInt)._2)); pPaidN :+= n }
      b
    }
    def doRelease(name: String, n: Long, h: Int, want: Boolean, short: BigInt = 0): Built = {
      val b = built(name, want)(releaseSpec(n, h, Opts(expectRefuse = !want), short))
      if (want) { vault = mine(b); vPaid = vPaid :+ ((paidKey(key(n), returns(n.toInt)._2), returns(n.toInt)._2)); vPaidN :+= n }
      b
    }
    // A refused spec's control: the same transaction with one data input swapped (the named condition lifted).
    def control(name: String, b: Built, data: Seq[ErgoBox]): Unit = built(name, true)(build(b.spec.copy(data = data, opts = Opts()), Seq()))
    doLock(5022 * COIN, Y + 10)
    val l1 = lock(vault, locks, vPaid, COIN, recTree, Y + 11, Opts(span = 100), peersY)
    fact("a lock's funding brings exactly the deposit, no token", l1.done.fundValue == COIN && l1.done.fundTokens.isEmpty && rt(l1))
    fact(s"a lock built for ${Y + 11} stays good to HEIGHT ${Y + 91} (successor at most 80 blocks old)", l1.through.contains(Y + 91), s"through ${l1.through}")
    fact("a lock's notes name the recipient's script and its hash", l1.spec.notes.exists(n => n.contains(hex(recTree.bytes)) && n.contains(hex(rec))))
    fact(s"a lock's transaction cost (${l1.txCost}) is its script cost (${l1.cost}) plus the node's per-transaction cost, within the YOLO limit",
      l1.txCost > l1.cost + 10000 && l1.checks.exists(c => c._1.startsWith("transaction cost") && c._2))
    refused("lock with costLimit = its script cost: the transaction costs more")(lock(vault, locks, vPaid, COIN, recTree, Y + 11, Opts(costLimit = Some(l1.cost)), peersY))
    val costRefuse = lock(vault, locks, vPaid, COIN, recTree, Y + 11, Opts(expectRefuse = true, costLimit = Some(l1.cost - 1)), peersY)
    refused("a valid lock, expect=refuse, costLimit one below its script cost: not printed")(costRefuse)
    fact("  the reason given is cost, not the action", costRefuse.whyNot.contains("cost is the reason"), costRefuse.whyNot.take(140))
    val lockArgs = Map("self" -> hex(boxBytes(vault)), "locks" -> (hex(rec) + ":" + 5022 * COIN), "amount" -> COIN.toString,
      "recipientTree" -> hex(recTree.bytes), "relay" -> hex(boxBytes(ry)), "pause" -> hex(boxBytes(pauseY)), "poolNft" -> hex(poolNft), "height" -> (Y + 11).toString)
    val cliLock = Try(run("lock", lockArgs + ("recipient" -> hex(rec))))
    fact("lock by the command line path, records given as text, recipient cross-check equal", cliLock match {
      case Success(Right(b)) => b.printable && b.accepted && json(b) == json(lock(vault, locks, vPaid, COIN, recTree, Y + 11, Opts(), peersY)) && rt(b); case _ => false })
    refused("lock by the command line, recipient cross-check not the tree's hash")(run("lock", lockArgs + ("recipient" -> hex(Blake2b256(other.bytes)))))
    refused("lock by the command line, recipientTree not a tree")(run("lock", lockArgs + ("recipientTree" -> "ff00ff")))
    refused("lock with the Vault's records given wrong (one amount off)")(lock(vault, Vector((key(0), rec ++ long8(5022 * COIN + 1))), vPaid, COIN, recTree, Y + 11, Opts(), peersY))
    refused("lock at height 50, below the Vault box's creation height (P2)")(lock(vault, locks, vPaid, COIN, recTree, 50, Opts(), peersY))
    refused("lock into a Vault compiled with RELAY_NFT and PAUSE_NFT swapped (P3c)")(lock(withTree(vault, swappedTree), locks, vPaid, COIN, recTree, Y + 11, Opts(), peersY))
    refused("lock into a Vault compiled with the Ergo pause box's id")(lock(withTree(vault, ergoPauseTree), locks, vPaid, COIN, recTree, Y + 11, Opts(), peersY))
    refused("lock naming a relay under relay_e_v0.es that carries the Relay Y NFT (P4)")(lock(vault, locks, vPaid, COIN, recTree, Y + 11, Opts(), Peers(fakeRelayY, pauseY, hex(poolNft))))
    refused("lock naming the Ergo pause box")(lock(vault, locks, vPaid, COIN, recTree, Y + 11, Opts(), Peers(ry, pauseE, hex(poolNft))))
    refused("lock naming another Pool NFT than the Vault's")(lock(vault, locks, vPaid, COIN, recTree, Y + 11, Opts(), Peers(ry, pauseY, hex(wyolo))))
    refused("return naming the YOLO relay and pause box")(returnTo(pool, returns, pPaid, COIN, recTree, E + 9, Opts(), Peers(ry, pauseY, hex(vaultNft))))
    // P7: a box that is not the Vault but holds the Vault NFT (a wallet box between mint and start, were the NFT minted
    // anywhere but in the Vault's creation transaction) proves a "lock" to the Pool. The contract checks only tokens(0).
    val thief = compile("{ sigmaProp(HEIGHT > 2) }")
    val forgedRows: Rows = Vector((key(0), Blake2b256(thief.bytes) ++ long8(5022 * COIN)))
    val forged = new ErgoBox(COIN, other, tokens(vaultNft), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> treeC(forgedRows)),
      scorex.util.bytesToId(Blake2b256("wallet box holding the Vault NFT".getBytes)), 0.toShort, Y - 5)
    built("FAKE BOX HANDED IN (P7): a claim proven from a wallet box holding the Vault NFT; minting the NFT in the Vault's start keeps it out of any such box", true)({
      val (fh, fproof, frelay, fst) = proveIn(forged, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      claim(pool, pPaid, returns, frelay, fst, pauseE, fh, boxBytes(forged), forgedRows, fproof, 0, thief, 1000000L, E + 9, Opts()) })
    val c0p = claimSpec(0, E + 10, Opts(span = 40))
    fact(s"a claim opening a window at ${E + 10} stays good to HEIGHT ${E + 30} (SLACK 20, successor at most 20 old)", c0p.through.contains(E + 30) && rt(c0p), s"through ${c0p.through}")
    fact("a claim's funding brings the payment box's 0.001 ERG, no token", c0p.done.fundValue == 1000000L && c0p.done.fundTokens.isEmpty)
    refused("a claim paying 1000 nanoERG, below the least value per byte")(claimSpec(0, E + 10, Opts(), payValue = 1000L))
    val p5 = build(c0p.spec.copy(outs = Seq(c0p.spec.outs(0), new ErgoBoxCandidate(c0p.spec.outs(1).value, recTree, E + 10, mkToks(Seq()),
      Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]()))), Seq())
    refused("a claim spec whose payment drops the wYOLO (P5): not printed")(p5)
    fact("  the check that fails is: no token of a contract input reaches the change", p5.checks.exists(c => c._1.startsWith("no token of a contract input") && !c._2))
    val poolBefore0 = pool
    val c0 = doClaim("claim lock 0: 5,022 wYOLO", 0, E + 10, true)
    val j = json(c0)
    fact("  the claim spec: Pool first, relay and pause box as data inputs 0 and 1, two outputs",
      j.contains("\"inputs\":[{\"boxId\":\"" + hex(c0.spec.ins.head.box.id) + "\"") &&
        j.contains("\"dataInputs\":[{\"boxId\":\"" + hex(c0.spec.data(0).id) + "\"},{\"boxId\":\"" + hex(c0.spec.data(1).id) + "\"}]") && c0.spec.outs.size == 2)
    because(c0, "Pool script checked: pool_v0.es")
    fact("  no note of the number paid under another row (nothing was paid)", !c0.spec.notes.exists(_.contains("under another row")))
    because(doClaim("claim lock 0 a second time (expect=refuse)", 0, E + 11, false), "already in the paid registry")
    built("  control: the same claim against the Pool box before lock 0 was paid", true)(claimSpec(0, E + 11, Opts(), self = Some(poolBefore0), paid = Some(Vector())))
    // The Pool box spent must be pool_v0.es with the relay's, the pause box's and the proven Vault box's NFTs.
    val poolYPauseTree = compileFile(dir, "pool_v0.es", poolArgs + ("PAUSE_NFT" -> hex(pauseYNft))).tree
    fact("  the same claim from a Pool compiled with the YOLO pause box's id: refused by the builder, naming pool_v0.es",
      Try(claimSpec(0, E + 11, Opts(), self = Some(withTree(poolBefore0, poolYPauseTree)), paid = Some(Vector()))) match {
        case Failure(e: BuildError) => e.msg.contains("its script is not pool_v0.es"); case _ => false })
    refused("  the same without expect=refuse: the builder will not make it")(claimSpec(0, E + 11, Opts()))
    // The registry key is blake2b256(key ++ row); worked out here without PegBuild.paidKey.
    fact("  the Pool's R4 after claim 0: blake2b256(key(0) ++ row) -> row, nothing else",
      regHex(pool, R4) == ser(treeC(Vector((Blake2b256(key(0) ++ locks(0)._2), locks(0)._2)))))
    // Another row under number 0 (the wallet box of P7 stands in for a false YOLO state) is another record.
    val anotherRow = built("claim of another row under lock number 0, after lock 0 was paid: another record", true)({
      val (fh, fproof, frelay, fst) = proveIn(forged, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      claim(pool, pPaid, returns, frelay, fst, pauseE, fh, boxBytes(forged), forgedRows, fproof, 0, thief, 1000000L, E + 11, Opts()) })
    because(anotherRow, "record 0 is already paid here under another row")
    // A row the Vault could not have written: 1 unit, below MIN_LOCK.
    val tinyRows: Rows = Vector((key(0), Blake2b256(thief.bytes) ++ long8(1L)))
    val tiny = new ErgoBox(COIN, other, tokens(vaultNft), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> treeC(tinyRows)),
      scorex.util.bytesToId(Blake2b256("wallet box with a 1-unit row".getBytes)), 0.toShort, Y - 5)
    val tinyClaim = built("claim of a 1-unit row under lock number 0 (expect=refuse)", false)({
      val (th, tproof, trelay, tst) = proveIn(tiny, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      claim(pool, pPaid, returns, trelay, tst, pauseE, th, boxBytes(tiny), tinyRows, tproof, 0, thief, 1000000L, E + 11, Opts(expectRefuse = true)) })
    because(tinyClaim, "outside the bounds")
    // The amount bounds, from a forged source box of the same kind (it carries the other side's NFT) holding one row at
    // record number 50: the other side's minimum less one is refused and the minimum accepted at the same height; half
    // the cap plus one is refused and half the cap accepted in a fresh window. A claim reads a forged Vault box, a release
    // a forged Pool box. The Pool's window opened at E + 10, so its fresh window is at E + 730; the Vault's R7 is still
    // (0, 0), so every release at Y + 11 opens a fresh window.
    def boundPayout(name: String, isVault: Boolean, amount: Long, h: Int, want: Boolean): Built = built(name, want)({
      val rows: Rows = Vector((key(50), Blake2b256(thief.bytes) ++ long8(amount)))
      val regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] =
        if (isVault) Map(R4 -> treeC(Vector()), R5 -> treeC(rows)) else Map(R4 -> treeC(rows))
      val src = new ErgoBox(COIN, other, tokens(if (isVault) poolNft else vaultNft), regs,
        scorex.util.bytesToId(Blake2b256(s"forged ${if (isVault) "Pool" else "Vault"} box, a row of $amount".getBytes)), 0.toShort, if (isVault) E - 5 else Y - 5)
      if (isVault) { val (hd, pf, relay, st) = proveIn(src, ergoBase, 30, 0, "relay_y_v0.es", relayYNft, COIN)
        release(vault, locks, vPaid, relay, st, pauseY, hd, boxBytes(src), rows, pf, 50, thief, h, Opts(expectRefuse = !want)) }
      else { val (hd, pf, relay, st) = proveIn(src, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
        claim(pool, pPaid, returns, relay, st, pauseE, hd, boxBytes(src), rows, pf, 50, thief, 1000000L, h, Opts(expectRefuse = !want)) }
    })
    for ((isVault, minName, minimum, hMin, hHalf) <- Seq((false, "the Vault's MIN_LOCK", MIN_LOCK, E + 11, E + 730), (true, "the Pool's MIN_RETURN", MIN_RETURN, Y + 11, Y + 11))) {
      val kind = if (isVault) "release" else "claim"
      because(boundPayout(s"$kind of a forged row of $minName less one at $hMin (expect=refuse)", isVault, minimum - 1, hMin, false), "outside the bounds")
      boundPayout(s"  control: $kind of a forged row of exactly $minName at $hMin", isVault, minimum, hMin, true)
      because(boundPayout(s"$kind of a forged row of LIMIT / 2 + 1 at $hHalf, a fresh window (expect=refuse)", isVault, LIMIT / 2 + 1, hHalf, false), "outside the bounds")
      boundPayout(s"  control: $kind of a forged row of exactly LIMIT / 2 at $hHalf, a fresh window", isVault, LIMIT / 2, hHalf, true)
    }
    refused("paid list naming the same number and row twice")(paidRows(s"0:${hex(rec)}:${5 * COIN},0:${hex(rec)}:${5 * COIN}", "paid"))
    fact("paid list naming number 0 with two different rows: two records, each under blake2b256(key ++ row)",
      Try(paidRows(s"0:${hex(rec)}:${5 * COIN},0:${hex(rec)}:${6 * COIN}", "paid")).toOption.exists(r =>
        r.size == 2 && r.forall { case (k, v) => hex(k) == hex(Blake2b256(key(0) ++ v)) }))
    val r0 = returnTo(pool, returns, pPaid, 2000 * COIN, recTree, E + 12, Opts(), peersE)
    fact("a return's funding brings the wYOLO and no value", r0.done.fundValue == 0L && r0.done.fundTokens == Seq((hex(wyolo), 2000 * COIN)) && rt(r0))
    fact("command line: return, the same spec", Try(run("return", Map("self" -> hex(boxBytes(pool)), "paid" -> s"0:${hex(rec)}:${5022 * COIN}", "amount" -> (2000 * COIN).toString,
      "recipientTree" -> hex(recTree.bytes), "relay" -> hex(boxBytes(re)), "pause" -> hex(boxBytes(pauseE)), "vaultNft" -> hex(vaultNft), "height" -> (E + 12).toString))) match {
      case Success(Right(b)) => b.printable && json(b) == json(r0) && rt(b); case _ => false })
    doReturn(2000 * COIN, E + 12)
    val rl0 = releaseSpec(0, Y + 11, Opts())
    fact("a release's funding brings nothing but the fee", rl0.done.fundValue == 0L && rl0.done.fundTokens.isEmpty && rt(rl0))
    val vaultBefore0 = vault
    because(doRelease("release return 0: 2,000 YOLO", 0, Y + 11, true), "Vault script checked: vault_v0.es")
    fact("  the Vault's R5 after release 0: blake2b256(key(0) ++ row) -> row, nothing else",
      regHex(vault, R5) == ser(treeC(Vector((Blake2b256(key(0) ++ returns(0)._2), returns(0)._2)))))
    because(doRelease("release return 0 a second time (expect=refuse)", 0, Y + 12, false), "already in the paid registry")
    built("  control: the same release against the Vault box before return 0 was paid", true)(releaseSpec(0, Y + 12, Opts(), self = Some(vaultBefore0), paid = Some(Vector())))
    fact("  the same release from a Vault compiled with the Ergo pause box's id: refused by the builder, naming vault_v0.es",
      Try(releaseSpec(0, Y + 12, Opts(), self = Some(withTree(vaultBefore0, ergoPauseTree)), paid = Some(Vector()))) match {
        case Failure(e: BuildError) => e.msg.contains("its script is not vault_v0.es"); case _ => false })
    // A state proof that does not show the source box under the header: a refusal (nothing printed), also with
    // expect=refuse, so that a refuse spec is refused for the reason it names and not for its proof.
    def badProof(isVault: Boolean, n: Long, h: Int): Built = if (isVault) {
      val (hd, _, relay, st) = proveIn(pool, ergoBase, 30, 0, "relay_y_v0.es", relayYNft, COIN)
      val (_, wrong, _, _) = proveIn(vault, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      release(vault, locks, vPaid, relay, st, pauseY, hd, boxBytes(pool), returns, wrong, n, recTree, h, Opts(expectRefuse = true))
    } else {
      val (hd, _, relay, st) = proveIn(vault, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      val (_, wrong, _, _) = proveIn(pool, ergoBase, 30, 0, "relay_y_v0.es", relayYNft, COIN)
      claim(pool, pPaid, returns, relay, st, pauseE, hd, boxBytes(vault), locks, wrong, n, recTree, 1000000L, h, Opts(expectRefuse = true))
    }
    for ((isVault, what, h) <- Seq((false, "claim of lock 0 a second time", E + 11), (true, "release of return 0 a second time", Y + 12)))
      fact(s"$what (expect=refuse) with a state proof that does not show the source box: refused for the proof, nothing printed",
        Try(badProof(isVault, 0, h)) match { case Failure(e: BuildError) => e.msg.contains("state proof does not show"); case _ => false })

    println("\n== Pause: set, payouts refused, back to 0, payouts pass ==")
    val setY = built(s"pause on YOLO set to ${Y + 200}: reduces to 2 of 3 keys", true)(pauseSet(pauseY, Y + 200, "yolo", Y + 13, 0, Opts()))
    fact("  two of the three test keys sign it, and the proof verifies", signs(setY, Seq(5, 6)))
    fact("  one key alone cannot sign it", !signs(setY, Seq(5)))
    val pauseYBefore = pauseY; pauseY = mine(setY)
    val setE = built(s"pause on Ergo set to ${E + 200}: reduces to 2 of 3 keys", true)(pauseSet(pauseE, E + 200, "ergo", E + 13, 0, Opts()))
    val pauseEBefore = pauseE; pauseE = mine(setE)
    built("pause set to -2 (expect=refuse), refused at every HEIGHT to +2880", false)(pauseSet(pauseE, -2, "ergo", E + 13, 0, Opts(expectRefuse = true)))
    refused("pause set to a height past the week, without expect=refuse")(pauseSet(pauseE, E + 13 + 5041, "ergo", E + 13, 0, Opts()))
    refused("pause set of the Ergo pause box with chain=yolo (P6)")(pauseSet(pauseE, E + 100, "yolo", E + 13, 0, Opts()))
    refused("pause set adding 0.1 ERG to the Ergo pause box for good, without confirmLocked")(pauseSet(pauseE, E + 200, "ergo", E + 14, 100000000L, Opts()))
    built("pause set adding 0.1 ERG to the Ergo pause box for good, with confirmLocked", true)(pauseSet(pauseE, E + 200, "ergo", E + 14, 100000000L, Opts(confirmLocked = Some(100000000L))))
    doLock(3000 * COIN, Y + 14)
    doReturn(3000 * COIN, E + 14)
    refused("claim of lock 1 paying another script than the record names")({
      val (hd, proof, relay, st) = proveIn(vault, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      claim(pool, pPaid, returns, relay, st, pauseE, hd, boxBytes(vault), locks, proof, 1, other, 1000000L, E + 15, Opts()) })
    refused("claim of lock 1 with a relay state that does not match the relay box")({
      val (hd, proof, relay, st) = proveIn(vault, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      claim(pool, pPaid, returns, relay, st.copy(tipWork = st.tipWork + 1), pauseE, hd, boxBytes(vault), locks, proof, 1, recTree, 1000000L, E + 15, Opts()) })
    refused("claim of lock 1 reading a relay under relay_y_v0.es that carries the Relay E NFT (P4)")({
      val (hd, proof, relay, st) = proveIn(vault, yoloBase, 720, 0, "relay_y_v0.es", relayENft, 6 * COIN)
      claim(pool, pPaid, returns, relay, st, pauseEBefore, hd, boxBytes(vault), locks, proof, 1, recTree, 1000000L, E + 15, Opts()) })
    refused("claim of lock 1 with the YOLO pause box as data input 1")(claimSpec(1, E + 15, Opts(), pz = Some(pauseYBefore)))
    val pausedClaim = doClaim("claim lock 1 while the Ergo pause runs (expect=refuse)", 1, E + 15, false)
    because(pausedClaim, "the pause box's R4 is")
    control("  control: the same transaction with the pause box at 0", pausedClaim, Seq(pausedClaim.spec.data(0), pauseEBefore))
    val pausedRelease = doRelease("release return 1 while the YOLO pause runs (expect=refuse)", 1, Y + 15, false)
    because(pausedRelease, "the pause box's R4 is")
    control("  control: the same transaction with the pause box at 0", pausedRelease, Seq(pausedRelease.spec.data(0), pauseYBefore))
    // P1: a refusal that lapses inside the spec's freshness span must not print.
    def pauseAt(until: Long): ErgoBox = new ErgoBox(COIN, pauseEC.tree, tokens(pauseENft), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> LongConstant(until)),
      scorex.util.bytesToId(Blake2b256(s"pause until $until".getBytes)), 0.toShort, E)
    val p1 = claimSpec(1, E + 15, Opts(expectRefuse = true), pz = Some(pauseAt(E + 15)))
    refused("claim at HEIGHT = the pause's until, expect=refuse (P1): accepted at until + 1, not printed")(p1)
    fact("  the reason names the first accepting HEIGHT", p1.whyNot.contains(s"at HEIGHT ${E + 16}"), p1.whyNot.take(140))
    val longPause = built("claim under a pause ending 1000 blocks on, expect=refuse: refused over the whole span", false)(
      claimSpec(1, E + 15, Opts(expectRefuse = true), pz = Some(pauseAt(E + 1015))))
    control("  control: the same transaction with the pause box at 0", longPause, Seq(longPause.spec.data(0), pauseAt(0)))
    pauseY = mine(built("pause on YOLO set back to 0", true)(pauseSet(pauseY, 0, "yolo", Y + 16, 0, Opts())))
    pauseE = mine(built("pause on Ergo set back to 0", true)(pauseSet(pauseE, 0, "ergo", E + 16, 0, Opts())))
    // The command line path for claim, release and pause-set: every argument as text, the relay rebuilt from a header
    // file. The relay holds only the proven header (no work on top), so each payout must come back refused for depth.
    def rowsText(rows: Rows): String = rows.map(r => hex(r._2.take(32)) + ":" + rowAmount(r._2)).mkString(",")
    def paidText(rows: Rows, ns: Seq[Long]): String = rows.zip(ns).map { case (r, n) => s"$n:${hex(r._2.take(32))}:${rowAmount(r._2)}" }.mkString(",")
    def cliPayout(isVault: Boolean, n: Long, h: Int): Try[(Either[String, Built], Built)] = Try {
      val src = if (isVault) pool else vault
      val (hd, proof, _, _) = proveIn(src, if (isVault) ergoBase else yoloBase, 0, 0, "relay_y_v0.es", relayYNft, COIN)
      val st = startAt(hd)
      val relayBox = new ErgoBox(6 * COIN, relays(if (isVault) "relay_y_v0.es" else "relay_e_v0.es").tree, tokens(if (isVault) relayYNft else relayENft),
        st.registers, scorex.util.bytesToId(Blake2b256("cli relay".getBytes)), 0.toShort, 100)
      val f = java.nio.file.Files.createTempFile("peg-build-header", ".txt"); f.toFile.deleteOnExit()
      java.nio.file.Files.write(f, s"${hd.height} ${hex(hd.id)} ${hex(hd.bytes)}\n".getBytes)
      val common = Map("relay" -> hex(boxBytes(relayBox)), "relayHeaders" -> f.toString, "relayStart" -> hex(hd.id), "header" -> hex(hd.id),
        "src" -> hex(boxBytes(src)), "stateProof" -> hex(proof), "n" -> n.toString, "payTree" -> hex(recTree.bytes), "height" -> h.toString, "expect" -> "refuse")
      // the same spec from the typed function, for comparison
      val typed = if (isVault) release(vault, locks, vPaid, relayBox, st, pauseY, hd, boxBytes(src), returns, proof, n, recTree, h, Opts(expectRefuse = true))
                  else claim(pool, pPaid, returns, relayBox, st, pauseE, hd, boxBytes(src), locks, proof, n, recTree, 1000000L, h, Opts(expectRefuse = true))
      if (isVault) (run("release", common ++ Map("self" -> hex(boxBytes(vault)), "locks" -> rowsText(locks), "paid" -> paidText(vPaid, vPaidN),
        "pause" -> hex(boxBytes(pauseY)), "srcReturns" -> rowsText(returns))), typed)
      else (run("claim", common ++ Map("self" -> hex(boxBytes(pool)), "returns" -> rowsText(returns), "paid" -> paidText(pPaid, pPaidN),
        "pause" -> hex(boxBytes(pauseE)), "srcLocks" -> rowsText(locks))), typed)
    }
    def cliCase(isVault: Boolean, name: String, n: Long, h: Int): Unit = cliPayout(isVault, n, h) match {
      case Success((Right(b), typed)) =>
        line(s"command line: $name, no work on top (expect=refuse); JSON = typed function's", false,
          b.printable && !b.accepted && b.spec.notes.exists(_.contains("depth:")) && !b.spec.notes.exists(_.contains("pause box's R4")) &&
            json(b).contains("\"expect\":\"refuse\"") && json(b).contains("\"verdict\":\"refused\"") && json(b) == json(typed) && rt(b),
          b.cost, b.spec.notes.filter(_.contains("depth:")).mkString.take(120))
        val hd = H(0, Array(), b.spec.ins.head.vars(1.toByte).asInstanceOf[Constant[SType]].value.asInstanceOf[sigma.Coll[Byte]].toArray, "x")
        control(s"  control: the same transaction with ${if (isVault) VAULT_DEPTH else POOL_DEPTH} blocks of work on top", b,
          Seq(withWork(b.spec.data(0), hd.diff * (if (isVault) VAULT_DEPTH else POOL_DEPTH)), b.spec.data(1)))
      case other => line(s"command line: $name, relay with no work on top (expect=refuse)", false, false, -1, other.toString.take(200))
    }
    for ((isVault, name) <- Seq((false, "claim of lock 1"), (true, "release of return 1"))) cliCase(isVault, name, 1, if (isVault) Y + 16 else E + 16)
    fact("command line: pause-set of the Ergo pause box to 0 reduces to 2 of 3 keys", Try(run("pause-set",
      Map("self" -> hex(boxBytes(pauseE)), "chain" -> "ergo", "until" -> "0", "height" -> (E + 16).toString))) match {
      case Success(Right(b)) => b.printable && b.accepted && b.spec.want == "2of3" && rt(b); case _ => false })
    doClaim("claim lock 1 (3,000) after the pause is back at 0", 1, E + 17, true)
    doRelease("release return 1 (3,000) after the pause is back at 0", 1, Y + 17, true)
    refused("refresh of a young pause box, expect=refuse: not printed, it reduces to the signers, not to false")(pauseRefresh(pauseY, "yolo", Y + 18, Opts(expectRefuse = true)))
    refused("refresh of a young pause box, without expect=refuse: not printed")(pauseRefresh(pauseY, "yolo", Y + 18, Opts()))
    val oldPause = new ErgoBox(COIN, pauseYC.tree, tokens(pauseYNft), Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> LongConstant(0L)),
      scorex.util.bytesToId(Blake2b256("old pause".getBytes)), 0.toShort, 1)
    val oldRefresh = built("refresh of a pause box made 525,602 blocks ago: no signature", true)(pauseRefresh(oldPause, "yolo", 525603, Opts()))
    fact("command line: pause-refresh, the same spec", Try(run("pause-refresh", Map("self" -> hex(boxBytes(oldPause)), "chain" -> "yolo", "height" -> "525603"))) match {
      case Success(Right(b)) => b.printable && json(b) == json(oldRefresh) && rt(b); case _ => false })

    println("\n== Window cap on each side ==")
    doLock(5022 * COIN, Y + 20); doLock(5022 * COIN, Y + 21); doLock(COIN, Y + 22); doLock(7 * COIN, Y + 23)   // locks 2 to 5
    doReturn(5022 * COIN, E + 20); doReturn(5022 * COIN, E + 21); doReturn(COIN, E + 22)                       // returns 2 to 4
    // R7 written item by item (one Long constant for each of the pair): the same value, so the builder reads it.
    def itemsR7(b: ErgoBox, tag: String): ErgoBox = { val (cs, cu) = capOf(b)
      withRegs(b, Map(R7 -> ConcreteCollection[SLong.type](Seq(LongConstant(cs): Value[SLong.type], LongConstant(cu)), SLong)), tag) }
    for ((name, plain, items, mk) <- Seq[(String, ErgoBox, ErgoBox, ErgoBox => Built)](
        ("lock 6 from a Vault box", vault, itemsR7(vault, "vault, R7 item by item"), b => lock(b, locks, vPaid, COIN, recTree, Y + 24, Opts(), peersY)),
        ("return 5 from a Pool box", pool, itemsR7(pool, "pool, R7 item by item"), b => returnTo(b, returns, pPaid, COIN, recTree, E + 23, Opts(), peersE)))) {
      val b = built(s"$name whose R7 holds the pair item by item", true)(mk(items))
      fact(s"  the box is ${boxBytes(items).length - boxBytes(plain).length} bytes longer (${boxBytes(plain).length} to ${boxBytes(items).length}); " +
        "the successor's R7 is a constant, its registers those built from the plain box",
        b.spec.outs(0).additionalRegisters(R7).isInstanceOf[Constant[_]] &&
          regsJson(b.spec.outs(0).additionalRegisters) == regsJson(mk(plain).spec.outs(0).additionalRegisters))
    }
    val eW = E + 1000   // a new Pool window: the last opened at E + 10
    refused("claim against a Pool box with an R8 (registers not exactly R4 to R7)")(
      claimSpec(2, eW, Opts(), self = Some(withRegs(pool, Map(R8 -> ByteArrayConstant(Array[Byte](1))), "pool with an R8"))))
    doClaim(s"claim lock 2 (5,022) at $eW, a new window", 2, eW, true)
    doClaim("claim lock 3 (5,022): 10,044 in the window, the cap", 3, eW + 1, true)
    because(doClaim("claim lock 4 (1 YOLO): over the cap (expect=refuse)", 4, eW + 2, false), "window cap")
    built("  control: the same claim against the Pool box with nothing used in its window", true)(
      claimSpec(4, eW + 2, Opts(), self = Some(withRegs(pool, Map(R7 -> LongArrayConstant(Array(eW.toLong, 0L))), "pool, window unused"))))
    val yW = Y + 3000   // a new Vault window: the last opened at Y + 11
    refused("release against a Vault box with an R8 (registers not exactly R4 to R7)")(
      releaseSpec(2, yW, Opts(), self = Some(withRegs(vault, Map(R8 -> ByteArrayConstant(Array[Byte](1))), "vault with an R8"))))
    doRelease(s"release return 2 (5,022) at $yW, a new window", 2, yW, true)
    doRelease("release return 3 (5,022): 10,044 in the window, the cap", 3, yW + 1, true)
    because(doRelease("release return 4 (1 YOLO): over the cap (expect=refuse)", 4, yW + 2, false), "window cap")
    built("  control: the same release against the Vault box with nothing used in its window", true)(
      releaseSpec(4, yW + 2, Opts(), self = Some(withRegs(vault, Map(R7 -> LongArrayConstant(Array(yW.toLong, 0L))), "vault, window unused"))))
    doClaim(s"claim lock 4 (1 YOLO) at ${eW + 720}, the first block of the next window", 4, eW + 720, true)

    println("\n== Depth ==")
    val shortClaim = doClaim("claim lock 5, work one unit short of 720 blocks (expect=refuse)", 5, E + 2000, false, short = 1)
    because(shortClaim, "depth:")
    control("  control: the same transaction with one unit more work on top", shortClaim, Seq(withWork(shortClaim.spec.data(0), 1), shortClaim.spec.data(1)))
    doClaim("claim lock 5, exactly 720 blocks of work on top", 5, E + 2001, true)
    val shortRelease = doRelease("release return 4, work one unit short of 30 blocks (expect=refuse)", 4, Y + 6000, false, short = 1)
    because(shortRelease, "depth:")
    control("  control: the same transaction with one unit more work on top", shortRelease, Seq(withWork(shortRelease.spec.data(0), 1), shortRelease.spec.data(1)))
    doRelease("release return 4, exactly 30 blocks of work on top", 4, Y + 6001, true)
    val inVault = vault.value - COIN; val outside = SUPPLY - toks(pool.additionalTokens)(1)._2
    fact(s"books: Vault holds ${inVault / COIN} YOLO, wYOLO outside the Pool ${outside / COIN}: equal", inVault == outside)

    println("\n== Buried headers, window edges, a paid list out of order ==")
    doLock(2 * COIN, Y + 6002); doLock(3 * COIN, Y + 6003); doLock(COIN, Y + 6004)   // locks 6, 7, 8 (amounts differ, so an out-of-order paid list matters)
    doReturn(COIN, E + 2002); doReturn(COIN, E + 2003)                       // returns 5, 6
    val pw = capOf(pool)._1.toInt   // the Pool's current window start
    refused(s"claim lock 6 at ${pw + 719}, the last block of the window opened at $pw: not accepted at ${pw + 720}")(claimSpec(6, pw + 719, Opts()))
    fact("  control: the same claim is accepted at that height, refused only one block on", { val c = claimSpec(6, pw + 719, Opts()); c.accepted && !c.nextOk && c.checksOk })
    def buriedClaim(n: Long, h: Int, under: Int): Built = {
      val (hd, proof, _, st0) = proveIn(vault, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 6 * COIN)
      val st = bury(st0.copy(tipWork = st0.recs(hex(hd.id)).cumWork), hd, under, 720)
      val relay = new ErgoBox(6 * COIN, relays("relay_e_v0.es").tree, tokens(relayENft), st.registers,
        scorex.util.bytesToId(Blake2b256(s"buried relay e $under".getBytes)), 0.toShort, 100)
      claim(pool, pPaid, returns, relay, st, pauseE, hd, boxBytes(vault), locks, proof, n, recTree, 1000000L, h, Opts())
    }
    def buriedRelease(n: Long, h: Int, under: Int): Built = {
      val (hd, proof, _, st0) = proveIn(pool, ergoBase, 30, 0, "relay_y_v0.es", relayYNft, COIN)
      val st = bury(st0.copy(tipWork = st0.recs(hex(hd.id)).cumWork), hd, under, 30)
      val relay = new ErgoBox(COIN, relays("relay_y_v0.es").tree, tokens(relayYNft), st.registers,
        scorex.util.bytesToId(Blake2b256(s"buried relay y $under".getBytes)), 0.toShort, 100)
      release(vault, locks, vPaid, relay, st, pauseY, hd, boxBytes(pool), returns, proof, n, recTree, h, Opts())
    }
    val bc = built(s"claim lock 7 at ${E + 2721}, a new window, the header buried under 3 relay records", true)(buriedClaim(7, E + 2721, 3))
    def collBytes(v: Any): Array[Byte] = v.asInstanceOf[Constant[SType]].value.asInstanceOf[sigma.Coll[Byte]].toArray
    fact("  the header is not the relay's tip: its lookup proofs run in the tip's chain and the whole tree",
      hex(collBytes(bc.spec.data(0).additionalRegisters(R7))) != hex(Blake2b256(collBytes(bc.spec.ins.head.vars(1.toByte)))) &&
        !bc.spec.notes.exists(_.contains("not on the relay's best chain")))
    pool = mine(bc); pPaid = pPaid :+ ((paidKey(key(7), locks(7)._2), locks(7)._2)); pPaidN :+= 7L
    doClaim("claim lock 6 after lock 7: the paid list now runs 7, 6", 6, E + 2722, true)
    cliCase(false, s"claim of lock 8, paid list ${pPaidN.mkString(",")} out of order", 8, E + 2723)
    val vw = capOf(vault)._1.toInt + 2880   // the Vault's current window start plus 2880: the next window's first block
    val edge = built(s"release return 5 at $vw, exactly window start + 2,880: a new window", true)(releaseSpec(5, vw, Opts(span = 100)))
    fact(s"  a release opening a window reports through = height + 80 (${vw + 80})", edge.through.contains(vw + 80), s"through ${edge.through}")
    vault = mine(edge); vPaid = vPaid :+ ((paidKey(key(5), returns(5)._2), returns(5)._2)); vPaidN :+= 5L
    val br = built(s"release return 6 at ${vw + 1}, the header buried under 12 relay records", true)(buriedRelease(6, vw + 1, 12))
    vault = mine(br); vPaid = vPaid :+ ((paidKey(key(6), returns(6)._2), returns(6)._2)); vPaidN :+= 6L
    val inVault2 = vault.value - COIN; val outside2 = SUPPLY - toks(pool.additionalTokens)(1)._2
    fact(s"books: Vault holds ${inVault2 / COIN} YOLO = wYOLO outside the Pool ${outside2 / COIN} + lock 8 (1 YOLO, not yet claimed)", inVault2 == outside2 + COIN)

    // ================= the command line's exit codes =================
    println("\n== The command line: exit codes and standard output ==")
    val lockLine = Seq("lock") ++ (lockArgs + ("self" -> hex(boxBytes(vault))) + ("locks" -> rowsText(locks)) + ("paid" -> paidText(vPaid, vPaidN)) +
      ("relay" -> hex(boxBytes(ry))) + ("pause" -> hex(boxBytes(pauseY))) + ("height" -> (vw + 2).toString)).toSeq.map { case (k, v) => k + "=" + v }
    val ok0 = runMain(lockLine)
    fact("a printable lock: exit 0, the JSON on standard output", ok0._1 == 0 && Try(obj(parseJson(ok0._2.trim))("action") == "lock").getOrElse(false), ok0._3.split("\n").last)
    val bad1 = runMain(Seq("lock", "self=zz", "height=1"))
    fact("a refused command: exit 1, nothing on standard output", bad1._1 == 1 && bad1._2.isEmpty && bad1._3.startsWith("REFUSED"), bad1._3.trim.take(100))
    val np = runMain(lockLine :+ "expect=refuse")
    fact("a spec that is not printable (a valid lock with expect=refuse): exit 1, nothing on standard output", np._1 == 1 && np._2.isEmpty && np._3.contains("NOT PRINTED"),
      np._3.split("\n").last.take(100))
    val dup = runMain(lockLine :+ ("height=" + (vw + 2)))
    fact("a key given twice (the same value): exit 1", dup._1 == 1 && dup._2.isEmpty && dup._3.contains("given twice"), dup._3.trim.take(100))
    fact("an unknown command: exit 2", runMain(Seq("unlock"))._1 == 2)

    // ================= TEST ONLY: a Relay E started under a test floor =================
    println("\n== TEST ONLY: a Relay E started with FLOOR 0.01 ERG, recognised only with relayFloor ==")
    val TF = "10000000L"; val tfl = 10000000L; val tf = Some(TestFloor(dir, TF)); val tfNote = testFloorNote(tfl)
    val tfC = RELAY_E_FILES.map(f => f -> compileFile(dir, f, Map("FLOOR" -> TF))).toMap
    def refusedSaying(name: String, words: String)(f: => Any): Unit =
      fact(name, Try(f) match { case Failure(e: BuildError) => e.msg.contains(words); case _ => false }, "refused, naming " + words)
    def tfStart(f: String, value: Long): ErgoBox =
      mine(built(s"start: $f with test FLOOR 0.01 ERG, value $value", true)(startRelay(tfC(f), hex(relayENft), y(30), value, E, Some(hex(relayENft)), Opts())))
    def tfUp(name: String, box: ErgoBox, st: State, next: Seq[H], batch: Boolean, h: Int, take: Long = 0, want: Boolean = true): (ErgoBox, State, Built) = {
      var after = st
      val b = built(name, want) { val (x, s2) = relayUpdate(box, st, next, batch, "ergo", h, take, 0, Opts(expectRefuse = !want, relayFloor = tf)); after = s2; x }
      if (want) (mine(b), after, b) else (box, st, b)
    }
    // Single: 0.02 ERG, so one 0.01 ERG reward takes it down to the test floor exactly; then not one nano more.
    val tfs0 = tfStart("relay_e_v0.es", 2 * tfl)
    refused("Relay E single under the test floor: 31 without relayFloor")(relayUpdate(tfs0, startAt(y(30)), Seq(y(31)), false, "ergo", E + 1, 0, 0, Opts()))
    val (tfs1, tfsS1, tfu1) = tfUp("Relay E single under the test floor: 31 with relayFloor, the reward takes it down to the floor", tfs0, startAt(y(30)), Seq(y(31)), false, E + 1, take = tfl)
    because(tfu1, tfNote); because(tfu1, s"the floor the contract applies is the test floor $tfl")
    fact("  the report and the JSON notes say: " + tfNote, report(tfu1).contains("note: " + tfNote) && json(tfu1).contains(q(tfNote)))
    fact("  the successor holds exactly the test floor", tfs1.value == tfl)
    because(tfUp("Relay E single under the test floor: 32, one nano out of a box at the floor (expect=refuse)", tfs1, tfsS1, Seq(y(32)), false, E + 2, take = 1L, want = false)._3,
      "below it")
    val (tfs2, _, _) = tfUp("Relay E single under the test floor: 32, nothing taken", tfs1, tfsS1, Seq(y(32)), false, E + 2)
    // Batch: 0.015 ERG, so the reward would leave 0.005 ERG, below the test floor.
    val tfb0 = tfStart("relay_e_batch_v0.es", 15000000L)
    refused("Relay E batch under the test floor: 31 to 35 without relayFloor")(relayUpdate(tfb0, startAt(y(30)), (31 to 35).map(y), true, "ergo", E + 1, 0, 0, Opts()))
    tfUp("Relay E batch under the test floor: 31 to 35 taking the reward, leaving 0.005 ERG (expect=refuse)", tfb0, startAt(y(30)), (31 to 35).map(y), true, E + 1, take = tfl, want = false)
    val tfbu = tfUp("Relay E batch under the test floor: 31 to 35 with relayFloor, nothing taken", tfb0, startAt(y(30)), (31 to 35).map(y), true, E + 1)._3
    because(tfbu, tfNote)
    val tfm0 = tfStart("relay_e_mainnet_v0.es", 2 * tfl)
    refused("Relay E mainnet under the test floor: 31 without relayFloor")(relayUpdate(tfm0, startAt(y(30)), Seq(y(31)), false, "ergo", E + 1, 0, 0, Opts()))
    tfUp("Relay E mainnet under the test floor: 31 with relayFloor, value kept", tfm0, startAt(y(30)), Seq(y(31)), false, E + 1)
    // relayFloor is never silently ignored.
    refusedSaying("relay-update of the test-floor box with relayFloor 0.02 ERG, not its floor", "relayFloor")(
      relayUpdate(tfs1, tfsS1, Seq(y(32)), false, "ergo", E + 2, 0, 0, Opts(relayFloor = Some(TestFloor(dir, "20000000L")))))
    refusedSaying("relay-update of a Relay E under the file as it stands, with relayFloor", "as it stands")(
      relayUpdate(re, reS, Seq(y(36)), false, "ergo", E + 6, 0, 0, Opts(relayFloor = tf)))
    refusedSaying("relay-update of a Relay E under the file as it stands, with relayFloor 5 ERG (the file's own)", "as it stands")(
      relayUpdate(re, reS, Seq(y(36)), false, "ergo", E + 6, 0, 0, Opts(relayFloor = Some(TestFloor(dir, "5000000000L")))))
    refusedSaying("relay-update of a Relay Y box with relayFloor", "a Relay Y file")(
      relayUpdate(ry, ryS, Seq(e(1924821)), false, "yolo", Y + 10, 0, 0, Opts(relayFloor = tf)))
    // The command line path.
    val tfArgs = Map("self" -> hex(boxBytes(tfs1)), "chain" -> "ergo", "kind" -> "single", "headers" -> args(2), "start" -> hex(y(30).id),
      "done" -> hex(y(31).id), "next" -> hex(y(32).id), "height" -> (E + 2).toString)
    fact("command line: relay-update with dir and relayFloor, the same spec as the typed function's", Try(run("relay-update", tfArgs ++ Map("dir" -> dir, "relayFloor" -> TF))) match {
      case Success(Right(b)) => b.printable && b.accepted && b.spec.notes.contains(tfNote) &&
        json(b) == json(relayUpdate(tfs1, tfsS1, Seq(y(32)), false, "ergo", E + 2, 0, 0, Opts(relayFloor = tf))._1) && rt(b); case _ => false })
    refused("command line: relay-update of that box without relayFloor")(run("relay-update", tfArgs))
    refusedSaying("command line: relay-update with relayFloor and no dir", "relayFloor needs dir")(run("relay-update", tfArgs + ("relayFloor" -> TF)))
    refusedSaying("command line: relay-update with dir and no relayFloor", "dir is taken only with relayFloor")(run("relay-update", tfArgs + ("dir" -> dir)))
    refusedSaying("command line: lock does not take relayFloor", "unknown key")(run("lock", lockArgs + ("relayFloor" -> TF)))
    refusedSaying("command line: release does not take relayFloor", "unknown key")(run("release", Map("relayFloor" -> TF)))
    // return and claim against the Pool whose RELAY_NFT is that relay's NFT.
    val HT = E + 2800
    val tfPeers = Peers(tfs2, pauseE, hex(vaultNft))
    val tfRet = built("return reading the test-floor Relay E, with relayFloor", true)(returnTo(pool, returns, pPaid, COIN, recTree, HT, Opts(relayFloor = tf), tfPeers))
    because(tfRet, tfNote)
    refused("the same return without relayFloor")(returnTo(pool, returns, pPaid, COIN, recTree, HT, Opts(), tfPeers))
    refusedSaying("the same return with relayFloor 0.02 ERG, not the relay's floor", "relayFloor")(
      returnTo(pool, returns, pPaid, COIN, recTree, HT, Opts(relayFloor = Some(TestFloor(dir, "20000000L"))), tfPeers))
    refusedSaying("a return reading the Relay E under the file as it stands, with relayFloor", "as it stands")(
      returnTo(pool, returns, pPaid, COIN, recTree, HT, Opts(relayFloor = tf), peersE))
    fact("command line: return with dir and relayFloor, the same spec", Try(run("return", Map("self" -> hex(boxBytes(pool)), "returns" -> rowsText(returns),
      "paid" -> paidText(pPaid, pPaidN), "amount" -> COIN.toString, "recipientTree" -> hex(recTree.bytes), "relay" -> hex(boxBytes(tfs2)), "pause" -> hex(boxBytes(pauseE)),
      "vaultNft" -> hex(vaultNft), "height" -> HT.toString, "dir" -> dir, "relayFloor" -> TF))) match {
      case Success(Right(b)) => b.printable && json(b) == json(tfRet) && rt(b); case _ => false })
    val (chd, cproof, crelay0, cst) = proveIn(vault, yoloBase, 720, 0, "relay_e_v0.es", relayENft, 2 * tfl)
    val crelay = withTree(crelay0, tfC("relay_e_v0.es").tree)
    def tfClaim(relay: ErgoBox, o: Opts): Built = claim(pool, pPaid, returns, relay, cst, pauseE, chd, boxBytes(vault), locks, cproof, 8, recTree, 1000000L, HT, o)
    because(built("claim of lock 8 reading the test-floor Relay E as data input 0, with relayFloor", true)(tfClaim(crelay, Opts(relayFloor = tf))), tfNote)
    refused("the same claim without relayFloor")(tfClaim(crelay, Opts()))
    refusedSaying("the same claim with relayFloor 0.02 ERG, not the relay's floor", "relayFloor")(tfClaim(crelay, Opts(relayFloor = Some(TestFloor(dir, "20000000L")))))
    refusedSaying("a claim reading the Relay E under the file as it stands, with relayFloor", "as it stands")(tfClaim(crelay0, Opts(relayFloor = tf)))
    val tfCli = Try {
      val (hd, proof, _, _) = proveIn(vault, yoloBase, 0, 0, "relay_e_v0.es", relayENft, COIN)
      val st = startAt(hd)
      val relayBox = new ErgoBox(2 * tfl, tfC("relay_e_v0.es").tree, tokens(relayENft), st.registers, scorex.util.bytesToId(Blake2b256("cli relay test floor".getBytes)), 0.toShort, 100)
      val f = java.nio.file.Files.createTempFile("peg-build-header", ".txt"); f.toFile.deleteOnExit()
      java.nio.file.Files.write(f, s"${hd.height} ${hex(hd.id)} ${hex(hd.bytes)}\n".getBytes)
      val a = Map("self" -> hex(boxBytes(pool)), "returns" -> rowsText(returns), "paid" -> paidText(pPaid, pPaidN), "relay" -> hex(boxBytes(relayBox)),
        "relayHeaders" -> f.toString, "relayStart" -> hex(hd.id), "pause" -> hex(boxBytes(pauseE)), "header" -> hex(hd.id), "src" -> hex(boxBytes(vault)),
        "srcLocks" -> rowsText(locks), "stateProof" -> hex(proof), "n" -> "8", "payTree" -> hex(recTree.bytes), "height" -> HT.toString, "expect" -> "refuse")
      val typed = claim(pool, pPaid, returns, relayBox, st, pauseE, hd, boxBytes(vault), locks, proof, 8, recTree, 1000000L, HT, Opts(expectRefuse = true, relayFloor = tf))
      (Try(run("claim", a ++ Map("dir" -> dir, "relayFloor" -> TF))), Try(run("claim", a)), typed)
    }
    fact("command line: claim with dir and relayFloor (no work on top, expect=refuse for depth), the same spec as the typed function's", tfCli match {
      case Success((Success(Right(b)), _, typed)) => b.printable && !b.accepted && b.spec.notes.contains(tfNote) && b.spec.notes.exists(_.contains("depth:")) &&
        json(b) == json(typed) && rt(b); case _ => false })
    fact("command line: the same claim without relayFloor is refused", tfCli match { case Success((_, Failure(_: BuildError), _)) => true; case _ => false })
    // pair-check: the six boxes with the test-floor relay as relayE (single, and batch as on the live run).
    val tfPair = pairArgs + ("relayE" -> hex(boxBytes(tfs0)))
    def allPass(r: Try[Either[String, Built]]): Boolean = r match {
      case Success(Left(t)) => t.contains("pair-check: all hold") && !t.contains("FAIL") && t.split("\n").count(_.startsWith("PASS")) == 16 &&
        t.split("\n").exists(l => l.startsWith("PASS relayE (Ergo): script is") && l.contains("compiled with FLOOR " + TF) && l.contains(tfNote)); case _ => false }
    fact("pair-check, relay_e_v0 under the test floor, with relayEFloor: every line PASS, the relayE line names the test floor", allPass(Try(run("pair-check", tfPair + ("relayEFloor" -> TF)))))
    fact("pair-check, relay_e_batch_v0 under the test floor, with relayEFloor: every line PASS", allPass(Try(run("pair-check",
      pairArgs ++ Map("relayE" -> hex(boxBytes(tfb0)), "relayEFile" -> "relay_e_batch_v0.es", "relayEFloor" -> TF)))))
    fact("pair-check of the batch one without relayEFloor: exactly one FAIL, the relayE script line", Try(run("pair-check",
      pairArgs ++ Map("relayE" -> hex(boxBytes(tfb0)), "relayEFile" -> "relay_e_batch_v0.es"))) match {
      case Failure(e: BuildError) => val fails = e.msg.split("\n").filter(_.startsWith("FAIL"))
        fails.length == 1 && fails(0) == "FAIL relayE (Ergo): script is relay_e_batch_v0.es compiled with no argument"; case _ => false })
    refused("pair-check with relayEFloor 0.02 ERG, not the relay's floor")(run("pair-check", tfPair + ("relayEFloor" -> "20000000L")))
    refused("pair-check with relayEFloor, relayEFile naming the batch file for the single relay")(run("pair-check", tfPair ++ Map("relayEFloor" -> TF, "relayEFile" -> "relay_e_batch_v0.es")))
    refusedSaying("pair-check with relayEFloor for a Relay E under the file as it stands", "relayEFloor")(run("pair-check", pairArgs + ("relayEFloor" -> TF)))

    // ================= 5. real state proofs =================
    println("\n== State proofs from a YOLO node (yolo-state-proofs.txt), checked by the builder's own lookup ==")
    val real = proofRows.map(a => (H(a(0).toInt, unhex(a(1)), unhex(a(2)), "yolo"), unhex(a(3)), unhex(a(4)), unhex(a(5))))
    for ((hx, bid, bb, pf) <- real) fact(s"box ${hex(bid).take(12)}.. shown in the state of YOLO block ${hx.height}", stateLookup(hx, bid, pf).exists(v => hex(v) == hex(bb)))
    fact("one box's id with another box's proof: not shown", !stateLookup(real(1)._1, real(1)._2, real(2)._4).exists(v => hex(v) == hex(real(1)._3)))

    fact(s"every printable spec above read back from its JSON: $roundTrips rebuilt, outputs, extensions and data inputs equal", roundTripFails.isEmpty && roundTrips > 50,
      roundTripFails.mkString("; ").take(160))
    println(s"\nTOTAL: ${RelayHarness.pass} passed, ${RelayHarness.fail} failed")
    if (RelayHarness.fail > 0) sys.exit(1)
  }
}
