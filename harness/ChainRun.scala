// Builds unsigned transactions for running the peg drafts on a real test chain. It prints JSON for the node's
// POST /wallet/transaction/sign; a small Python driver (chain_run.py) does the HTTP. Uses RelayHarness's helpers.
//
// Every argument is key=value. Commands: relay-init, relay-step, vault-init, vault-lock, vault-pause.

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8}
import scorex.crypto.hash.Blake2b256
import sigma.VersionContext
import sigma.ast._
import sigma.data.{CBigInt}
import sigma.serialization.ValueSerializer
import scala.io.Source
import RelayHarness._

object ChainRun {
  type Regs = Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]
  def ser(v: EvaluatedValue[_ <: SType]): String = hex(ValueSerializer.serialize(v))
  def q(s: String): String = "\"" + s + "\""
  def regsJson(r: Regs): String = r.toSeq.sortBy(_._1.number).map { case (k, v) => q("R" + k.number) + ":" + q(ser(v)) }.mkString("{", ",", "}")
  def varsJson(v: Map[Byte, EvaluatedValue[_ <: SType]]): String = v.toSeq.sortBy(_._1).map { case (k, x) => q(k.toString) + ":" + q(ser(x)) }.mkString("{", ",", "}")
  def outJson(value: Long, treeHex: String, height: Int, toks: Seq[(String, Long)], regs: Regs): String =
    s"""{"value":$value,"ergoTree":${q(treeHex)},"creationHeight":$height,"assets":[${toks.map(t => s"""{"tokenId":${q(t._1)},"amount":${t._2}}""").mkString(",")}],"additionalRegisters":${regsJson(regs)}}"""
  val FEE_TREE = "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"
  // inputs: the contract box first (with its context variables), then one wallet box that pays the fee.
  def txJson(selfId: String, vars: Map[Byte, EvaluatedValue[_ <: SType]], fundId: String, dataIds: Seq[String], outs: Seq[String]): String =
    s"""{"inputs":[{"boxId":${q(selfId)},"extension":${varsJson(vars)}},{"boxId":${q(fundId)},"extension":{}}],"dataInputs":[${dataIds.map(d => s"""{"boxId":${q(d)}}""").mkString(",")}],"outputs":[${outs.mkString(",")}]}"""

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val a = args.drop(1).map { kv => val i = kv.indexOf('='); kv.substring(0, i) -> kv.substring(i + 1) }.toMap
    val dir = a("dir")
    def L(k: String): Long = a(k).toLong
    val fee = a.get("fee").map(_.toLong).getOrElse(5000000L)
    def feeAndChange(height: Int, extraIn: Long, extraOut: Long): Seq[String] = {
      val change = L("fundValue") + extraIn - extraOut - fee
      require(change >= 1000000L, s"funding box too small: change would be $change")
      Seq(outJson(fee, FEE_TREE, height, Seq(), Map()), outJson(change, a("changeTree"), height, Seq(), Map()))
    }
    args(0) match {
      // ---------- Relay Y ----------
      case "relay-init" =>
        val hs = load(a("headers")); val start = hs.find(h => hex(h.id) == a("start")).get
        val tree = compile(Source.fromFile(dir + "/relay_y_v0.es").mkString)
        println(s"""{"tree":${q(hex(tree.bytes))},"registers":${regsJson(startAt(start).registers)}}""")
      case "relay-step" =>
        val hs = load(a("headers")); def byId(id: String): H = hs.find(h => hex(h.id) == id).get
        val tree = compile(Source.fromFile(dir + "/relay_y_v0.es").mkString)
        // rebuild the relayer's off-chain state by replaying what was submitted so far
        var st = startAt(byId(a("start")))
        a("done").split(",").filter(_.nonEmpty).foreach { id => st = submit(tree, st, byId(id))._2 }
        var h = byId(a("next"))
        if (a.get("bend").contains("nonce")) h = rebuilt(h, bs => { bs(bs.length - 1) = (bs(bs.length - 1) ^ 1).toByte; bs })
        val height = a("height").toInt
        val parent = st.recs(hex(h.parentId))
        val cumWork = parent.cumWork + h.diff
        val rec = Rec(h.id, h.height, h.nBits, parent.chain :+ ((h.id, long8(h.height))), cumWork)
        val all = prover(st.allEntries)
        val parentLookup = lookupProof(all, h.parentId)
        val chainInsert = insertProof(prover(parent.chain), h.id, long8(h.height)).get
        val allInsert = insertProof(all, h.id, rec.row).get
        val moved = cumWork > st.tipWork
        val after = State(st.recs + (hex(h.id) -> rec), st.order :+ hex(h.id), if (moved) rec.chainDigest else st.bestChainDigest,
          if (moved) h.height else st.tipHeight, if (moved) h.id else st.tipId, if (moved) cumWork else st.tipWork)
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> ByteArrayConstant(h.bytes), 3.toByte -> ByteArrayConstant(parentLookup),
          4.toByte -> AvlTreeConstant(RelayHarness.tree(parent.chainDigest)), 5.toByte -> ByteArrayConstant(chainInsert),
          6.toByte -> ByteArrayConstant(allInsert), 7.toByte -> ByteArrayConstant(cumWork.toByteArray))
        val take = a.get("take").map(_.toLong).getOrElse(0L)   // reward the relayer takes out of the box
        val outTree = if (a.get("bend").contains("script")) hex(compile("{ sigmaProp(HEIGHT > 0) }").bytes) else hex(tree.bytes)
        val relayOut = outJson(L("selfValue") - take, outTree, height, Seq((a("nft"), 1L)), after.registers)
        System.err.println(s"tip moved: $moved; tip now ${hex(after.tipId).take(12)} at ${after.tipHeight}; headers held ${after.recs.size}")
        println(txJson(a("self"), vars, a("fund"), Seq(), relayOut +: feeAndChange(height, take, 0L)))

      // ---------- Vault ----------
      case "vault-tree" | "vault-init" =>
        val src = Source.fromFile(dir + "/vault_v0.es").mkString
        val zeros = "\"" + ("0" * 64) + "\""; val G1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        val filled = a("signers").split(",").foldLeft(src.replaceFirst(zeros, q(a("relayNft"))).replaceFirst(zeros, q(a("poolNft"))))((s, k) => s.replaceFirst(G1, k))
        val tree = compile(filled)
        val empty = RelayHarness.tree(prover(Seq()).digest)
        val regs: Regs = Map(R4 -> AvlTreeConstant(empty), R5 -> AvlTreeConstant(empty), R6 -> LongConstant(0L),
          R7 -> LongArrayConstant(Array(0L, 0L)), R8 -> LongConstant(0L))
        println(s"""{"tree":${q(hex(tree.bytes))},"registers":${regsJson(regs)}}""")
      case "vault-lock" | "vault-pause" =>
        // state is passed in: the locks made so far as "recipientHashHex:amount" in order, plus the pause height
        val locks = a("locks").split(",").filter(_.nonEmpty).map { s => val p = s.split(":"); (unhex(p(0)), p(1).toLong) }.toVector
        def key(n: Long): Array[Byte] = Blake2b256(long8(n))
        val rows = locks.zipWithIndex.map { case ((r, amt), i) => (key(i.toLong), r ++ long8(amt)) }
        val until = L("until"); val height = a("height").toInt
        def regs(rs: Seq[(Array[Byte], Array[Byte])], next: Long, u: Long): Regs = Map(
          R4 -> AvlTreeConstant(RelayHarness.tree(prover(rs).digest)), R5 -> AvlTreeConstant(RelayHarness.tree(prover(Seq()).digest)),
          R6 -> LongConstant(next), R7 -> LongArrayConstant(Array(0L, 0L)), R8 -> LongConstant(u))
        if (args(0) == "vault-lock") {
          val amount = L("amount"); val recorded = a.get("recorded").map(_.toLong).getOrElse(amount)
          val recipient = unhex(a("recipient"))
          val k = key(locks.size.toLong); val row = recipient ++ long8(recorded)
          val proof = insertProof(prover(rows), k, row).get
          val vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(recipient), 2.toByte -> ByteArrayConstant(proof))
          val out = outJson(L("selfValue") + amount, a("tree"), height, Seq((a("nft"), 1L)), regs(rows :+ ((k, row)), locks.size + 1L, until))
          println(txJson(a("self"), vars, a("fund"), Seq(), out +: feeAndChange(height, 0L, amount)))
        } else {
          val vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(2.toByte))
          val out = outJson(L("selfValue") + a.get("valueDelta").map(_.toLong).getOrElse(0L), a("tree"), height, Seq((a("nft"), 1L)), regs(rows, locks.size.toLong, L("newUntil")))
          println(txJson(a("self"), vars, a("fund"), Seq(), out +: feeAndChange(height, 0L, a.get("valueDelta").map(_.toLong).getOrElse(0L))))
        }
    }
  }
}
