// Builds the transactions for a full round trip on one test chain: lock, claim, return, release.
// Prints JSON for the node's POST /wallet/transaction/sign. Every argument is key=value.
//
// A singleton's state is passed in:  grow=recipientHex:amount,...   (its own records, by number)
//                                    paid=number:recipientHex:amount,...   (its registry)
//                                    capStart= capUsed= until=
// Commands: init, add (lock / return), pay (release / claim), relay-init, relay-step.

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8}
import scorex.crypto.hash.Blake2b256
import sigma.VersionContext
import sigma.ast._
import scala.io.Source
import RelayHarness._
import ChainRun.{Regs, q, regsJson, varsJson, outJson, FEE_TREE}

object ChainRun2 {
  def key(n: Long): Array[Byte] = Blake2b256(long8(n))
  def inJson(id: String, vars: Map[Byte, EvaluatedValue[_ <: SType]] = Map()): String = s"""{"boxId":${q(id)},"extension":${varsJson(vars)}}"""
  def tx(ins: Seq[String], dataIds: Seq[String], outs: Seq[String]): String =
    s"""{"inputs":[${ins.mkString(",")}],"dataInputs":[${dataIds.map(d => s"""{"boxId":${q(d)}}""").mkString(",")}],"outputs":[${outs.mkString(",")}]}"""

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val a = args.drop(1).map { kv => val i = kv.indexOf('='); kv.substring(0, i) -> kv.substring(i + 1) }.toMap
    val dir = a("dir")
    def L(k: String): Long = a(k).toLong
    def Lo(k: String, d: Long): Long = a.get(k).map(_.toLong).getOrElse(d)
    val fee = Lo("fee", 5000000L)
    val isVault = a.get("side").contains("vault")
    def rowsOf(s: String): Vector[(Array[Byte], Array[Byte])] = s.split(",").filter(_.nonEmpty).zipWithIndex.map { case (e, i) =>
      val p = e.split(":"); (key(i.toLong), unhex(p(0)) ++ long8(p(1).toLong)) }.toVector
    def paidOf(s: String): Vector[(Array[Byte], Array[Byte])] = s.split(",").filter(_.nonEmpty).map { e =>
      val p = e.split(":"); (key(p(0).toLong), unhex(p(1)) ++ long8(p(2).toLong)) }.toVector
    def regs(grow: Seq[(Array[Byte], Array[Byte])], paid: Seq[(Array[Byte], Array[Byte])], next: Long, cs: Long, cu: Long, until: Long): Regs = {
      val g = AvlTreeConstant(RelayHarness.tree(prover(grow).digest)); val p = AvlTreeConstant(RelayHarness.tree(prover(paid).digest))
      Map(R4 -> (if (isVault) g else p), R5 -> (if (isVault) p else g), R6 -> LongConstant(next), R7 -> LongArrayConstant(Array(cs, cu)), R8 -> LongConstant(until))
    }
    def selfTokens(held: Long): Seq[(String, Long)] = if (isVault) Seq((a("nft"), 1L)) else Seq((a("nft"), 1L), (a("wyolo"), held))
    def relayTree: ErgoTree = compile(Source.fromFile(dir + "/" + a.getOrElse("relayFile", "relay_e_v0.es")).mkString)
    def relayState(tree: ErgoTree): State = {
      val hs = load(a("headers")); def byId(id: String): H = hs.find(h => hex(h.id) == id).get
      var st = startAt(byId(a("start")))
      a("done").split(",").filter(_.nonEmpty).foreach { id => st = submit(tree, st, byId(id))._2 }
      st
    }

    args(0) match {
      case "init" =>
        val file = if (isVault) "vault_v0.es" else "pool_v0.es"
        var src = Source.fromFile(dir + "/" + file).mkString
        val zeros = "\"" + ("0" * 64) + "\""; val G1 = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        src = src.replaceFirst(zeros, q(a("relayNft"))).replaceFirst(zeros, q(a("otherNft")))
        src = a("signers").split(",").foldLeft(src)((s, k) => s.replaceFirst(G1, k))
        a.get("depth").foreach { d =>   // TEST ONLY: a shallow depth so a run does not need hours of blocks
          val from = if (isVault) "val DEPTH     = 30 " else "val DEPTH      = 720"
          require(src.contains(from)); src = src.replace(from, (if (isVault) "val DEPTH     = " else "val DEPTH      = ") + d + " ")
        }
        println(s"""{"tree":${q(hex(compile(src).bytes))},"registers":${regsJson(regs(Seq(), Seq(), 0L, 0L, 0L, 0L))}}""")

      case "add" =>   // lock on the Vault, return on the Pool
        val grow = rowsOf(a("grow")); val paid = paidOf(a("paid")); val height = a("height").toInt
        val amount = L("amount"); val recipient = unhex(a("recipient"))
        val k = key(grow.size.toLong); val row = recipient ++ long8(amount)
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(recipient),
          2.toByte -> ByteArrayConstant(insertProof(prover(grow), k, row).get))
        val newRegs = regs(grow :+ ((k, row)), paid, grow.size + 1L, L("capStart"), L("capUsed"), L("until"))
        if (isVault) {
          val out = outJson(L("selfValue") + amount, a("tree"), height, selfTokens(0), newRegs)
          val change = L("fundValue") - amount - fee
          println(tx(Seq(inJson(a("self"), vars), inJson(a("fund"))), Seq(),
            Seq(out, outJson(fee, FEE_TREE, height, Seq(), Map()), outJson(change, a("changeTree"), height, Seq(), Map()))))
        } else {
          // third input: a wallet box holding wYOLO. What is not returned goes back to the wallet; no token is dropped.
          val out = outJson(L("selfValue"), a("tree"), height, selfTokens(L("held") + amount), newRegs)
          val left = L("tokenBoxAmount") - amount; require(left >= 0)
          val change = L("fundValue") + L("tokenBoxValue") - fee
          println(tx(Seq(inJson(a("self"), vars), inJson(a("fund")), inJson(a("tokenBox"))), Seq(a("relay")),
            Seq(out, outJson(fee, FEE_TREE, height, Seq(), Map()),
              outJson(change, a("changeTree"), height, if (left > 0) Seq((a("wyolo"), left)) else Seq(), Map()))))
        }

      case "pay" =>   // release on the Vault, claim on the Pool
        val grow = rowsOf(a("grow")); val paid = paidOf(a("paid")); val height = a("height").toInt
        val srcGrow = rowsOf(a("srcGrow")); val n = L("keyN"); val k = key(n)
        val row = srcGrow(n.toInt)._2; val amount = java.nio.ByteBuffer.wrap(row.slice(32, 40)).getLong
        val rt = relayTree; val st = relayState(rt)
        val hs = load(a("headers")); val hd = hs.find(h => hex(h.id) == a("header")).get
        val best = st.recs(hex(st.tipId)).chain
        val window = if (isVault) 2880 else 720
        val fresh = height.toLong >= L("capStart") + window
        val cs = if (fresh) height.toLong else L("capStart"); val cu = (if (fresh) 0L else L("capUsed")) + amount
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](0.toByte -> ByteConstant(1.toByte), 1.toByte -> ByteArrayConstant(hd.bytes),
          2.toByte -> ByteArrayConstant(lookupProof(prover(best), hd.id)), 3.toByte -> ByteArrayConstant(lookupProof(prover(st.allEntries), hd.id)),
          4.toByte -> ByteArrayConstant(unhex(a("srcBytes"))), 5.toByte -> ByteArrayConstant(unhex(a("stateProof"))),
          6.toByte -> ByteArrayConstant(k), 7.toByte -> ByteArrayConstant(lookupProof(prover(srcGrow), k)),
          8.toByte -> ByteArrayConstant(insertProof(prover(paid), k, row).getOrElse(Array[Byte]())))
        // a second payment of the same record cannot be built honestly; send it with the registry unchanged
        val newPaid = if (paid.exists(e => hex(e._1) == hex(k))) paid else paid :+ ((k, row))
        val newRegs = regs(grow, newPaid, grow.size.toLong, cs, cu, L("until"))
        val feeOut = outJson(fee, FEE_TREE, height, Seq(), Map())
        System.err.println(s"amount $amount; header ${hd.height} on best chain: ${best.exists(e => hex(e._1) == hex(hd.id))}; relay tip ${st.tipHeight}")
        if (isVault) {
          val out = outJson(L("selfValue") - amount, a("tree"), height, selfTokens(0), newRegs)
          val payOut = outJson(amount, a("payTree"), height, Seq(), Map())
          println(tx(Seq(inJson(a("self"), vars), inJson(a("fund"))), Seq(a("relay")),
            Seq(out, payOut, feeOut, outJson(L("fundValue") - fee, a("changeTree"), height, Seq(), Map()))))
        } else {
          val out = outJson(L("selfValue"), a("tree"), height, selfTokens(L("held") - amount), newRegs)
          val payOut = outJson(1000000L, a("payTree"), height, Seq((a("wyolo"), amount)), Map())
          println(tx(Seq(inJson(a("self"), vars), inJson(a("fund"))), Seq(a("relay")),
            Seq(out, payOut, feeOut, outJson(L("fundValue") - fee - 1000000L, a("changeTree"), height, Seq(), Map()))))
        }

      case "relay-init" =>
        val hs = load(a("headers")); val start = hs.find(h => hex(h.id) == a("start")).get
        println(s"""{"tree":${q(hex(relayTree.bytes))},"registers":${regsJson(startAt(start).registers)}}""")

      case "relay-step" =>
        val tree = relayTree; val st = relayState(tree)
        val hs = load(a("headers")); val h = hs.find(x => hex(x.id) == a("next")).get
        val height = a("height").toInt
        val parent = st.recs(hex(h.parentId)); val cumWork = parent.cumWork + h.diff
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
        val out = outJson(L("selfValue"), hex(tree.bytes), height, Seq((a("nft"), 1L)), after.registers)
        System.err.println(s"relay tip now ${after.tipHeight}; headers held ${after.recs.size}")
        println(tx(Seq(inJson(a("self"), vars), inJson(a("fund"))), Seq(),
          Seq(out, outJson(fee, FEE_TREE, height, Seq(), Map()), outJson(L("fundValue") - fee, a("changeTree"), height, Seq(), Map()))))
    }
  }
}
