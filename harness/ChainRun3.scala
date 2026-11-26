// Builds batch relay transactions for the private YOLO test chain. Prints JSON for POST /wallet/transaction/sign.
// Commands: init (tree + registers), step (one batch). Every argument is key=value.
import org.ergoplatform._
import sigma.VersionContext
import scala.io.Source
import RelayHarness._
import BatchHarness._
import ChainRun.{q, regsJson, outJson, txJson, FEE_TREE}

object ChainRun3 {
  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val a = args.drop(1).map { kv => val i = kv.indexOf('='); kv.substring(0, i) -> kv.substring(i + 1) }.toMap
    val dir = a("dir")
    val hs = load(a("headers")); def byId(id: String): H = hs.find(h => hex(h.id) == id).get
    val batchTree = compile(Source.fromFile(dir + "/" + a("relayFile")).mkString)
    val start = byId(a("start"))
    args(0) match {
      case "init" =>
        println(s"""{"tree":${q(hex(batchTree.bytes))},"registers":${regsJson(startAt(start).registers)}}""")
      case "step" =>
        // replay what the relay already holds; the single-header relay builds the same records in the same order
        val single = compile(Source.fromFile(dir + "/" + a("singleFile")).mkString)
        var st = startAt(start)
        a("done").split(",").filter(_.nonEmpty).foreach { id => st = submit(single, st, byId(id))._2 }
        val batch = a("next").split(",").map(byId).toSeq
        val s = submitBatch(batchTree, st, batch)
        val height = a("height").toInt; val fee = a("fee").toLong
        val out = outJson(a("selfValue").toLong, hex(batchTree.bytes), height, Seq((a("nft"), 1L)), s.after.registers)
        val change = a("fundValue").toLong - fee
        System.err.println(s"batch of ${batch.size}: script accepted in the harness: ${s.r.accepted} (cost ${s.r.cost}); estimated size ${txSize(s)} bytes; tip ${s.after.tipHeight}")
        println(txJson(a("self"), s.vars, a("fund"), Seq(),
          Seq(out, outJson(fee, FEE_TREE, height, Seq(), Map()), outJson(change, a("changeTree"), height, Seq(), Map()))))
    }
  }
}
