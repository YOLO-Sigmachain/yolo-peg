//> using scala 2.12.18
//> using dep org.ergoplatform::ergo-appkit:6.0.1

// Builds and signs Ergo mainnet transactions for the peg test run. It NEVER sends: it prints the signed
// transaction as JSON and the Python driver checks it with the node, then sends it.
//
// The LENDER phrase comes in the environment variable LENDER_MNEMONIC and is never printed or logged.
// Node: NODE_URL (the local mainnet node). Only keyless reads are made from here.
//
// Commands
//   addr                                   print the master and EIP-3 index 0 addresses of the phrase
//   mint  <fundBoxId> <name> <desc> <amount> <decimals> <fee>
//   build <spec.json> <fee>                inputs (with context variables), data inputs and outputs from the spec;
//                                          fee and change to LENDER are added here. Tokens not placed in an
//                                          output go to the change box, never burned.

import org.ergoplatform.appkit._
import org.ergoplatform.appkit.impl.ErgoTreeContract
import org.ergoplatform.sdk.{ErgoToken, SecretString}
import sigma.serialization.ErgoTreeSerializer
import scala.collection.JavaConverters._
import scala.io.Source

object Signer {
  def unhex(s: String): Array[Byte] = s.grouped(2).map(Integer.parseInt(_, 16).toByte).toArray

  def main(args: Array[String]): Unit = {
    val node = sys.env.getOrElse("NODE_URL", "http://127.0.0.1:9053/")
    val phrase = sys.env.getOrElse("LENDER_MNEMONIC", sys.error("LENDER_MNEMONIC not set"))
    // appkit 6.0.1's createWithoutExplorer refuses a missing explorer, so the node-only data source is built here
    val api = new org.ergoplatform.restapi.client.ApiClient(node, "ApiKeyAuth", "")
    val ds = new org.ergoplatform.appkit.impl.NodeDataSourceImpl(api)
    locally { val ctx: BlockchainContext = new org.ergoplatform.appkit.impl.BlockchainContextBuilderImpl(ds, NetworkType.MAINNET).build()
      val prover = ctx.newProverBuilder()
        .withMnemonic(SecretString.create(phrase), SecretString.empty(), false)
        .withEip3Secret(0).build()
      val eip3 = prover.getEip3Addresses.get(0)
      val payer = Address.create(sys.env.getOrElse("PAYER_ADDRESS", eip3.toString))
      args(0) match {
        case "addr" =>
          println(s"""{"master":"${prover.getAddress}","eip3_0":"$eip3"}""")
        case "mint" =>
          val Array(_, fundId, name, desc, amount, decimals, fee) = args
          val fund = ctx.getBoxesById(fundId)
          val tb = ctx.newTxBuilder()
          val out = tb.outBoxBuilder().value(1000000L)
            .mintToken(new Eip4Token(fundId, amount.toLong, name, desc, decimals.toInt))
            .contract(payer.toErgoContract).build()
          val utx = tb.addInputs(fund: _*).addOutputs(out).fee(fee.toLong).sendChangeTo(payer).build()
          println(prover.sign(utx).toJson(false))
        case "build" =>
          val spec = io.circe.parser.parse(Source.fromFile(args(1)).mkString).toOption.get
          val c = spec.hcursor
          val ins = c.downField("inputs").values.get.toSeq.map { j =>
            val id = j.hcursor.downField("boxId").as[String].toOption.get
            val ext = j.hcursor.downField("extension").focus.flatMap(_.asObject).map(_.toList).getOrElse(Nil)
            val box = ctx.getBoxesById(id)(0)
            val vars = ext.sortBy(_._1.toInt).map { case (k, v) => new ContextVar(k.toByte, ErgoValue.fromHex(v.asString.get)) }
            if (vars.isEmpty) box else box.withContextVars(vars: _*)
          }
          val dataIds = c.downField("dataInputs").values.map(_.toSeq).getOrElse(Nil).map(_.hcursor.downField("boxId").as[String].toOption.get)
          val datas = if (dataIds.isEmpty) Array[InputBox]() else ctx.getBoxesById(dataIds: _*)
          val tb = ctx.newTxBuilder()
          val outs = c.downField("outputs").values.get.toSeq.map { j =>
            val o = j.hcursor
            val tree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(unhex(o.downField("ergoTree").as[String].toOption.get))
            val toks = o.downField("assets").values.map(_.toSeq).getOrElse(Nil).map { t =>
              new ErgoToken(t.hcursor.downField("tokenId").as[String].toOption.get, t.hcursor.downField("amount").as[Long].toOption.get) }
            val regs = o.downField("additionalRegisters").focus.flatMap(_.asObject).map(_.toList).getOrElse(Nil)
              .sortBy(_._1).map { case (_, v) => ErgoValue.fromHex(v.asString.get) }
            var b = tb.outBoxBuilder().value(o.downField("value").as[Long].toOption.get)
              .contract(new ErgoTreeContract(tree, NetworkType.MAINNET))
            if (toks.nonEmpty) b = b.tokens(toks: _*)
            if (regs.nonEmpty) b = b.registers(regs: _*)
            o.downField("creationHeight").as[Int].toOption.foreach(h => b = b.creationHeight(h))
            b.build()
          }
          var utb = tb.addInputs(ins: _*).addOutputs(outs: _*).fee(args(2).toLong).sendChangeTo(payer)
          if (datas.nonEmpty) utb = utb.addDataInputs(datas: _*)
          println(prover.sign(utb.build()).toJson(false))
      }
    }
  }
}
