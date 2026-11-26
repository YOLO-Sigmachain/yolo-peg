// Script cost and transaction size of a batch relay update when the relay already holds K headers.
// The relay's existing history is K synthetic entries (random 32-byte ids) in both trees, around one real start
// header; the batch is N real headers after it. The contract is evaluated for real, so cost and acceptance are
// exact for a relay of that size. Proof sizes depend on tree depth, not on what the old entries are.
// Run: scala-cli ... --main-class MeasureDeep RelayHarness.scala PegHarness.scala BatchHarness.scala MeasureDeep.scala -- <dir> <relay file> <headers> <label> <cost limit> <K,...> <N,...>
import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7, R8}
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.Insert
import scorex.crypto.hash.Blake2b256
import sigma.{Colls, VersionContext}
import sigma.ast._
import scala.io.Source
import RelayHarness._
import BatchHarness._

object MeasureDeep {
  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val dir = args(0); val tree = compile(Source.fromFile(dir + "/" + args(1)).mkString)
    val hs = load(args(2)); val label = args(3); val limit = args(4).toLong
    val ks = args(5).split(",").map(_.toInt); val ns = args(6).split(",").map(_.toInt)
    val p = if (label.startsWith("Relay Y")) Params("YOLO", 2000, 100, 100, 100) else Params("Ergo", 2407, 298, 100, 100)
    val h0 = hs.head
    println(s"\n$label: transaction cost limit $limit, size limit 98,304 bytes")
    println(f"${"K held"}%9s | ${"N"}%4s | ${"script cost"}%11s | ${"tx cost"}%8s | ${"tx bytes"}%8s | ${"bytes/hdr"}%9s | fits")
    for (k <- ks) {
      val rnd = new scala.util.Random(k)
      val old = (1 to k).map { _ => val id = new Array[Byte](32); rnd.nextBytes(id); id }
      def chainProver() = { val pr = prover(Seq()); old.foreach(id => pr.performOneOperation(Insert(ADKey @@ id, ADValue @@ long8(1L)))); pr.performOneOperation(Insert(ADKey @@ h0.id, ADValue @@ long8(h0.height))); pr.generateProof(); pr }
      val chainDigest0 = chainProver().digest
      val work0 = h0.diff * 1000
      val row0 = long8(h0.height) ++ long8(h0.nBits) ++ chainDigest0 ++ work0.toByteArray
      def allProver() = { val pr = prover(Seq()); old.foreach(id => pr.performOneOperation(Insert(ADKey @@ id, ADValue @@ (long8(1L) ++ long8(1L) ++ chainDigest0 ++ BigInt(7).toByteArray)))); pr.performOneOperation(Insert(ADKey @@ h0.id, ADValue @@ row0)); pr.generateProof(); pr }
      val allDigest0 = allProver().digest
      var lastFit = 0
      for (n <- ns if n < hs.size) {
        val batch = hs.slice(1, n + 1)
        val all = allProver(); val parentLookup = lookupProof(all, h0.id)
        val cp = chainProver()
        var work = work0
        val proofs = batch.map { h => work = work + h.diff; insertProof(cp, h.id, long8(h.height)).get -> (cp.digest, work.toByteArray) }
        batch.indices.foreach { i => all.performOneOperation(Insert(ADKey @@ batch(i).id, ADValue @@ (long8(batch(i).height) ++ long8(batch(i).nBits) ++ proofs(i)._2._1 ++ proofs(i)._2._2))) }
        val allProof = all.generateProof()
        val regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map(R4 -> AvlTreeConstant(RelayHarness.tree(chainDigest0)), R5 -> AvlTreeConstant(RelayHarness.tree(allDigest0)),
          R6 -> IntConstant(h0.height), R7 -> ByteArrayConstant(h0.id), R8 -> BigIntConstant(work0.bigInteger))
        val outRegs = regs ++ Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> AvlTreeConstant(RelayHarness.tree(proofs.last._2._1)), R5 -> AvlTreeConstant(RelayHarness.tree(all.digest)),
          R6 -> IntConstant(batch.last.height), R7 -> ByteArrayConstant(batch.last.id), R8 -> BigIntConstant(work.bigInteger))
        val self = new ErgoBox(1000000000L, tree, tokens(relayNft), regs, txId, 0.toShort, 100)
        val out = new ErgoBoxCandidate(self.value, tree, 1000, tokens(relayNft), outRegs)
        val cc = { (xs: Seq[Array[Byte]]) => Constant[SType](Colls.fromArray(xs.map(x => Colls.fromArray(x)).toArray).asInstanceOf[SType#WrappedType], SCollection(SCollection(SByte))) }
        val vars = Map[Byte, EvaluatedValue[_ <: SType]](1.toByte -> cc(batch.map(_.bytes)), 3.toByte -> ByteArrayConstant(parentLookup),
          4.toByte -> AvlTreeConstant(RelayHarness.tree(chainDigest0)), 5.toByte -> cc(proofs.map(_._1)), 6.toByte -> ByteArrayConstant(allProof),
          7.toByte -> cc(proofs.map(_._2._2)), 8.toByte -> cc(proofs.map(_._2._1)))
        val longest = (proofs.map(_._1.length) :+ allProof.length).max
        if (longest > 65535) {
          println(f"$k%9d | $n%4d | ${"-"}%11s | ${"-"}%8s | ${"-"}%8s | ${"-"}%9s | no: the all-headers proof is $longest bytes, over the 65,535 a byte collection may hold")
        } else {
          val r = evaluate(tree, self, out, vars)
          val s = Sub(r, null, vars, self, out)
          val c = txCost(p, r.cost); val z = txSize(s)
          val fits = r.accepted && c <= limit && z <= 98304
          if (fits) lastFit = n
          println(f"$k%9d | $n%4d | ${r.cost}%11d | $c%8d | $z%8d | ${z / n}%9d | ${if (fits) "yes" else if (!r.accepted) "REFUSED: " + r.why else "no: over 98,304 bytes"}")
        }
      }
      println(f"$k%9d | largest N that fits: $lastFit")
    }
  }
}
