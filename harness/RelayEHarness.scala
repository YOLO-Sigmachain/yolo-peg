// Harness for the Relay E stand-in (relay_e_v0.es): real YOLO headers from the private test chain.
// Run: scala-cli ... --main-class RelayEHarness RelayHarness.scala PegHarness.scala RelayEHarness.scala -- <dir> <yolo headers> <ergo headers>
import sigma.VersionContext
import sigma.util.NBitsUtils
import scala.io.Source
import RelayHarness._

object RelayEHarness {
  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val dir = args(0); val yolo = load(args(1)); val ergo = load(args(2))
    val relayE = compile(Source.fromFile(dir + "/relay_e_v0.es").mkString)
    val relayY = compile(Source.fromFile(dir + "/relay_y_v0.es").mkString)
    println(s"relay_e_v0 tree: ${relayE.bytes.length} bytes")
    def y(h: Int): H = yolo.find(_.height == h).get
    val first = yolo.head.height

    println("\n== Relay E: real YOLO headers across a real difficulty change ==")
    var st = startAt(y(first))
    for (h <- yolo.tail) {
      val note = if (h.nBits != y(h.height - 1).nBits) "  <- difficulty changes here for real" else ""
      val r = submit(relayE, st, h); check(s"extend (${h.height}, nBits ${h.nBits})$note", true, r._1); st = r._2
    }
    println("\n== Relay E: refusals ==")
    val s0 = startAt(y(first)); val h1 = y(first + 1)
    check("bad work: nonce changed by one bit", false, submit(relayE, s0, rebuilt(h1, bs => { bs(bs.length - 1) = (bs(bs.length - 1) ^ 1).toByte; bs }))._1)
    check("bad work: timestamp changed by one bit", false, submit(relayE, s0, rebuilt(h1, bs => { bs(131) = (bs(131) ^ 1).toByte; bs }))._1)
    check("unknown parent", false, submit(relayE, s0, y(first + 2))._1)
    check("inside a period, parent recorded with a different difficulty", false,
      submit(relayE, start(y(first).id, first, NBitsUtils.encodeCompactBits(y(first).diff * 99 / 100), y(first).diff), h1)._1)
    val edge = yolo.find(h => h.height % 64 == 1).get; val ep = y(edge.height - 1)
    def parentWith(d: BigInt): State = start(ep.id, ep.height, NBitsUtils.encodeCompactBits(d), d)
    def rt(d: BigInt): BigInt = NBitsUtils.decodeCompactBits(NBitsUtils.encodeCompactBits(d))
    check("at the boundary, up by 1.498x", true, submit(relayE, parentWith(rt(edge.diff * 2 / 3 + edge.diff / 1000)), edge)._1)
    check("at the boundary, up by 1.502x", false, submit(relayE, parentWith(rt(edge.diff * 2 / 3 - edge.diff / 1000)), edge)._1)
    check("at the boundary, down to 0.4995x", false, submit(relayE, parentWith(rt(edge.diff * 2 + edge.diff / 500)), edge)._1)
    check("output moved to another script", false, submit(relayE, s0, h1, Bend(outTree = _ => compile("{ sigmaProp(HEIGHT > 0) }")))._1)
    val REWARD = 10000000L; val FLOOR = 5000000000L   // 0.01 ERG; 5 ERG, enough for decades of storage rent
    check("relayer takes the reward when the tip moves (box holds 6 ERG)", true, submit(relayE, s0, h1, Bend(selfValue = 6000000000L, outValueDelta = -REWARD))._1)
    check("relayer takes twice the reward", false, submit(relayE, s0, h1, Bend(selfValue = 6000000000L, outValueDelta = -2 * REWARD))._1)
    check("box holds exactly floor + reward: reward allowed", true, submit(relayE, s0, h1, Bend(selfValue = FLOOR + REWARD, outValueDelta = -REWARD))._1)
    check("box holds one nano less than floor + reward: no reward", false, submit(relayE, s0, h1, Bend(selfValue = FLOOR + REWARD - 1, outValueDelta = -REWARD))._1)
    check("  same box, header accepted without a reward", true, submit(relayE, s0, h1, Bend(selfValue = FLOOR + REWARD - 1))._1)
    check("box holds 2 ERG (under the old 1 ERG floor this paid): no reward", false, submit(relayE, s0, h1, Bend(selfValue = 2000000000L, outValueDelta = -REWARD))._1)
    val srcE = Source.fromFile(dir + "/relay_e_v0.es").mkString; assert(srcE.contains(minDiffZero))
    def minE(d: BigInt) = compile(srcE.replace(minDiffZero, "bigInt(\"" + d + "\")"))
    check("MIN_DIFF equal to the header's difficulty: reward paid", true, submit(minE(h1.diff), s0, h1, Bend(selfValue = 6000000000L, outValueDelta = -REWARD))._1)
    check("MIN_DIFF one above the header's difficulty: reward refused", false, submit(minE(h1.diff + 1), s0, h1, Bend(selfValue = 6000000000L, outValueDelta = -REWARD))._1)
    check("  same header without the reward: still accepted", true, submit(minE(h1.diff + 1), s0, h1, Bend(selfValue = 6000000000L))._1)
    def deepE(gap: Int): State = startAt(y(first)).copy(tipHeight = first + gap, tipId = scorex.crypto.hash.Blake2b256("far tip".getBytes), tipWork = y(first).diff * 100000)
    check("parent 1,000,000 below the tip (no limit)", true, submit(relayE, deepE(1000000), h1)._1)

    // relay_e_mainnet_v0.es: no reward, and the box may never fall below its floor.
    val relayM = compile(Source.fromFile(dir + "/relay_e_mainnet_v0.es").mkString)
    println(s"\n== Relay E, mainnet variant (tree ${relayM.bytes.length} bytes) ==")
    check("extend the tip, value kept", true, submit(relayM, s0, h1, Bend(selfValue = FLOOR))._1)
    check("extend the tip, taking 0.01 ERG", false, submit(relayM, s0, h1, Bend(selfValue = 6000000000L, outValueDelta = -REWARD))._1)
    check("extend the tip, taking one nano", false, submit(relayM, s0, h1, Bend(selfValue = 6000000000L, outValueDelta = -1L))._1)
    check("a box made below the floor cannot be advanced", false, submit(relayM, s0, h1, Bend(selfValue = FLOOR - 1))._1)
    check("  until it is topped up to the floor in the same transaction", true, submit(relayM, s0, h1, Bend(selfValue = FLOOR - 1, outValueDelta = 1L))._1)
    check("bad work: nonce changed by one bit", false, submit(relayM, s0, rebuilt(h1, bs => { bs(bs.length - 1) = (bs(bs.length - 1) ^ 1).toByte; bs }))._1)

    println("\n== The two relays do not accept each other's chain ==")
    val e0 = ergo.find(_.height == 1924816).get; val e1 = ergo.find(h => h.height == 1924817).get
    check("Relay E given a real Ergo header (valid under Ergo's rule only)", false, submit(relayE, startAt(e0), e1)._1)
    check("Relay Y given the same Ergo header", true, submit(relayY, startAt(e0), e1)._1)
    check("Relay Y given a real YOLO header (valid under YOLO's rule only)", false, submit(relayY, s0, h1)._1)

    println(s"\nTOTAL: $pass passed, $fail failed")
    if (fail > 0) sys.exit(1)
  }
}
