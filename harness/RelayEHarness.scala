// Harness for the Relay E stand-in (relay_e_v0.es): real YOLO headers from the private test chain.
// The last section uses headers of a second test chain mined with another POW_OFFSET, through TEST-ONLY relays.
// Run: scala-cli ... --main-class RelayEHarness RelayHarness.scala PegHarness.scala RelayEHarness.scala -- <dir> <yolo headers> <ergo headers> <yolo N-step headers>
import org.ergoplatform.ErgoBox.R9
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

    // No register above R8 on the output. The output with R4 to R8 only is accepted above: on relay_e_v0, "extend (123,
    // ...)" (tip moves) and "parent 1,000,000 below the tip (no limit)" (tip stays); on relay_e_mainnet_v0, "extend the
    // tip, value kept" (tip moves) and, tip staying, the control below.
    for ((name, rel, bend) <- Seq(("relay_e_v0", relayE, Bend()), ("relay_e_mainnet_v0", relayM, Bend(selfValue = FLOOR)))) {
      println(s"\n== $name: no register above R8 on the output ==")
      check("tip moves, output's R9 set to 1,000 bytes", false, submit(rel, s0, h1, bend.copy(outExtra = spareBytes(R9)))._1)
      check("tip moves, output's R9 set to a Long", false, submit(rel, s0, h1, bend.copy(outExtra = spareLong(R9)))._1)
      check("tip stays (tip far ahead), output's R9 set to 1,000 bytes", false, submit(rel, deepE(1000000), h1, bend.copy(outExtra = spareBytes(R9)))._1)
      check("tip stays (tip far ahead), output's R9 set to a Long", false, submit(rel, deepE(1000000), h1, bend.copy(outExtra = spareLong(R9)))._1)
      if (rel eq relayM) check("  control: tip stays, output with R4 to R8 only", true, submit(rel, deepE(1000000), h1, bend)._1)
    }

    // ---------- the three header rules: work bytes, decoded difficulty, canonical header bytes ----------
    // Headers below are made from the real 122 to 130 of this file and mined again (RelayHarness.mineYolo, starting at
    // a nonce found once, so no search runs here).
    require(first == 122 && y(122).nBits == 0x02138800L && y(129).nBits == 0x021d4c00L, "expects yolo-headers-boundary.txt")
    val h2 = y(first + 2)
    val a123 = remined(h1, 0x02138801L, y(122).id, NONCE_123_ALT)
    val a124 = remined(h2, 0x02138800L, a123.id, NONCE_124_ON_ALT)
    val a129 = remined(y(129), 0x021d4c01L, y(128).id, NONCE_129_ALT)
    val a130 = remined(y(130), 0x021d4c00L, a129.id, NONCE_130_ON_ALT)
    val v1 = version1Yolo(h1, NONCE_123_V1)
    val sz1 = sizeByteOneYolo(h1, NONCE_123_SIZE1)
    for ((name, rel, bend) <- Seq(("relay_e_v0", relayE, Bend()), ("relay_e_mainnet_v0", relayM, Bend(selfValue = FLOOR)))) {
      val src = Source.fromFile(dir + "/" + name + ".es").mkString
      println(s"\n== $name: the cumulative work bytes must be the work's toBytes ==")
      check("work bytes zero-padded to 65,500 bytes", false, submit(rel, s0, h1, bend.copy(workBytes = padTo(65500)))._1)
      check("work bytes with one extra leading 0x00", false, submit(rel, s0, h1, bend.copy(workBytes = zerosBefore(1)))._1)
      val c1 = submit(rel, s0, h1, bend)
      check("work bytes exactly the work's toBytes", true, c1._1)
      check("  after that row, its child (124) is accepted", true, submit(rel, c1._2, h2, bend)._1)

      println(s"\n== $name: inside a period the decoded difficulty is compared, not nBits ==")
      check("parent 122 recorded under 0x02138801 (also 5000), the real 123 (0x02138800)", true,
        submit(rel, start(y(122).id, 122, 0x02138801L, y(122).diff), h1, bend)._1)
      check("parent 122 recorded at 5001 (another difficulty), the real 123 refused", false,
        submit(rel, start(y(122).id, 122, NBitsUtils.encodeCompactBits(BigInt(5001)), y(122).diff), h1, bend)._1)
      val m123 = submit(rel, s0, a123, bend)
      check("mined 123' with nBits 0x02138801 (5000) on the real 122, mid-period", true, m123._1)
      check("  then its child 124' with the canonical 0x02138800", true, submit(rel, m123._2, a124, bend)._1)
      val m129 = submit(rel, startAt(y(128)), a129, bend)
      check("after the boundary: mined 129' with 0x021d4c01 (7500) on the real 128", true, m129._1)
      check("  then its child 130' with the canonical 0x021d4c00", true, submit(rel, m129._2, a130, bend)._1)

      println(s"\n== $name: the header bytes must be its own serialisation, version 2 or more ==")
      check("real header 123: its own serialisation, version 4", true, submit(rel, s0, h1, bend)._1)
      check("version 1 header 123, mined so the relay's slices find valid work", false, submit(rel, s0, v1, bend)._1)
      check("  same header, TEST ONLY relay without the version check", true, submit(compile(withoutCheck(src, "hdr.version >= 2.toByte")), s0, v1, bend)._1)
      check("size byte set to 1, mined again over the raw bytes", false, submit(rel, s0, sz1, bend)._1)
      check("  same header, TEST ONLY relay without the serialisation check", true, submit(compile(withoutCheck(src, "Global.serialize(hdr) == hb")), s0, sz1, bend)._1)
    }
    println(s"      version 1 header: version ${v1.parsed.version}, serialises back to itself ${java.util.Arrays.equals(serialized(v1), v1.bytes)}; " +
      s"size byte 1 header: serialises back to itself ${java.util.Arrays.equals(serialized(sz1), sz1.bytes)}")

    println("\n== The two relays do not accept each other's chain ==")
    val e0 = ergo.find(_.height == 1924816).get; val e1 = ergo.find(h => h.height == 1924817).get
    check("Relay E given a real Ergo header (valid under Ergo's rule only)", false, submit(relayE, startAt(e0), e1)._1)
    check("Relay Y given the same Ergo header", true, submit(relayY, startAt(e0), e1)._1)
    check("Relay Y given a real YOLO header (valid under YOLO's rule only)", false, submit(relayY, s0, h1)._1)

    // ---------- proof-of-work height: the shipped constants and the table size schedule ----------
    def fact(name: String, ok: Boolean): Unit = {
      if (ok) RelayHarness.pass += 1 else RelayHarness.fail += 1
      println(f"${if (ok) "PASS" else "FAIL"} | holds  | $name%-66s |")
    }
    println(s"\n== Proof-of-work height ($POW_OFFSET + height / $POW_DIVISOR) and the table size schedule ==")
    val stepOf = (ph: Int) => if (ph < 614400) 0 else ((if (ph < 4198400) ph else 4198400) - 614400) / 51200 + 1   // as in the contracts
    val edges = Seq(0, 614399, Int.MaxValue) ++ (0 until 75).flatMap(k => Seq(-1, 0, 1).map(_ + 614400 + k * 51200))
    for (file <- Seq("relay_e_v0.es", "relay_e_batch_v0.es", "relay_e_mainnet_v0.es")) {
      val s = Source.fromFile(dir + "/" + file).mkString
      val phLine = "val ph       = POW_OFFSET + " + (if (file == "relay_e_batch_v0.es") "h" else "hdr") + ".height / POW_DIVISOR"
      val nStepLine = "val nStep    = if (ph < 614400) 0 else ((if (ph < 4198400) ph else 4198400) - 614400) / 51200 + 1"
      fact(s"$file: POW_OFFSET = $POW_OFFSET and POW_DIVISOR = $POW_DIVISOR", Seq(powOffsetLine, powDivisorLine, phLine, nStepLine).forall(occursOnce(s, _)))
      val tab = """N_TABLE = Coll\(([^)]*)\)""".r.findFirstMatchIn(s).get.group(1).split(",").map(_.trim.toInt).toVector
      fact(s"$file: 72 N_TABLE entries, equal to calcN at each step edge", tab.size == 72 && edges.forall(ph => tab(stepOf(ph)) == calcN(ph)))
    }
    fact("pow height 1527810 at heights 0 to 31, N 161503965 (entry 18)", powHeight(0) == 1527810 && powHeight(31) == 1527810 && stepOf(1527810) == 18 && calcN(1527810) == 161503965)
    fact("N first changes at height 262080 (pow height 1536000, N 169579095)",
      calcN(powHeight(262079)) == 161503965 && powHeight(262080) == 1536000 && calcN(powHeight(262080)) == 169579095)
    fact("largest pow height (height 2^31 - 1) is 68636673, inside an Int", powHeight(Int.MaxValue) == 68636673)

    // ---------- a change of N, on real headers, through TEST-ONLY relays ----------
    // A chain at the shipped settings does not change N until height 262,080, so these headers come from a second YOLO test chain,
    // mined with POW_OFFSET 1,587,197 (POW_DIVISOR 32), where N goes from 169,579,095 (entry 19) to 178,057,950
    // (entry 20) at height 96. They are valid only for a relay compiled with that offset. Every relay below marked
    // "test relay" is such a TEST-ONLY variant made by withPowOffset; the shipped files carry POW_OFFSET 1,527,810,
    // checked just above.
    val TEST_OFFSET = 1587197
    val gpu = load(args(3)); def g(h: Int): H = gpu.find(_.height == h).get
    def nAt(h: Int): Int = calcN(powHeight(h, TEST_OFFSET))
    val srcT = withPowOffset(srcE, TEST_OFFSET)
    val testE = compile(srcT)
    val stepH = gpu.tail.find(h => nAt(h.height) != nAt(h.height - 1)).get; val beforeH = g(stepH.height - 1)
    println(s"\n== Relay E across a change of N: test chain mined with POW_OFFSET $TEST_OFFSET, TEST-ONLY relay ==")
    var gs = startAt(gpu.head)
    for (h <- gpu.tail) {
      val note = if (nAt(h.height) != nAt(h.height - 1)) "  <- N changes here" else ""
      val r = submit(testE, gs, h)
      check(s"test relay: extend (${h.height}, pow height ${powHeight(h.height, TEST_OFFSET)}, N ${nAt(h.height)})$note", true, r._1); gs = r._2
    }
    check(s"test relay reading one entry low: header ${stepH.height} against N ${nAt(beforeH.height)}", false,
      submit(compile(withStepShift(srcT, -1)), startAt(beforeH), stepH)._1)
    check(s"test relay reading one entry high: header ${beforeH.height} against N ${nAt(stepH.height)}", false,
      submit(compile(withStepShift(srcT, 1)), startAt(g(beforeH.height - 1)), beforeH)._1)
    check(s"shipped relay_e_v0 (POW_OFFSET $POW_OFFSET) given header ${stepH.height}", false, submit(relayE, startAt(beforeH), stepH)._1)
    val srcM = Source.fromFile(dir + "/relay_e_mainnet_v0.es").mkString
    check(s"test relay, mainnet variant: extend ${beforeH.height} to ${stepH.height}, across the change", true,
      submit(compile(withPowOffset(srcM, TEST_OFFSET)), startAt(beforeH), stepH, Bend(selfValue = FLOOR))._1)
    check(s"shipped relay_e_mainnet_v0 given header ${stepH.height}", false, submit(relayM, startAt(beforeH), stepH, Bend(selfValue = FLOOR))._1)

    println(s"\nTOTAL: $pass passed, $fail failed")
    if (fail > 0) sys.exit(1)
  }
}
