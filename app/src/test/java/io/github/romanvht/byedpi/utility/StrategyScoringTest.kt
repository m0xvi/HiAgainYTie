package io.github.romanvht.byedpi.utility

import io.github.romanvht.byedpi.data.StrategyResult
import io.github.romanvht.byedpi.data.StrategyScoring
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class StrategyScoringTest {

    @Test
    fun medianOddEvenEmpty() {
        assertEquals(300L, StrategyScoring.median(listOf(900L, 100L, 300L)))
        assertEquals(250L, StrategyScoring.median(listOf(400L, 100L, 200L, 300L)))
        assertNull(StrategyScoring.median(emptyList()))
    }

    private fun result(cmd: String, ok: Int, median: Long, ttfb: Long = 0) = StrategyResult(
        command = cmd, isCompleted = true, verdict = StrategyResult.VERDICT_TOP,
        blockedSuccess = ok, blockedTotal = 30, canarySuccess = 21, canaryTotal = 21,
        medianMs = median, avgTtfbMs = ttfb
    )

    @Test
    fun equalAvailabilitySortedByResponseTime() {
        // ByeByeDPI 1.8.3: при равной доступности выше та, что отвечает быстрее
        val slow = result("slow", 30, 1300)
        val fast = result("fast", 30, 480)
        val better = result("better", 30 - 1, 200)
        val sorted = listOf(slow, better, fast).sortedWith(StrategyScoring.comparator).map { it.command }
        assertEquals(listOf("fast", "slow", "better"), sorted)
    }

    @Test
    fun oldResultsFallBackToTtfb() {
        val old = result("old", 30, 0, ttfb = 300)
        val none = result("none", 30, 0, ttfb = 0)
        val new = result("new", 30, 500)
        val sorted = listOf(none, new, old).sortedWith(StrategyScoring.comparator).map { it.command }
        assertEquals(listOf("old", "new", "none"), sorted)
    }
}
