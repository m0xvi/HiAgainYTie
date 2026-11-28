package io.github.romanvht.byedpi.utility

import io.github.romanvht.byedpi.utility.StrategyLinter.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class StrategyLinterTest {

    private fun messages(cmd: String) = StrategyLinter.lint(cmd).map { it.message }

    @Test
    fun topStrategiesAreClean() {
        for (cmd in listOf("-o1+s -d3+s -a1", "-o3 -d7 -a1", "-o1 -r-5+se -a1",
            "-d1 -s1+s -s3+s -s6+s -s9+s -s12+s -s15+s -s20+s -s30+s -a1")) {
            assertTrue("$cmd: ${messages(cmd)}", StrategyLinter.lint(cmd).isEmpty())
        }
    }

    @Test
    fun detectsSplitCancel() {
        val issues = StrategyLinter.lint("-s5+s -s1+s -a1")
        assertTrue(issues.any { it.severity == Severity.WARN && it.message.contains("split cancel") })
    }

    @Test
    fun hostFlagEqualsSniFlag() {
        // +h для TLS = позиция SNI, как и +s: отмены нет
        assertTrue(messages("-s1+h -s3+s -a1").none { it.contains("split cancel") })
    }

    @Test
    fun fakeWithDefaultTtlIsError() {
        val issues = StrategyLinter.lint("-n \"google.com\" -Qr -d1 -f-1 -a1")
        assertTrue(StrategyLinter.hasErrors(issues))
        assertFalse(StrategyLinter.hasErrors(StrategyLinter.lint("-f-1 -Qr -n \"google.com\" -t5 -a1")))
        // md5sig рвёт все соединения на Android-ядрах без TCP_MD5SIG
        assertTrue(StrategyLinter.hasErrors(StrategyLinter.lint("-f-1 -Qr -n \"google.com\" -S -a1")))
        // -f1 безвреден при любом TTL
        assertFalse(StrategyLinter.hasErrors(StrategyLinter.lint("-f1 -a1")))
    }

    @Test
    fun disoobFollowedByOobIsError() {
        assertTrue(StrategyLinter.hasErrors(StrategyLinter.lint("-q1+s -o5+s -s14+s -a1")))
        assertFalse(StrategyLinter.hasErrors(StrategyLinter.lint("-o2 -d6+s -q5+hm -a1")))
    }

    @Test
    fun tlsMinorIsError() {
        assertTrue(StrategyLinter.hasErrors(StrategyLinter.lint("-s5+s -s35+s -m3 -a1")))
    }

    @Test
    fun uselessOptionsAreInfo() {
        val issues = StrategyLinter.lint("-d5+sm -t4 -a1")
        assertEquals(listOf(Severity.INFO), issues.map { it.severity }.distinct())
    }

    @Test
    fun autoGroupsAreReported() {
        assertTrue(messages("-o1 -a1 -At,r,s,c -d1 -a1").any { it.contains("авто-групп") })
        // с -T3 переключение работает — подсказка не нужна
        assertTrue(messages("-T3 -o1 -a1 -At,r,s,c -d1 -a1").none { it.contains("авто-групп") })
    }

    @Test
    fun md5sigWithFakeIsError() {
        assertTrue(StrategyLinter.hasErrors(StrategyLinter.lint("-f-1 -Qr -n \"google.com\" -t5 -S -a1")))
    }

    @Test
    fun hostScopedGroupIsParsed() {
        val issues = StrategyLinter.lint("-H \":googlevideo.com\" -d1 -o3 -s1:10:2+s -a1 -An -d1 -s1:10:2+s -a1")
        assertFalse(issues.toString(), StrategyLinter.hasErrors(issues))
        assertTrue(issues.none { it.message.contains("split cancel") })
    }

    @Test
    fun duplicatesAreFoundAfterNormalization() {
        val report = StrategyLinter.lintList(listOf("-o1  -a1", "-o1 -a1", "-o3 -d7 -a1"))
        assertEquals(1, report.duplicates.size)
        assertEquals(2, report.perCommand.size)
    }

    @Test
    fun tokenizerHandlesQuotes() {
        assertEquals(listOf("-n", "a b", "-f-1"), StrategyLinter.tokenize("-n \"a b\" -f-1"))
        assertEquals(null, StrategyLinter.tokenize("-n \"broken"))
    }

    @Test
    fun builtInListHasNoDuplicatesAndCleanTop() {
        val file = listOf(File("src/main/assets/proxytest_strategies.list"), File("app/src/main/assets/proxytest_strategies.list"))
            .firstOrNull { it.exists() } ?: return
        val lines = file.readLines().map { it.trim() }
        val cmds = lines.filter { it.isNotEmpty() && !it.startsWith("#") }.map { it.replace("{sni}", "\"google.com\"") }
        val report = StrategyLinter.lintList(cmds)
        assertTrue("дубликаты: ${report.duplicates}", report.duplicates.isEmpty())
        // секция TOP (до первой пустой строки после заголовка) — без ошибок линтера
        val topStart = lines.indexOfFirst { it.startsWith("# TOP") }
        if (topStart >= 0) {
            val top = lines.drop(topStart + 1).takeWhile { it.isNotEmpty() }
            for (c in top) assertFalse(c, StrategyLinter.hasErrors(StrategyLinter.lint(c)))
        }
    }
}
