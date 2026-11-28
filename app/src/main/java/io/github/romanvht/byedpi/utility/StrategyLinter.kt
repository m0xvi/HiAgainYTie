package io.github.romanvht.byedpi.utility

/**
 * Эвристический линтер команд ByeDPI (порт scripts/analyze_proxytest_log.py -> lint()).
 *
 * Чистый Kotlin без зависимостей Android, чтобы его можно было покрыть unit-тестами.
 * Позиции считаются по грубой модели TLS ClientHello Android/Conscrypt — это только
 * эвристика, но её достаточно, чтобы поймать «split cancel» (desync.c молча отбрасывает
 * все части группы после позиции, которая меньше предыдущей).
 */
object StrategyLinter {

    enum class Severity { ERROR, WARN, INFO }

    data class Issue(val severity: Severity, val message: String) {
        val icon: String
            get() = when (severity) {
                Severity.ERROR -> "⛔"
                Severity.WARN -> "⚠️"
                Severity.INFO -> "ℹ️"
            }

        override fun toString(): String = "$icon $message"
    }

    private val PART_OPTS = mapOf(
        "-s" to "split", "-d" to "disorder", "-o" to "oob", "-q" to "disoob", "-f" to "fake",
        "--split" to "split", "--disorder" to "disorder", "--oob" to "oob",
        "--disoob" to "disoob", "--fake" to "fake"
    )

    // Грубая модель ClientHello (см. Python-анализатор)
    private const val CH_LEN = 520
    private const val SNI_OFF = 127
    private const val SNI_LEN = 16

    private val POS_RE = Regex("^(-?\\d+)(?::(\\d+)(?::(\\d+))?)?(?:\\+([a-z]+))?$")
    private val SHORT_RE = Regex("^(-[a-zA-Z])(.+)$")
    private val WS_RE = Regex("\\s+")

    /** Разбивает строку как shell (кавычки ' и "). null — если кавычки не закрыты. */
    fun tokenize(cmd: String): List<String>? {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var quote: Char? = null
        var hasToken = false
        var i = 0
        while (i < cmd.length) {
            val c = cmd[i]
            when {
                quote != null -> {
                    if (c == quote) quote = null else cur.append(c)
                }
                c == '"' || c == '\'' -> {
                    quote = c
                    hasToken = true
                }
                c == '\\' && i + 1 < cmd.length -> {
                    cur.append(cmd[i + 1])
                    hasToken = true
                    i++
                }
                c.isWhitespace() -> {
                    if (hasToken || cur.isNotEmpty()) {
                        out.add(cur.toString())
                        cur.setLength(0)
                        hasToken = false
                    }
                }
                else -> {
                    cur.append(c)
                    hasToken = true
                }
            }
            i++
        }
        if (quote != null) return null
        if (hasToken || cur.isNotEmpty()) out.add(cur.toString())
        return out
    }

    /** Нормализованная форма команды для поиска дубликатов. */
    fun normalize(cmd: String): String {
        val tokens = tokenize(cmd.trim())
        return tokens?.joinToString(" ") ?: cmd.trim().replace(WS_RE, " ")
    }

    /** Грубая оценка абсолютного смещения позиции ByeDPI (offset[:rep:skip][+flags]). */
    fun position(value: String): Double? {
        val m = POS_RE.matchEntire(value) ?: return null
        val off = m.groupValues[1].toIntOrNull() ?: return null
        val flags = m.groupValues[4]
        var base = 0
        // +h для TLS указывает на то же место, что и +s (gen_offset берёт host_pos = позиция SNI)
        val hostRel = flags.contains('s') || flags.contains('h')
        if (hostRel) {
            base = SNI_OFF
            if (flags.contains('e')) base += SNI_LEN
            else if (flags.contains('m')) base += SNI_LEN / 2
        }
        if (off < 0 && !hostRel) return (CH_LEN + off).toDouble()
        return (base + off).toDouble()
    }

    private data class Opt(val name: String, val value: String)

    private fun splitGroups(argv: List<String>): List<List<Opt>> {
        val groups = mutableListOf(mutableListOf<Opt>())
        var i = 0
        while (i < argv.size) {
            val a = argv[i]
            if (a.startsWith("-A") || a == "--auto") {
                groups.add(mutableListOf())
                i += if (a.startsWith("-A") && a.length > 2) 1 else 2
                continue
            }
            val m = SHORT_RE.matchEntire(a)
            if (m != null) {
                groups.last().add(Opt(m.groupValues[1], m.groupValues[2]))
                i += 1
            } else if (a.startsWith("-") && i + 1 < argv.size && !argv[i + 1].startsWith("-")) {
                groups.last().add(Opt(a, argv[i + 1]))
                i += 2
            } else {
                groups.last().add(Opt(a, ""))
                i += 1
            }
        }
        return groups
    }

    fun lint(cmd: String): List<Issue> {
        val warn = mutableListOf<Issue>()
        val argv = tokenize(cmd) ?: return listOf(Issue(Severity.ERROR, "не удалось разобрать кавычки"))
        if (argv.isEmpty()) return emptyList()

        val groups = splitGroups(argv)

        for ((gi, g) in groups.withIndex()) {
            val tag = if (groups.size > 1) "гр.${gi + 1}: " else ""
            val opts = g.map { it.name }

            // 1) порядок позиций -> какие части реально выполнятся (desync.c: split cancel = break)
            val effective = mutableListOf<Opt>()
            var last = -1.0
            for ((idx, o) in g.withIndex()) {
                if (o.name !in PART_OPTS) continue
                val p = position(o.value)
                if (p != null && p < last) {
                    val dropped = g.subList(idx, g.size)
                        .filter { it.name in PART_OPTS }
                        .joinToString(" ") { it.name + it.value }
                    warn.add(
                        Issue(
                            Severity.WARN,
                            tag + "${o.name}${o.value} (≈${p.toInt()}) меньше предыдущей позиции (≈${last.toInt()}) -> " +
                                "'split cancel': не выполнятся $dropped"
                        )
                    )
                    break
                }
                if (p != null) last = p
                effective.add(o)
            }

            val kinds = effective.map { PART_OPTS.getValue(it.name) }
            val fakeVals = effective.filter { PART_OPTS[it.name] == "fake" }.map { it.value }
            val hasFake = fakeVals.isNotEmpty()

            if (opts.any { it == "-n" || it == "--fake-sni" } && !hasFake) {
                warn.add(Issue(Severity.INFO, tag + "-n (fake-sni) без выполняемого -f: опция ни на что не влияет"))
            }
            if (opts.any { it == "-t" || it == "--ttl" } && !hasFake) {
                warn.add(Issue(Severity.INFO, tag + "-t без выполняемого -f: TTL фейков не используется"))
            }
            if (opts.any { it == "-S" || it == "--md5sig" }) {
                if (hasFake) {
                    warn.add(
                        Issue(
                            Severity.ERROR,
                            tag + "-S (md5sig): во многих Android-ядрах нет TCP_MD5SIG — byedpi рвёт ВСЕ соединения " +
                                "(тест 1.8.0, Samsung/Android 17: 0/102 за 1 с)"
                        )
                    )
                } else {
                    warn.add(Issue(Severity.INFO, tag + "-S (md5sig) без выполняемого -f: применяется только к фейкам"))
                }
            }
            // -f1 шлёт 1 байт фейка, совпадающий с настоящим (0x16) — безвреден при любом TTL
            if (hasFake && fakeVals.any { it != "1" && it != "1+s" }) {
                val ttls = g.filter { it.name == "-t" || it.name == "--ttl" }.map { it.value }
                val ttl = ttls.lastOrNull()?.toIntOrNull() ?: 8
                val hasMd5 = opts.any { it == "-S" || it == "--md5sig" }
                if (ttl >= 8 && !hasMd5) {
                    val def = if (ttls.isEmpty()) " (по умолчанию)" else ""
                    warn.add(
                        Issue(
                            Severity.ERROR,
                            tag + "фейк с TTL=$ttl$def: в логах такие фейки ломают даже незаблокированные хосты " +
                                "(задайте -t4…-t7)"
                        )
                    )
                }
                if (ttls.size > 1) {
                    warn.add(Issue(Severity.INFO, tag + "несколько -t (${ttls.joinToString(", ")}): действует только последний"))
                }
            }
            val oob = kinds.filter { it == "oob" || it == "disoob" }
            val qi = oob.indexOf("disoob")
            if (qi >= 0 && qi < oob.size - 1) {
                warn.add(
                    Issue(
                        Severity.ERROR,
                        tag + "после -q (disoob) идёт ещё одна OOB-часть (-o/-q): в логах = 0/32, " +
                            "ломает даже незаблокированные хосты"
                    )
                )
            }
            if (opts.any { it == "-m" || it == "--tlsminor" }) {
                warn.add(Issue(Severity.ERROR, tag + "-m (tlsminor): в логах роняет незаблокированные хосты"))
            }
            if (gi == 0 && kinds.size == 1 && kinds[0] == "split" && !effective[0].value.contains(':') &&
                opts.none { it == "-r" || it == "--tlsrec" }
            ) {
                warn.add(Issue(Severity.INFO, "единственный сплит без -r/-o/-d: в логах не даёт эффекта"))
            }
        }
        val hasTimeout = argv.any { it == "--timeout" || (it.startsWith("-T") && it.length > 2) || it == "-T" }
        val triggered = argv.any { it.startsWith("-A") && it.length > 2 && it.substring(2).any { c -> c in "trsc" } }
        if (groups.size > 1 && triggered && !hasTimeout) {
            warn.add(
                Issue(
                    Severity.INFO,
                    "${groups.size - 1} авто-групп(ы) (-A) без -T: при «тихом» дропе ТСПУ (без RST) переключение " +
                        "ждёт системный таймаут — в тесте 1.8.0 тот же набор дал 59% без -T и 88% с -T3"
                )
            )
        }
        return warn
    }

    fun hasErrors(issues: List<Issue>): Boolean = issues.any { it.severity == Severity.ERROR }

    data class ListReport(
        val total: Int,
        val duplicates: List<String>,
        val perCommand: List<Pair<String, List<Issue>>>
    ) {
        val withErrors: Int get() = perCommand.count { (_, i) -> i.any { it.severity == Severity.ERROR } }
        val withWarnings: Int get() = perCommand.count { (_, i) -> i.any { it.severity == Severity.WARN } }
    }

    /** Проверка целого списка стратегий: дубликаты + проблемы каждой команды. */
    fun lintList(commands: List<String>): ListReport {
        val seen = HashSet<String>()
        val dups = mutableListOf<String>()
        val per = mutableListOf<Pair<String, List<Issue>>>()
        for (c in commands) {
            val n = normalize(c)
            if (!seen.add(n)) {
                dups.add(c)
                continue
            }
            per.add(c to lint(c))
        }
        return ListReport(commands.size, dups, per)
    }

    fun formatReport(report: ListReport): String = buildString {
        appendLine("Стратегий: ${report.total}, уникальных: ${report.perCommand.size}")
        appendLine("С ошибками (⛔): ${report.withErrors}, с предупреждениями (⚠️): ${report.withWarnings}")
        if (report.duplicates.isNotEmpty()) {
            appendLine("Дубликаты (будут пропущены при проверке): ${report.duplicates.size}")
            report.duplicates.forEach { appendLine("  • $it") }
        }
        appendLine()
        for ((cmd, issues) in report.perCommand) {
            if (issues.isEmpty()) continue
            appendLine(cmd)
            issues.forEach { appendLine("   $it") }
            appendLine()
        }
    }
}
