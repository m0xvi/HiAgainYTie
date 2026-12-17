package io.github.romanvht.byedpi.data

/**
 * Результат одной стратегии в «Подборе стратегий».
 *
 * Новые поля (с 1.8.0) объявлены nullable/примитивами с нулевыми значениями: Gson при
 * чтении старого proxy_test_results.json не вызывает конструктор, и отсутствующие поля
 * остаются null/0 — код обязан это переносить.
 */
data class StrategyResult(
    val command: String,
    var successCount: Int = 0,
    var totalRequests: Int = 0,
    var currentProgress: Int = 0,
    var isCompleted: Boolean = false,
    val siteResults: MutableList<SiteResult> = mutableListOf(),
    var isExpanded: Boolean = false,

    /** null/"strategy" — обычная, "baseline" — без обхода, "control" — контрольная, "final" — финал (перепроверка) */
    var kind: String? = null,
    /** TOP / OK / NO-EFFECT / HARMFUL (или BASE для базового прогона) */
    var verdict: String? = null,
    /** успешные запросы / все запросы только по заблокированным хостам */
    var blockedSuccess: Int = 0,
    var blockedTotal: Int = 0,
    /** хостов (заблокированных), открывшихся хотя бы раз */
    var blockedHostsOk: Int = 0,
    var blockedHosts: Int = 0,
    /** то же по «канарейкам» — хостам, которые открываются и без обхода */
    var canarySuccess: Int = 0,
    var canaryTotal: Int = 0,
    var canaryHostsOk: Int = 0,
    var canaryHosts: Int = 0,
    /** средний TTFB (до заголовков ответа) по успешным запросам, мс */
    var avgTtfbMs: Long = 0,
    /**
     * Медиана времени ответа (полный ответ, мс): медиана по хостам от медиан их успешных попыток.
     * Как в ByeByeDPI 1.8.3 — при равной доступности быстрее стратегия с меньшим временем ответа.
     */
    var medianMs: Long = 0,
    /** нижняя/верхняя граница 95% доверительного интервала Вилсона по blocked, % */
    var ciLow: Int = 0,
    var ciHigh: Int = 0,
    var lintWarnings: List<String>? = null,
    var lintHasErrors: Boolean = false,
    /** порядковый номер запуска в прогоне (после перемешивания) */
    var runOrder: Int = 0,
    var startedAt: Long = 0,
    var durationMs: Long = 0,
    var warmupOk: Boolean? = null,
    /** выдержка ошибок по попыткам: timeout/rst/tls/... -> количество */
    var errorSummary: Map<String, Int>? = null
) {
    val successPercentage: Int
        get() = if (totalRequests > 0) (successCount * 100) / totalRequests else 0

    val blockedRate: Double
        get() = if (blockedTotal > 0) blockedSuccess.toDouble() / blockedTotal else -1.0

    val canaryRate: Double
        get() = if (canaryTotal > 0) canarySuccess.toDouble() / canaryTotal else -1.0

    val kindOrDefault: String
        get() = kind ?: KIND_STRATEGY

    companion object {
        const val KIND_STRATEGY = "strategy"
        const val KIND_BASELINE = "baseline"
        const val KIND_CONTROL = "control"
        const val KIND_FINAL = "final"

        const val VERDICT_TOP = "TOP"
        const val VERDICT_OK = "OK"
        const val VERDICT_NO_EFFECT = "NO-EFFECT"
        const val VERDICT_HARMFUL = "HARMFUL"
        const val VERDICT_BASE = "BASE"
    }
}

data class SiteResult(
    val site: String,
    val successCount: Int,
    val totalCount: Int,
    /** dead / canary / blocked / null (класс неизвестен — базовый прогон отключён) */
    var hostClass: String? = null,
    val avgTtfbMs: Long = 0,
    val avgTotalMs: Long = 0,
    /** медиана полного времени успешных попыток, мс (0 — нет успешных) */
    val medianMs: Long = 0,
    /** ошибки неуспешных попыток: timeout/rst/tls/dns/stall/partial/... -> количество */
    val errors: Map<String, Int>? = null,
    val lastHttpCode: Int = 0,
    val attempts: List<AttemptResult>? = null
)

/** Одна попытка запроса к хосту (для JSON-отчёта). */
data class AttemptResult(
    val attempt: Int,
    val ok: Boolean,
    /** null при успехе; иначе класс ошибки: timeout, rst, tls, tls-handshake, dns, eof, stall, partial, refused, unreach, socks, other */
    val error: String? = null,
    val message: String? = null,
    val httpCode: Int = 0,
    /** время до получения заголовков ответа (TCP+SOCKS+TLS+TTFB), мс */
    val ttfbMs: Long = 0,
    /** полное время попытки, мс */
    val totalMs: Long = 0,
    val bytes: Long = 0,
    val declared: Long = -1,
    /** unix-время начала попытки, мс */
    val ts: Long = 0
)

/** Информация о хосте из базового прогона. */
data class HostInfo(
    val host: String,
    var hostClass: String,
    var ips: List<String> = emptyList(),
    var dnsMs: Long = 0,
    var dnsError: String? = null,
    var baselineSuccess: Int = 0,
    var baselineTotal: Int = 0
) {
    companion object {
        const val CLASS_DEAD = "dead"
        const val CLASS_CANARY = "canary"
        const val CLASS_BLOCKED = "blocked"
        /** не открылся ни разу по не-DPI причине (сертификат, редиректы) или ни одной стратегией */
        const val CLASS_UNREACHABLE = "unreachable"
    }
}

/** Ранжирование и вердикты стратегий (общие для экрана, логов и отчёта). */
object StrategyScoring {

    fun verdictRank(v: String?): Int = when (v) {
        StrategyResult.VERDICT_TOP -> 0
        StrategyResult.VERDICT_OK -> 1
        StrategyResult.VERDICT_NO_EFFECT -> 2
        StrategyResult.VERDICT_HARMFUL -> 3
        StrategyResult.VERDICT_BASE -> 4
        else -> 2
    }

    /** Время ответа для сортировки: медиана (1.8.3+), для старых результатов — средний TTFB. */
    fun responseMs(s: StrategyResult): Long = when {
        s.medianMs > 0 -> s.medianMs
        s.avgTtfbMs > 0 -> s.avgTtfbMs
        else -> Long.MAX_VALUE
    }

    /**
     * Порядок: завершённые -> вердикт -> доля по заблокированным -> по канарейкам ->
     * время ответа (медиана) -> сырой %. При равной доступности выше более быстрая стратегия.
     */
    val comparator: Comparator<StrategyResult> =
        compareByDescending<StrategyResult> { it.isCompleted }
            .thenBy { verdictRank(it.verdict) }
            .thenByDescending { it.blockedRate }
            .thenByDescending { it.canaryRate }
            .thenBy { responseMs(it) }
            .thenByDescending { it.successPercentage }

    /** Медиана (для чётного числа — среднее двух центральных), null для пустого списка. */
    fun median(values: List<Long>): Long? {
        if (values.isEmpty()) return null
        val sorted = values.sorted()
        val mid = sorted.size / 2
        return if (sorted.size % 2 == 1) sorted[mid] else (sorted[mid - 1] + sorted[mid]) / 2
    }

    /**
     * Вердикт. [baseCanaryRate] — доля успехов канареек в базовом прогоне (они и без обхода
     * открываются не на 100%), поэтому порог вреда считается относительно неё.
     */
    fun verdict(bS: Int, bT: Int, cS: Int, cT: Int, baseCanaryRate: Double): String {
        if (cT > 0) {
            val ref = if (baseCanaryRate > 0) baseCanaryRate else 1.0
            if (cS.toDouble() / cT < 0.75 * ref) return StrategyResult.VERDICT_HARMFUL
        }
        if (bT == 0) return StrategyResult.VERDICT_OK
        val r = bS.toDouble() / bT
        return when {
            r >= 0.85 -> StrategyResult.VERDICT_TOP
            r >= 0.4 -> StrategyResult.VERDICT_OK
            else -> StrategyResult.VERDICT_NO_EFFECT
        }
    }

    fun verdictColor(v: String?): Int = when (v) {
        StrategyResult.VERDICT_TOP -> 0xFF2E7D32.toInt()
        StrategyResult.VERDICT_OK -> 0xFF1565C0.toInt()
        StrategyResult.VERDICT_HARMFUL -> 0xFFC62828.toInt()
        StrategyResult.VERDICT_BASE -> 0xFF6A1B9A.toInt()
        else -> 0xFF757575.toInt()
    }

    fun kindLabel(s: StrategyResult): String = when (s.kindOrDefault) {
        StrategyResult.KIND_BASELINE -> "БАЗА (без обхода)"
        StrategyResult.KIND_CONTROL -> "КОНТРОЛЬ"
        StrategyResult.KIND_FINAL -> "ФИНАЛ"
        else -> ""
    }

    private fun pct(a: Int, b: Int): Int = if (b > 0) (a * 100) / b else 0

    /** Короткая строка-итог для карточки; null — данных нет (старый результат). */
    fun summaryLine(s: StrategyResult): String? {
        if (!s.isCompleted) return kindLabel(s).ifEmpty { null }
        if (s.kindOrDefault == StrategyResult.KIND_BASELINE) {
            return "${kindLabel(s)} · открылось хостов: канареек ${s.canaryHosts}, " +
                "заблокировано ${s.blockedHosts}"
        }
        if (s.verdict == null) return null
        val parts = mutableListOf<String>()
        val label = kindLabel(s)
        parts.add(if (label.isEmpty()) s.verdict!! else "$label ${s.verdict}")
        if (s.blockedTotal > 0) {
            parts.add(
                "заблок. ${s.blockedSuccess}/${s.blockedTotal} (${pct(s.blockedSuccess, s.blockedTotal)}%, " +
                    "ДИ ${s.ciLow}–${s.ciHigh}%)"
            )
        }
        if (s.canaryTotal > 0) parts.add("канарейки ${s.canarySuccess}/${s.canaryTotal}")
        val broken = s.siteResults.filter { it.hostClass == HostInfo.CLASS_CANARY && it.successCount == 0 }
        if (broken.isNotEmpty()) parts.add("ломает: " + broken.take(4).joinToString(", ") { it.site })
        if (s.avgTtfbMs > 0) parts.add("TTFB ${s.avgTtfbMs} мс")
        val errs = s.errorSummary
        if (!errs.isNullOrEmpty()) {
            parts.add("ошибки: " + errs.entries.sortedByDescending { it.value }.take(3)
                .joinToString(", ") { "${it.key} ${it.value}" })
        }
        if (s.warmupOk == false) parts.add("прогрев не прошёл")
        return parts.joinToString(" · ")
    }
}
