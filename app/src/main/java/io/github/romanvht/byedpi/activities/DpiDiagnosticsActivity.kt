package io.github.romanvht.byedpi.activities

import android.content.ClipData
import android.content.ClipboardManager
import android.net.VpnService
import android.os.Bundle
import android.view.MenuItem
import android.view.View
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.core.content.edit
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import io.github.romanvht.byedpi.R
import io.github.romanvht.byedpi.data.AppStatus
import io.github.romanvht.byedpi.data.Mode
import io.github.romanvht.byedpi.services.ServiceManager
import io.github.romanvht.byedpi.services.appStatus
import io.github.romanvht.byedpi.utility.*
import kotlinx.coroutines.*
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.Locale

/**
 * «Анализ ТСПУ»: DNS (системный / DoH на :443 / UDP 53), зондирование векторов обхода
 * с по-хостовым журналом и базой «без обхода», раздельный замер скорости для лучших проб
 * (YouTube-SNI / Google / Cloudflare), определение своего узла googlevideo и контроль дрейфа.
 */
class DpiDiagnosticsActivity : BaseActivity() {

    private lateinit var btnStartDiagnostics: MaterialButton
    private lateinit var progressBar: ProgressBar
    private lateinit var tvStatus: TextView
    private lateinit var cardRecommendation: MaterialCardView
    private lateinit var tvRecommendedStrategy: TextView
    private lateinit var tvRecommendedSpeed: TextView
    private lateinit var tvRecommendedDns: TextView
    private lateinit var tvYoutubeNode: TextView
    private lateinit var btnApplyStrategy: MaterialButton
    private lateinit var btnCopyReport: MaterialButton
    private lateinit var btnAddNode: MaterialButton
    private lateinit var btnShareReport: MaterialButton
    private lateinit var tvLog: TextView

    private val prefs by lazy { getPreferences() }
    private lateinit var cmdHistoryUtils: HistoryUtils
    private lateinit var siteChecker: SiteCheckUtils

    private var diagnosticJob: Job? = null
    private var isRunning = false
    private var originalCmd: String = ""
    private var originalCmdEnable: Boolean = true
    private var synthesizedStrategy: String = ""
    private var bestSpeedMbps: Double = 0.0
    private var bestQualityRating: String = ""
    private var recommendedDnsIp: String? = null
    private var nodeInfo: YoutubeNodeUtils.NodeInfo? = null
    private val fullReportBuilder = StringBuilder()

    private data class Probe(
        val name: String,
        val tag: String,
        val command: String,
        var success: Int = 0,
        var total: Int = 0,
        var blockedOk: Int = 0,
        var blockedTotal: Int = 0,
        var canaryOk: Int = 0,
        var canaryTotal: Int = 0,
        var avgTtfbMs: Long = 0,
        var speeds: List<SpeedSample> = emptyList()
    ) {
        val blockedRate: Double get() = if (blockedTotal > 0) blockedOk.toDouble() / blockedTotal else 0.0
        val canaryRate: Double get() = if (canaryTotal > 0) canaryOk.toDouble() / canaryTotal else 1.0
        val ytSpeed: Double get() = speeds.firstOrNull { it.tag == "yt" }?.mbps ?: 0.0
        val bestGoogleSpeed: Double
            get() = speeds.filter { it.tag != "cf" }.maxOfOrNull { it.mbps } ?: 0.0
    }

    private data class SpeedSample(
        val tag: String,
        val label: String,
        val url: String,
        var mbps: Double = 0.0,
        var bytes: Long = 0,
        var ttfbMs: Long = 0,
        var bodyMs: Long = 0,
        var httpCode: Int = 0,
        var error: String? = null,
        val timeline: MutableList<String> = mutableListOf()
    )

    private data class DnsProvider(
        val name: String,
        val dohEndpoint: String,
        val ip: String
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_dpi_diagnostics)
        setupToolbar()
        supportActionBar?.title = "Анализ ТСПУ и Замер скорости"
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        cmdHistoryUtils = HistoryUtils(this)
        val ip = prefs.getStringNotNull("byedpi_proxy_ip", "127.0.0.1")
        val port = prefs.getIntStringNotNull("byedpi_proxy_port", 1080)
        siteChecker = SiteCheckUtils(ip, port)

        btnStartDiagnostics = findViewById(R.id.btnStartDiagnostics)
        progressBar = findViewById(R.id.diagnosticProgressBar)
        tvStatus = findViewById(R.id.tvDiagnosticStatus)
        cardRecommendation = findViewById(R.id.cardRecommendation)
        tvRecommendedStrategy = findViewById(R.id.tvRecommendedStrategy)
        tvRecommendedSpeed = findViewById(R.id.tvRecommendedSpeed)
        tvRecommendedDns = findViewById(R.id.tvRecommendedDns)
        tvYoutubeNode = findViewById(R.id.tvYoutubeNode)
        btnApplyStrategy = findViewById(R.id.btnApplyStrategy)
        btnCopyReport = findViewById(R.id.btnCopyReport)
        btnAddNode = findViewById(R.id.btnAddNode)
        btnShareReport = findViewById(R.id.btnShareReport)
        tvLog = findViewById(R.id.tvDiagnosticLog)

        btnStartDiagnostics.setOnClickListener {
            if (isRunning) {
                stopDiagnostics()
            } else {
                startDiagnostics()
            }
        }

        btnApplyStrategy.setOnClickListener { applySynthesizedStrategy() }
        btnCopyReport.setOnClickListener { copyReportToClipboard() }
        btnShareReport.setOnClickListener { shareReport() }
        btnAddNode.setOnClickListener {
            val info = nodeInfo ?: return@setOnClickListener
            val ok = YoutubeNodeUtils.addToTestLists(this, info)
            Toast.makeText(
                this,
                if (ok) "Список «${YoutubeNodeUtils.LIST_NAME}» включён в «Подбор стратегий»" else "Нет хостов для добавления",
                Toast.LENGTH_SHORT
            ).show()
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (isRunning) {
                    stopDiagnostics()
                }
                finish()
            }
        })
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            onBackPressedDispatcher.onBackPressed()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    @Synchronized
    private fun log(message: String) {
        fullReportBuilder.appendLine(message)
        val snapshot = fullReportBuilder.toString()
        lifecycleScope.launch(Dispatchers.Main) {
            tvLog.text = snapshot
        }
    }

    private fun updateStatus(text: String) {
        lifecycleScope.launch(Dispatchers.Main) {
            tvStatus.text = text
        }
    }

    private fun fmt(v: Double): String = String.format(Locale.US, "%.1f", v)

    private fun restoreCmd() {
        prefs.edit(commit = true) {
            putString("byedpi_cmd_args", originalCmd)
            putBoolean("byedpi_enable_cmd_settings", originalCmdEnable)
        }
    }

    private suspend fun startProxyWith(command: String): Boolean {
        prefs.edit(commit = true) {
            putBoolean("byedpi_enable_cmd_settings", true)
            putString("byedpi_cmd_args", command)
        }
        if (appStatus.first == AppStatus.Running) {
            ServiceManager.stop(this)
            waitForStatus(AppStatus.Halted)
        }
        ServiceManager.start(this, Mode.Proxy)
        if (!waitForStatus(AppStatus.Running)) return false
        delay(400)
        return true
    }

    private suspend fun stopProxy() {
        if (appStatus.first == AppStatus.Running) {
            ServiceManager.stop(this)
            waitForStatus(AppStatus.Halted)
        }
        delay(300)
    }

    private fun startDiagnostics() {
        if (!ProxyLock.tryAcquire(LOCK_OWNER)) {
            Toast.makeText(this, "Прокси занят: ${ProxyLock.holder()}. Дождитесь окончания", Toast.LENGTH_LONG).show()
            return
        }
        isRunning = true
        originalCmd = prefs.getCmdArgs()
        originalCmdEnable = prefs.getCmdEnable()
        nodeInfo = null
        synchronized(this) { fullReportBuilder.clear() }
        cardRecommendation.visibility = View.GONE
        btnAddNode.visibility = View.GONE
        tvYoutubeNode.visibility = View.GONE
        progressBar.visibility = View.VISIBLE
        btnStartDiagnostics.text = "Остановить"

        log("========== ЗАПУСК АНАЛИЗА ТСПУ И СКОРОСТИ ПОТОКА ==========")
        log("Время запуска: " + TestReportUtils.isoNow())
        try {
            log(TestReportUtils.environmentText(TestReportUtils.environment(this)).trimEnd())
        } catch (_: Exception) {
            log("Устройство: ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (Android ${android.os.Build.VERSION.RELEASE})")
        }
        log("")

        diagnosticJob = lifecycleScope.launch(Dispatchers.IO) {
            TestReportUtils.LogcatRecorder.start(this@DpiDiagnosticsActivity, LOGCAT_FILE)
            try {
                val ip = prefs.getStringNotNull("byedpi_proxy_ip", "127.0.0.1")
                val port = prefs.getIntStringNotNull("byedpi_proxy_port", 1080)
                val socks = Proxy(Proxy.Type.SOCKS, InetSocketAddress(ip, port))

                // ================= ЭТАП 1: DNS =================
                updateStatus("1/5: DNS — системный, DoH (443) и UDP 53…")
                log("--- [1/5] DNS: системный резолвер, DoH (RFC 8484, порт 443), UDP 53 ---")
                testDns()
                if (!isActive) return@launch

                // ================= ЭТАП 2: ЗОНДИРОВАНИЕ =================
                updateStatus("2/5: Зондирование векторов DPI…")
                log("\n--- [2/5] Зондирование векторов DPI (2 запроса на хост, по-хостовый журнал) ---")

                // Хосты: YouTube-SNI (обычно блокируются), «канарейки» (обычно открываются без
                // обхода) и не-Google контроль. Классы определяются по прямому запросу.
                val targetHosts = listOf(
                    "https://www.youtube.com",
                    "https://youtubei.googleapis.com",
                    "https://redirector.googlevideo.com/report_mapping?di=no",
                    "https://i.ytimg.com",
                    "https://yt3.ggpht.com",
                    "https://rutracker.org",
                    "https://discord.com",
                    // Канарейки (обычно открываются без обхода): без них «вред» стратегии не виден.
                    // gosuslugi.ru — чувствительна к OOB (RST в тестах 1.8.0/1.8.1)
                    "https://ya.ru",
                    "https://vk.com",
                    "https://www.gosuslugi.ru"
                )

                // Фейк-пробы с -t5: с TTL 8 по умолчанию фейки ломали даже незаблокированные хосты.
                // -S (md5sig) убран: на Android-ядрах без TCP_MD5SIG он рвёт все соединения (тест 1.8.0).
                // Порядок: сначала сильные пробы, слабые (DPI видит SNI) — в конце. Каждая неудача, где
                // ТСПУ распознал YouTube-SNI, может вызвать «штраф» — Google перестаёт отвечать на TCP
                // ~15 мин (тест 2026-12-21: после пробы 1 все следующие пробы «хост недоступен»).
                val probes = listOf(
                    Probe("1. Прямой запрос (только канарейки)", "direct", "-a1"),
                    Probe("2. ТСПУ-профиль (-Qr -o1 -d3+s -r-5+se)", "tspu_best", "-Qr -o1 -d3+s -r-5+se -a1"),
                    Probe("3. Только OOB (-o3)", "oob_only", "-o3 -a1"),
                    Probe("4. Топ: -o3 -d7", "top_o3d7", "-o3 -d7 -a1"),
                    Probe("5. Топ: -d1 + плотные сплиты SNI", "top_dense", "-d1 -s1+s -s3+s -s6+s -s9+s -s12+s -s15+s -s20+s -s30+s -a1"),
                    Probe("6. Сетка: -d1 -s1:12:3+s", "grid_d1s12", "-d1 -s1:12:3+s -a1"),
                    Probe("7. Топ: -o1+s -d3+s", "top_o1d3", "-o1+s -d3+s -a1"),
                    Probe("8. Топ: -r5+s -s25+s (+ -A)", "top_r5s25", "-r5+s -s25+s -a1 -At,r,s,c -s50 -r5+s -s50+s -a1"),
                    Probe("9. Сетка: -d1 -s1:8:3+s", "grid_d1s8", "-d1 -s1:8:3+s -a1"),
                    Probe("10. Фейк-SNI gosuslugi.ru, TTL 5", "fake_gosuslugi", "-n \"gosuslugi.ru\" -Qr -f-1 -t5 -a1"),
                    Probe("11. Фейк-SNI ya.ru, TTL 5", "fake_yaru", "-n \"ya.ru\" -Qr -f-1 -t5 -a1"),
                    Probe("12. Реверс хвоста SNI (-o1 -r-5+se)", "tail_rev", "-o1 -r-5+se -a1"),
                    Probe("13. Оверлап байтов (-o1)", "overlap", "-o1 -a1"),
                    Probe("14. Перемешивание пакетов (-d1+s -d3+s)", "disorder", "-d1+s -d3+s -a1"),
                    Probe("15. Сплит в середине SNI (-s1+sm)", "split_mid", "-s1+sm -a1"),
                    Probe("16. Контроль: прямой запрос (только канарейки)", "direct_ctrl", "-a1")
                )
                // Прямые запросы — только к кандидатам в канарейки: прямой запрос к YouTube-SNI
                // гарантированно ловится DPI и вызывает штраф
                val canaryCandidates = targetHosts.filter { u ->
                    URL(u).host in setOf("ya.ru", "vk.com", "www.gosuslugi.ru", "gosuslugi.ru")
                }
                log("  Прямые запросы отправляются только к ${canaryCandidates.joinToString(", ") { URL(it).host }}: " +
                    "прямой запрос к YouTube ТСПУ «штрафует» блокировкой Google по IP на ~${PenaltyGuard.TYPICAL_MINUTES} мин")

                stopProxy()
                // После остановки VPN-сервиса сеть перестраивается — выждать, иначе первые пробы врут
                delay(1500)

                var canaryHosts: Set<String> = emptySet()

                for ((idx, probe) in probes.withIndex()) {
                    if (!isActive) break

                    updateStatus("2/5: Проба ${idx + 1}/${probes.size}: ${probe.name}…")
                    log("Проверка [${probe.name}]  ${probe.command}")
                    StrategyLinter.lint(probe.command).filter { it.severity != StrategyLinter.Severity.INFO }
                        .forEach { log("  линтер: $it") }

                    val isDirect = probe.tag == "direct" || probe.tag == "direct_ctrl"
                    val sitesForProbe = if (isDirect) canaryCandidates else targetHosts
                    awaitPenalty("перед пробой ${idx + 1}")

                    var details: List<SiteCheckUtils.SiteCheckDetail> = emptyList()
                    var started = true
                    for (attempt in 0..1) {
                        if (!startProxyWith(probe.command)) {
                            log("  [Ошибка запуска прокси]")
                            started = false
                            break
                        }
                        val warm = siteChecker.warmUp()
                        if (!warm) log("  (прогрев через прокси не прошёл)")

                        details = siteChecker.checkSitesDetailed(
                            sites = sitesForProbe,
                            requestsCount = 2,
                            requestTimeout = 5,
                            concurrentRequests = 4
                        )
                        val share = PenaltyGuard.unreachShare(details.map { it.errors }, details.sumOf { it.totalCount })
                        if (attempt == 0 && share >= 0.25 && awaitPenalty("во время пробы ${idx + 1}")) {
                            log("  ↻ Повтор пробы после снятия штрафа (первая попытка недействительна)")
                            continue
                        }
                        break
                    }
                    if (!started) continue

                    if (probe.tag == "direct") {
                        canaryHosts = details.filter { it.successCount > 0 }.map { it.site }.toSet()
                        log(
                            "  База: без обхода открываются ${canaryHosts.size}/${sitesForProbe.size} кандидатов" +
                                (if (canaryHosts.isEmpty()) " — канареек нет, вред стратегий не оценить (проверьте сеть)"
                                else " — это канарейки: " + canaryHosts.joinToString(", ") { URL(it).host })
                        )
                    }

                    probe.success = details.sumOf { it.successCount }
                    probe.total = details.sumOf { it.totalCount }
                    val blocked = details.filter { it.site !in canaryHosts && !isDirect }
                    val canary = details.filter { it.site in canaryHosts }
                    probe.blockedOk = blocked.sumOf { it.successCount }
                    probe.blockedTotal = blocked.sumOf { it.totalCount }
                    probe.canaryOk = canary.sumOf { it.successCount }
                    probe.canaryTotal = canary.sumOf { it.totalCount }
                    val okT = details.filter { it.avgTtfbMs > 0 }
                    probe.avgTtfbMs = if (okT.isEmpty()) 0 else okT.sumOf { it.avgTtfbMs } / okT.size

                    for (d in details) {
                        val mark = if (d.successCount > 0) "✓" else "✗"
                        val cls = if (d.site in canaryHosts) " [канарейка]" else ""
                        val extra = if (d.successCount > 0) {
                            "${d.avgTtfbMs} мс" + (if (d.lastHttpCode > 0) ", HTTP ${d.lastHttpCode}" else "")
                        } else {
                            d.errors.entries.joinToString(", ") { "${SiteCheckUtils.describeError(it.key)} ×${it.value}" }
                        }
                        log("    $mark ${URL(d.site).host} ${d.successCount}/${d.totalCount} · $extra$cls")
                    }

                    val percent = if (probe.total > 0) probe.success * 100 / probe.total else 0
                    val harm = probe.canaryTotal > 0 && probe.canaryRate < 0.75
                    log(
                        "  Итог: $percent% · заблок. ${probe.blockedOk}/${probe.blockedTotal} · " +
                            (if (probe.canaryTotal > 0) "канарейки ${probe.canaryOk}/${probe.canaryTotal}" else "канарейки —") +
                            (if (probe.avgTtfbMs > 0) " · TTFB ${probe.avgTtfbMs} мс" else "") +
                            (if (harm && probe.tag != "direct" && probe.tag != "direct_ctrl") " · ⚠️ ВРЕД: роняет канарейки" else "")
                    )
                    log("")
                }

                stopProxy()
                if (!isActive) return@launch

                // Контроль дрейфа: прямой запрос в начале и в конце
                val d1 = probes.first { it.tag == "direct" }
                val d2 = probes.first { it.tag == "direct_ctrl" }
                if (d1.total > 0 && d2.total > 0) {
                    val drift = kotlin.math.abs(d1.success - d2.success)
                    log(
                        if (drift > 2) "⚠️ Дрейф сети: прямой запрос ${d1.success}/${d1.total} → ${d2.success}/${d2.total}. Результаты менее надёжны."
                        else "Контроль дрейфа: прямой запрос ${d1.success}/${d1.total} → ${d2.success}/${d2.total} — стабильно."
                    )
                }

                // ================= ЭТАП 3: СКОРОСТЬ ДЛЯ ЛУЧШИХ =================
                val candidates = probes.filter {
                    it.command.isNotBlank() && it.tag != "direct" && it.tag != "direct_ctrl" &&
                        it.blockedOk > 0 && it.canaryRate >= 0.75
                }.sortedWith(compareByDescending<Probe> { it.blockedRate }.thenBy {
                    if (it.avgTtfbMs > 0) it.avgTtfbMs else Long.MAX_VALUE
                }).take(3)

                updateStatus("3/5: Замер скорости для ${candidates.size} лучших проб…")
                log("\n--- [3/5] Замер скорости (каждый URL отдельно, окно 5 с от первого байта) ---")
                if (candidates.isEmpty()) log("Нет проб, открывающих заблокированные хосты без вреда — замер пропущен")
                if (candidates.isNotEmpty()) awaitPenalty("перед замером скорости")

                for (probe in candidates) {
                    if (!isActive) break
                    log("[${probe.name}]")
                    if (!startProxyWith(probe.command)) {
                        log("  [Ошибка запуска прокси]")
                        continue
                    }
                    siteChecker.warmUp()
                    probe.speeds = measureSpeedBenchmark(socks)
                    for (s in probe.speeds) {
                        if (s.error == null) {
                            log(
                                "  ${s.label}: ${fmt(s.mbps)} Мбит/с · ${s.bytes / 1024} КБ за ${s.bodyMs} мс · " +
                                    "TTFB ${s.ttfbMs} мс · ${s.timeline.joinToString(" ")}"
                            )
                        } else {
                            log("  ${s.label}: ошибка — ${s.error}" + (if (s.bytes > 0) " (получено ${s.bytes / 1024} КБ)" else ""))
                        }
                    }
                    log("  Качество (по YouTube-SNI): ${getQualityBadge(if (probe.ytSpeed > 0) probe.ytSpeed else probe.bestGoogleSpeed)}")
                }
                stopProxy()
                if (!isActive) return@launch

                // ================= ЭТАП 4: СИНТЕЗ =================
                updateStatus("4/5: Выбор лучшей стратегии…")
                log("\n--- [4/5] Выбор стратегии: доступность заблокированных → без вреда → скорость → задержка ---")
                synthesizeBestStrategy(probes, candidates)

                // ================= ЭТАП 5: СВОЙ УЗЕЛ YOUTUBE =================
                updateStatus("5/5: Определение своего узла YouTube…")
                log("\n--- [5/5] Свой узел YouTube (redirector report_mapping) ---")
                // Без прямого запроса к redirector: он вызывает штраф ТСПУ
                awaitPenalty("перед определением узла")
                var info = YoutubeNodeUtils.NodeInfo(null, emptyList(), emptyList(), "—", "нет рабочей стратегии")
                if (synthesizedStrategy.isNotBlank() && isActive) {
                    if (startProxyWith(synthesizedStrategy)) {
                        info = YoutubeNodeUtils.fetchInfo(socks, "прокси с выбранной стратегией", 7000)
                    }
                    stopProxy()
                }
                nodeInfo = info
                log(info.describe().trimEnd())
                if (info.isOk) {
                    // Сам узел (видеопоток) блокируется иначе, чем youtube.com: в тестах 1.8.0
                    // rr1---sn-8ph2xajvh-5xge открывали только OOB-стратегии. Проверяем его отдельно.
                    val nodeHost = info.hosts.firstOrNull()
                        ?: info.nodes.firstNotNullOfOrNull { GooglevideoNodeCodec.host(it) }
                    if (nodeHost != null && isActive) {
                        log("Проверка узла $nodeHost (2 запроса):")
                        val cmds = (listOf(synthesizedStrategy) +
                            probes.filter { it.blockedOk > 0 }.sortedByDescending { it.blockedOk }.map { it.command })
                            .filter { it.isNotBlank() }.distinct().take(4)
                        for (cmd in cmds) {
                            if (!isActive) break
                            if (!startProxyWith(cmd)) continue
                            val d = siteChecker.checkSitesDetailed(
                                sites = listOf("https://$nodeHost"),
                                requestsCount = 2,
                                requestTimeout = 5,
                                concurrentRequests = 2
                            ).firstOrNull()
                            val res = when {
                                d == null -> "нет данных"
                                d.successCount > 0 -> "✓ ${d.successCount}/${d.totalCount} · ${d.avgTtfbMs} мс"
                                else -> "✗ 0/${d.totalCount} · " +
                                    d.errors.entries.joinToString(", ") { "${SiteCheckUtils.describeError(it.key)} ×${it.value}" }
                            }
                            log("  $res  ←  $cmd")
                        }
                        stopProxy()
                    }
                    log("→ Нажмите «Узел → в тест», чтобы проверять именно свой узел в «Подборе стратегий».")
                }

                val speedStr = fmt(bestSpeedMbps)
                log("\n🏆 ВЫБРАНА СТРАТЕГИЯ:")
                log("👉 $synthesizedStrategy")
                log("⚡ Скорость (YouTube-SNI): $speedStr Мбит/с ($bestQualityRating)")
                log("🌐 DNS: ${recommendedDnsIp ?: "без изменений"} (влияет только на режим VPN)")
                log("===============================================================\n")

                val bestProbe = candidates.firstOrNull { it.command == synthesizedStrategy }
                val speedsLine = bestProbe?.speeds?.joinToString(" · ") {
                    "${it.label.substringBefore(' ')} ${if (it.error == null) fmt(it.mbps) else "—"}"
                }

                withContext(Dispatchers.Main) {
                    tvRecommendedStrategy.text = synthesizedStrategy
                    tvRecommendedSpeed.text = "⚡ Скорость YouTube: $speedStr Мбит/с ($bestQualityRating)" +
                        (if (!speedsLine.isNullOrBlank()) "\n$speedsLine Мбит/с" else "")
                    tvRecommendedDns.text = "🌐 DNS для VPN: ${recommendedDnsIp ?: "оставить текущий"}"
                    if (info.isOk) {
                        tvYoutubeNode.text = "📍 Узел YouTube: ${info.nodes.joinToString(", ")}"
                        tvYoutubeNode.visibility = View.VISIBLE
                        btnAddNode.visibility = View.VISIBLE
                    }
                    cardRecommendation.visibility = View.VISIBLE
                    tvStatus.text = "Диагностика завершена!"
                    progressBar.visibility = View.GONE
                    btnStartDiagnostics.text = "Повторить диагностику"
                    isRunning = false
                }

            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                log("\nОшибка в процессе диагностики: ${e.javaClass.simpleName}: ${e.message}")
                withContext(Dispatchers.Main) {
                    tvStatus.text = "Ошибка при выполнении теста"
                    progressBar.visibility = View.GONE
                    btnStartDiagnostics.text = "Начать диагностику"
                    isRunning = false
                }
            } finally {
                restoreCmd()
                ProxyLock.release(LOCK_OWNER)
                TestReportUtils.LogcatRecorder.stop()
            }
        }
    }

    // Пороги под мобильную сеть: нормальная скорость YouTube-потока на 4G/5G — десятки Мбит/с,
    // всё ниже ~5 Мбит/с означает удушение (360p/480p), а не «медленный канал».
    /** Штраф ТСПУ: Google не отвечает на TCP SYN. Ждём снятия; true — штраф был. */
    private suspend fun awaitPenalty(context: String): Boolean {
        val first = PenaltyGuard.probe()
        if (first.state != PenaltyGuard.State.BANNED) return false
        val t0 = System.currentTimeMillis()
        log("  ⛔ Штраф ТСПУ ($context): Google не отвечает на TCP SYN (${first.summary}).")
        log("     Это не DPI: ТСПУ временно блокирует адреса Google после того, как увидел YouTube-SNI " +
            "(прямой запрос, слабая стратегия, QUIC). Жду снятия (обычно ~${PenaltyGuard.TYPICAL_MINUTES} мин)…")
        val lifted = PenaltyGuard.waitUntilLifted { elapsed, r ->
            updateStatus("⏸ Штраф ТСПУ: Google не отвечает (${r.summary}) · прошло ${PenaltyGuard.minutes(elapsed)} мин из ~${PenaltyGuard.TYPICAL_MINUTES}")
        }
        val waited = PenaltyGuard.minutes(System.currentTimeMillis() - t0)
        log(if (lifted) "  ✓ Штраф снят через $waited мин" else "  ✗ Штраф не снят за $waited мин — возможно, белые списки оператора")
        return true
    }

    private fun getQualityBadge(speedMbps: Double): String {
        return when {
            speedMbps >= 25.0 -> "4K / 1440p Ultra HD 🚀"
            speedMbps >= 12.0 -> "1080p Full HD 🟢"
            speedMbps >= 5.0 -> "720p HD 🟡"
            speedMbps >= 1.5 -> "480p — Троттлинг ТСПУ ⚠️"
            speedMbps > 0.05 -> "≤360p — Сильный ТСПУ-троттлинг ⚠️"
            else -> "Нет потока ❌"
        }
    }

    /** Актуальный крупный статический файл на SNI www.youtube.com (base.js плеера, ~2–3 МБ). */
    private fun resolveYoutubeStaticUrl(proxy: Proxy): String? {
        var conn: HttpURLConnection? = null
        return try {
            conn = URL("https://www.youtube.com/iframe_api").openConnection(proxy) as HttpURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            val m = Regex("""s\\?/player\\?/([A-Za-z0-9_-]{6,})\\?/""").find(text) ?: return null
            "https://www.youtube.com/s/player/${m.groupValues[1]}/player_ias.vflset/en_US/base.js"
        } catch (_: Exception) {
            null
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Замер пропускной способности через SOCKS ByeDPI: каждый URL отдельно, своё окно
     * (5 с или 6 МБ), скорость считается от первого байта тела — без connect/TLS и без
     * упавших попыток. Временной ряд показывает обрыв на N КБ или удушение.
     */
    private suspend fun measureSpeedBenchmark(proxy: Proxy): List<SpeedSample> = withContext(Dispatchers.IO) {
        val ytUrl = resolveYoutubeStaticUrl(proxy) ?: "https://www.youtube.com/"
        val samples = listOf(
            SpeedSample("yt", "YouTube (SNI youtube.com)", ytUrl),
            SpeedSample("google", "Google (storage.googleapis.com)", "https://storage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4"),
            SpeedSample("cf", "Cloudflare (контроль канала)", "https://speed.cloudflare.com/__down?bytes=8000000")
        )
        for (s in samples) {
            ensureActive()
            measureOne(s, proxy)
        }
        samples
    }

    private fun measureOne(s: SpeedSample, proxy: Proxy, windowMs: Long = 5000, maxBytes: Long = 6L * 1024 * 1024) {
        var conn: HttpURLConnection? = null
        val t0 = System.nanoTime()
        fun since(t: Long) = (System.nanoTime() - t) / 1_000_000L
        try {
            conn = URL(s.url).openConnection(proxy) as HttpURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 5000
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android) HiAgainYTie-Benchmark/2.0")
            conn.setRequestProperty("Accept-Encoding", "identity")
            s.httpCode = conn.responseCode
            s.ttfbMs = since(t0)
            if (s.httpCode !in 200..299) {
                s.error = "HTTP ${s.httpCode}"
                return
            }
            val stream = conn.inputStream
            val buffer = ByteArray(16384)
            val marks = longArrayOf(500, 1000, 2000, 4000)
            var markIdx = 0
            var tFirst = 0L
            while (true) {
                val read = stream.read(buffer)
                if (read == -1) break
                if (tFirst == 0L) tFirst = System.nanoTime()
                s.bytes += read
                val el = since(tFirst)
                while (markIdx < marks.size && el >= marks[markIdx]) {
                    s.timeline.add("${marks[markIdx] / 1000.0}с:${s.bytes / 1024}К")
                    markIdx++
                }
                if (el >= windowMs || s.bytes >= maxBytes) break
            }
            try {
                stream.close()
            } catch (_: Exception) {
            }
            s.bodyMs = if (tFirst > 0) since(tFirst) else 0
            s.mbps = if (s.bodyMs >= 100 && s.bytes > 16 * 1024) {
                (s.bytes * 8.0) / (s.bodyMs / 1000.0) / 1_000_000.0
            } else 0.0
        } catch (e: Exception) {
            val cls = SiteCheckUtils.classifyError(e, s.httpCode > 0)
            s.error = "${SiteCheckUtils.describeError(cls)} (${e.javaClass.simpleName})"
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Выбор: доступность ЗАБЛОКИРОВАННЫХ хостов -> без вреда канарейкам -> скорость YouTube-SNI ->
     * TTFB. Если ничего не открыло заблокированные хосты — честно сообщаем.
     */
    private fun synthesizeBestStrategy(probes: List<Probe>, measured: List<Probe>) {
        val valid = probes.filter {
            it.command.isNotBlank() && it.tag != "direct" && it.tag != "direct_ctrl" &&
                it.blockedOk > 0 && it.canaryRate >= 0.75
        }
        if (valid.isEmpty()) {
            synthesizedStrategy = "-o1+s -d3+s -a1"
            bestSpeedMbps = 0.0
            bestQualityRating = "Нет рабочей стратегии среди проб — запустите «Подбор стратегий»"
            log("Ни одна проба не открыла заблокированные хосты без вреда. Предложен эталон из прошлых тестов.")
            return
        }
        val maxRate = valid.maxOf { it.blockedRate }
        // «Равные» по доступности (в пределах одного запроса) сравниваем по скорости, затем по задержке
        val tolerance = 1.0 / (valid.maxOf { it.blockedTotal }.coerceAtLeast(1))
        val top = valid.filter { it.blockedRate >= maxRate - tolerance - 1e-9 }
        val best = top.maxWithOrNull(
            compareBy<Probe> { if (it in measured) (if (it.ytSpeed > 0) it.ytSpeed else it.bestGoogleSpeed) else -1.0 }
                .thenBy { it.blockedRate }
                .thenByDescending { if (it.avgTtfbMs > 0) it.avgTtfbMs else Long.MAX_VALUE }
        )!!
        synthesizedStrategy = best.command
        bestSpeedMbps = if (best.ytSpeed > 0) best.ytSpeed else best.bestGoogleSpeed
        bestQualityRating = getQualityBadge(bestSpeedMbps)
        log(
            "Лучшая: ${best.name} — заблок. ${best.blockedOk}/${best.blockedTotal}, канарейки " +
                "${best.canaryOk}/${best.canaryTotal}, TTFB ${best.avgTtfbMs} мс"
        )
        if (top.size > 1) log("Равные по доступности: " + top.joinToString("; ") { it.command })
    }

    private suspend fun testDns() {
        val providers = listOf(
            DnsProvider("Google", "https://dns.google/dns-query", "8.8.8.8"),
            DnsProvider("Cloudflare", "https://cloudflare-dns.com/dns-query", "1.1.1.1"),
            DnsProvider("AdGuard", "https://dns.adguard-dns.com/dns-query", "94.140.14.14"),
            DnsProvider("Quad9", "https://dns.quad9.net/dns-query", "9.9.9.9")
        )
        val names = listOf("youtube.com", "www.youtube.com", "redirector.googlevideo.com")

        val sysIps = HashMap<String, List<String>>()
        for (n in names) {
            val r = DnsUtils.resolve(n, 4000)
            sysIps[n] = r.ips
            if (r.isOk) {
                val bogon = r.ips.filter { DnsUtils.isBogon(it) }
                log(
                    "• Системный DNS $n: ${r.ips.take(3).joinToString(", ")} (${r.ms} мс)" +
                        (if (bogon.isNotEmpty()) " ⚠️ ПОДМЕНА: служебный адрес ${bogon.joinToString()}" else "")
                )
            } else {
                log("• Системный DNS $n: ОШИБКА (${r.error}, ${r.ms} мс)")
            }
        }

        var bestUdp: Pair<DnsProvider, Long>? = null
        for (p in providers) {
            val doh = DnsUtils.dohQuery(p.dohEndpoint, "youtube.com", 4000)
            val udp = DnsUtils.udpQuery(p.ip, "youtube.com", 2500)
            val dohStr = if (doh.ok) "DoH ✓ ${doh.ms} мс (${doh.ips.take(2).joinToString()})" else "DoH ✗ ${doh.error}"
            val udpStr = if (udp.ok) "UDP53 ✓ ${udp.ms} мс" else "UDP53 ✗ ${udp.error}"
            log("• ${p.name} (${p.ip}): $dohStr · $udpStr")
            if (udp.ok && (bestUdp == null || udp.ms < bestUdp.second)) bestUdp = p to udp.ms
        }

        recommendedDnsIp = bestUdp?.first?.ip
        log(
            if (bestUdp != null) "-> Для режима VPN (настройка «DNS», UDP 53): ${bestUdp.first.name} ${bestUdp.first.ip}, ${bestUdp.second} мс"
            else "-> Ни один публичный DNS не ответил по UDP 53 — настройку DNS лучше не менять"
        )
        log(
            "   Примечание: в режиме Прокси настройка DNS не используется; блокировка YouTube идёт по SNI, " +
                "и смена DNS её не снимает, если системный DNS не подменяет адреса."
        )
    }

    private suspend fun waitForStatus(needed: AppStatus): Boolean {
        val start = System.currentTimeMillis()
        while (System.currentTimeMillis() - start < 4000) {
            if (appStatus.first == needed) {
                delay(200)
                return true
            }
            delay(100)
        }
        return false
    }

    private fun stopDiagnostics() {
        if (!isRunning) return
        isRunning = false
        diagnosticJob?.cancel()
        diagnosticJob = null

        lifecycleScope.launch(Dispatchers.IO) {
            restoreCmd()
            if (appStatus.first == AppStatus.Running) {
                ServiceManager.stop(this@DpiDiagnosticsActivity)
            }
            withContext(Dispatchers.Main) {
                progressBar.visibility = View.GONE
                tvStatus.text = "Диагностика остановлена"
                btnStartDiagnostics.text = "Начать диагностику"
            }
        }
    }

    private fun applySynthesizedStrategy() {
        if (synthesizedStrategy.isBlank()) return

        lifecycleScope.launch(Dispatchers.IO) {
            prefs.edit(commit = true) {
                putBoolean("byedpi_enable_cmd_settings", true)
                putString("byedpi_cmd_args", synthesizedStrategy)
                recommendedDnsIp?.let { putString("dns_ip", it) }
            }
            // Чтобы finally/stop не вернули старую команду поверх применённой
            originalCmd = synthesizedStrategy
            originalCmdEnable = true
            cmdHistoryUtils.addCommand(synthesizedStrategy)

            val mode = prefs.mode()
            if (mode == Mode.VPN && VpnService.prepare(this@DpiDiagnosticsActivity) != null) {
                withContext(Dispatchers.Main) {
                    Toast.makeText(this@DpiDiagnosticsActivity, "Стратегия сохранена в настройки!", Toast.LENGTH_SHORT).show()
                }
                return@launch
            }

            if (appStatus.first == AppStatus.Running) {
                ServiceManager.restart(this@DpiDiagnosticsActivity, mode)
            }

            withContext(Dispatchers.Main) {
                Toast.makeText(this@DpiDiagnosticsActivity, "✨ Стратегия применена", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun reportText(): String = synchronized(this) { fullReportBuilder.toString() }

    private fun copyReportToClipboard() {
        val text = reportText()
        if (text.isBlank()) return
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("dpi_diagnostic_report", text)
        clipboard.setPrimaryClip(clip)
        Toast.makeText(this, "Отчёт скопирован в буфер обмена!", Toast.LENGTH_SHORT).show()
    }

    private fun shareReport() {
        val text = reportText()
        if (text.isBlank()) {
            Toast.makeText(this, "Сначала запустите диагностику", Toast.LENGTH_SHORT).show()
            return
        }
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val stamp = TestReportUtils.fileStamp()
                val files = TestReportUtils.writeReportFiles(
                    this@DpiDiagnosticsActivity,
                    listOf(
                        "dpi_diagnostics_$stamp.txt" to text,
                        "logcat_$stamp.txt" to (
                            (if (isRunning) null else TestReportUtils.LogcatRecorder.read(this@DpiDiagnosticsActivity, LOGCAT_FILE))
                                ?: TestReportUtils.collectLogcat()
                            )
                    )
                )
                withContext(Dispatchers.Main) {
                    TestReportUtils.shareFiles(this@DpiDiagnosticsActivity, files, "HiAgainYTie: анализ ТСПУ $stamp")
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    Toast.makeText(this@DpiDiagnosticsActivity, "Ошибка экспорта: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    companion object {
        private const val LOGCAT_FILE = "logcat_diag_live.txt"
        private const val LOCK_OWNER = "Анализ ТСПУ"
    }
}
