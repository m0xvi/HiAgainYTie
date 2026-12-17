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
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.Locale
import kotlin.system.measureTimeMillis

class DpiDiagnosticsActivity : BaseActivity() {

    private lateinit var btnStartDiagnostics: MaterialButton
    private lateinit var progressBar: ProgressBar
    private lateinit var tvStatus: TextView
    private lateinit var cardRecommendation: MaterialCardView
    private lateinit var tvRecommendedStrategy: TextView
    private lateinit var tvRecommendedSpeed: TextView
    private lateinit var tvRecommendedDns: TextView
    private lateinit var btnApplyStrategy: MaterialButton
    private lateinit var btnCopyReport: MaterialButton
    private lateinit var tvLog: TextView

    private val prefs by lazy { getPreferences() }
    private lateinit var cmdHistoryUtils: HistoryUtils
    private lateinit var siteChecker: SiteCheckUtils

    private var diagnosticJob: Job? = null
    private var isRunning = false
    private var originalCmd: String = ""
    private var synthesizedStrategy: String = ""
    private var bestSpeedMbps: Double = 0.0
    private var bestQualityRating: String = ""
    private var recommendedDnsIp: String = "8.8.8.8"
    private val fullReportBuilder = StringBuilder()

    private data class Probe(
        val name: String,
        val tag: String,
        val command: String,
        var success: Int = 0,
        var total: Int = 0,
        var speedMbps: Double = 0.0,
        var latencyMs: Long = 0L
    )

    private data class DnsTestResult(
        val name: String,
        val endpoint: String,
        val ip: String,
        var isWorking: Boolean = false,
        var latencyMs: Long = 0L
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
        btnApplyStrategy = findViewById(R.id.btnApplyStrategy)
        btnCopyReport = findViewById(R.id.btnCopyReport)
        tvLog = findViewById(R.id.tvDiagnosticLog)

        btnStartDiagnostics.setOnClickListener {
            if (isRunning) {
                stopDiagnostics()
            } else {
                startDiagnostics()
            }
        }

        btnApplyStrategy.setOnClickListener {
            applySynthesizedStrategy()
        }

        btnCopyReport.setOnClickListener {
            copyReportToClipboard()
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

    private fun log(message: String) {
        fullReportBuilder.appendLine(message)
        lifecycleScope.launch(Dispatchers.Main) {
            tvLog.text = fullReportBuilder.toString()
        }
    }

    private fun updateStatus(text: String) {
        lifecycleScope.launch(Dispatchers.Main) {
            tvStatus.text = text
        }
    }

    private fun startDiagnostics() {
        isRunning = true
        originalCmd = prefs.getCmdArgs()
        fullReportBuilder.clear()
        cardRecommendation.visibility = View.GONE
        progressBar.visibility = View.VISIBLE
        btnStartDiagnostics.text = "Остановить"

        log("========== ЗАПУСК АНАЛИЗА ТСПУ И СКОРОСТИ ПОТОКА ==========")
        log("Время запуска: " + java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(java.util.Date()))
        log("Устройство: ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (Android ${android.os.Build.VERSION.RELEASE})\n")

        diagnosticJob = lifecycleScope.launch(Dispatchers.IO) {
            try {
                val ip = prefs.getStringNotNull("byedpi_proxy_ip", "127.0.0.1")
                val port = prefs.getIntStringNotNull("byedpi_proxy_port", 1080)

                // ================= ЭТАП 1: DNS ТЕСТ =================
                updateStatus("1/3: Проверка DNS и задержек DoH...")
                log("--- [1/3] Проверка DNS и DoH серверов ---")
                val dnsResults = testDns()

                val bestDns = dnsResults.filter { it.isWorking }.minByOrNull { it.latencyMs }
                if (bestDns != null) {
                    recommendedDnsIp = bestDns.ip
                    log("-> Рекомендованный DNS: ${bestDns.name} (${bestDns.ip}, ${bestDns.latencyMs} мс)\n")
                } else {
                    recommendedDnsIp = "8.8.8.8"
                    log("-> Рекомендованный DNS: Google (8.8.8.8, резервный)\n")
                }

                if (!isActive) return@launch

                // ================= ЭТАП 2: ЗОНДИРОВАНИЕ DPI И ЗАМЕР СКОРОСТИ =================
                updateStatus("2/3: Зондирование ТСПУ и замер скорости YouTube...")
                log("--- [2/3] Зондирование векторов DPI и замер скорости потока ---")

                // Хосты для проверки доступности (YouTube/CDN + типично блокируемые).
                // Реальный замер скорости потока ведётся отдельно через Google CDN
                // (см. measureSpeedBenchmark) — именно он вскрывает ТСПУ-троттлинг.
                val targetHosts = listOf(
                    "https://www.youtube.com",
                    "https://i.ytimg.com",
                    "https://yt3.ggpht.com",
                    "https://rutracker.org",
                    "https://discord.com"
                )

                // Набор стратегий подобран по результатам реальных замеров (testStrat.txt /
                // tsputest.txt) на мобильной сети Билайн: включены доказанно лучшие
                // (26/32 ≈ 81% доступности) и профили, показавшие 75%, а также ротация
                // белого списка РФ (Whitelist Fake SNI) для обхода DPI-фильтрации.
                val probes = listOf(
                    Probe("1. Прямой запрос (базовый ТСПУ)", "direct", ""),
                    Probe("2. Сплит в середине SNI (-s1+sm)", "split_mid", "-s1+sm -a1"),
                    Probe("3. Перемешивание пакетов (-d1+s -d3+s)", "disorder", "-d1+s -d3+s -a1"),
                    Probe("4. Оверлап байтов (-o1)", "overlap", "-o1 -a1"),
                    Probe("5. Реверс хвоста SNI (-o1 -r-5+se)", "tail_rev", "-o1 -r-5+se -a1"),
                    Probe("6. ТСПУ-профиль (-Qr -o1 -d3+s -r-5+se)", "tspu_best", "-Qr -o1 -d3+s -r-5+se -a1"),
                    Probe("7. Фейк-SNI gosuslugi.ru (РФ)", "fake_gosuslugi", "-n \"gosuslugi.ru\" -Qr -f-1 -a1"),
                    Probe("8. Фейк-SNI ya.ru (РФ)", "fake_yaru", "-n \"ya.ru\" -Qr -f-1 -a1"),
                    Probe("9. Фейк-SNI ozon.ru (РФ)", "fake_ozon", "-n \"ozon.ru\" -Qr -f-1 -a1"),
                    Probe("10. Фейк-SNI vk.com (РФ)", "fake_vk", "-n \"vk.com\" -Qr -f-1 -a1"),
                    Probe("11. Фейк-SNI rutube.ru (РФ)", "fake_rutube", "-n \"rutube.ru\" -Qr -f-1 -a1"),
                    Probe("12. Топ-стратегия: -o3 -d7 -a1", "top_o3d7", "-o3 -d7 -a1"),
                    Probe("13. Топ-стратегия: -o1+s -d3+s -a1", "top_o1d3", "-o1+s -d3+s -a1"),
                    Probe("14. Топ-стратегия: -r5+s -s25+s ...", "top_r5s25", "-r5+s -s25+s -a1 -At,r,s -s50 -r5+s -s50+s -a1"),
                    Probe("15. Топ-стратегия: -Qr -o1 -d3+s -r-5+se -a1", "top_qr", "-Qr -o1 -d3+s -r-5+se -a1"),
                    Probe("16. Топ-стратегия: многоступенчатый сплит", "top_multisplit", "-d1 -s1+s -d3+s -s6+s -d9+s -s12+s -d15+s -s20+s -d25+s -s30+s -d35+s -a1")
                )

                if (appStatus.first == AppStatus.Running) {
                    ServiceManager.stop(this@DpiDiagnosticsActivity)
                    waitForStatus(AppStatus.Halted)
                }

                for ((idx, probe) in probes.withIndex()) {
                    if (!isActive) break

                    updateStatus("2/3: Тестирование ${idx + 1}/${probes.size}: ${probe.name}...")
                    log("Проверка [${probe.name}]...")
                    prefs.edit(commit = true) {
                        putBoolean("byedpi_enable_cmd_settings", true)
                        putString("byedpi_cmd_args", probe.command)
                    }

                    ServiceManager.start(this@DpiDiagnosticsActivity, Mode.Proxy)
                    if (!waitForStatus(AppStatus.Running)) {
                        log("  [Ошибка запуска прокси]")
                        continue
                    }
                    delay(400)

                    val results = siteChecker.checkSitesAsync(
                        sites = targetHosts,
                        requestsCount = 1,
                        requestTimeout = 5,
                        concurrentRequests = 3,
                        fullLog = true
                    )

                    val successCount = results.count { it.second > 0 }
                    val totalRequests = targetHosts.size
                    probe.success = successCount
                    probe.total = totalRequests

                    // If at least 1 site accessible, measure real stream throughput
                    if (successCount > 0) {
                        val (speed, lat) = measureSpeedBenchmark(ip, port)
                        probe.speedMbps = speed
                        probe.latencyMs = lat

                        val quality = getQualityBadge(speed)
                        val percent = (successCount * 100) / totalRequests
                        val speedStr = String.format(Locale.US, "%.1f", speed)
                        log("  Доступность: $successCount/$totalRequests ($percent%) | Задержка: ${lat} мс")
                        log("  Скорость потока (Google CDN): $speedStr Мбит/с -> $quality\n")
                    } else {
                        log("  Результат: 0/$totalRequests (0% - Полная блокировка ТСПУ)\n")
                    }

                    ServiceManager.stop(this@DpiDiagnosticsActivity)
                    waitForStatus(AppStatus.Halted)
                    delay(250)
                }

                if (!isActive) return@launch

                // ================= ЭТАП 3: СИНТЕЗ СТРАТЕГИИ И ВЫБОР ТОПА =================
                updateStatus("3/3: Анализ результатов и синтез лучшей стратегии...")
                log("--- [3/3] Синтез оптимальной стратегии по скорости и стабильности ---")

                synthesizeBestStrategy(probes)

                val speedStr = String.format(Locale.US, "%.1f", bestSpeedMbps)
                log("🏆 ВЫБРАНА СТРАТЕГИЯ:")
                log("👉 $synthesizedStrategy")
                log("⚡ Замеренная скорость: $speedStr Мбит/с ($bestQualityRating)")
                log("🌐 DNS: $recommendedDnsIp")
                if (bestSpeedMbps < 5.0) {
                    log("⚠️ ОБНАРУЖЕН ТСПУ-ТРОТТЛИНГ: скорость видеопотока искусственно зажата.")
                    log("   Рекомендация: включите DoH/DoT (напр. Google 8.8.8.8) и режим VPN,")
                    log("   либо смените профиль обхода — ТСПУ ограничивает не блокировкой, а скоростью.")
                }
                log("===============================================================\n")

                withContext(Dispatchers.Main) {
                    tvRecommendedStrategy.text = synthesizedStrategy
                    tvRecommendedSpeed.text = "⚡ Скорость YouTube: $speedStr Мбит/с ($bestQualityRating)"
                    tvRecommendedDns.text = "🌐 Рекомендуемый DNS: $recommendedDnsIp"
                    cardRecommendation.visibility = View.VISIBLE
                    tvStatus.text = "Диагностика завершена! Найдена лучшая стратегия."
                    progressBar.visibility = View.GONE
                    btnStartDiagnostics.text = "Повторить диагностику"
                    isRunning = false
                }

            } catch (e: Exception) {
                log("\nОшибка в процессе диагностики: ${e.message}")
                withContext(Dispatchers.Main) {
                    tvStatus.text = "Ошибка при выполнении теста"
                    progressBar.visibility = View.GONE
                    btnStartDiagnostics.text = "Начать диагностику"
                    isRunning = false
                }
            } finally {
                prefs.edit(commit = true) { putString("byedpi_cmd_args", originalCmd) }
            }
        }
    }

    // Пороги подобраны под реальную мобильную сеть: на Билайне 4G/5G нормальная
    // скорость YouTube-потока — десятки Мбит/с, поэтому всё, что ниже ~5 Мбит/с,
    // — это ТСПУ-троттлинг (задушенное видео 360p/480p), а не «медленный канал».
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

    // Замер РЕАЛЬНОЙ пропускной способности потока через локальный SOCKS-прокси ByeDPI.
    // Используем крупные файлы на Google/CDN-хостах, подверженных ТСПУ-shaping:
    // окно замера — до 6 МБ или 5 с, чтобы поймать УСТАНОВИВШУЮСЯ (задушенную) скорость,
    // а не короткий начальный всплеск, который маскирует троттлинг.
    private suspend fun measureSpeedBenchmark(proxyIp: String, proxyPort: Int): Pair<Double, Long> = withContext(Dispatchers.IO) {
        val testUrls = listOf(
            "https://storage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4",
            "https://speed.cloudflare.com/__down?bytes=6000000",
            "https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg"
        )

        val maxBytes = 6L * 1024 * 1024   // 6 МБ бюджет приёма
        val maxTimeMs = 5000L             // либо 5 секунд окна
        var totalBytes = 0L
        var latency = 0L
        val startOverall = System.currentTimeMillis()
        var measured = false

        for (urlStr in testUrls) {
            if (measured && totalBytes >= 1024 * 1024) break
            try {
                val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress(proxyIp, proxyPort))
                val url = URL(urlStr)
                val conn = url.openConnection(proxy) as HttpURLConnection
                conn.connectTimeout = 4000
                conn.readTimeout = (maxTimeMs + 1000).toInt()
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android) ByeByeDPI-Benchmark/1.0")
                conn.setRequestProperty("Accept-Encoding", "identity")

                val connStart = System.currentTimeMillis()
                val code = conn.responseCode
                val connLat = System.currentTimeMillis() - connStart
                if (latency == 0L || connLat < latency) latency = connLat

                if (code in 200..299 || code == 301 || code == 302) {
                    val stream: InputStream = conn.inputStream
                    val buffer = ByteArray(16384)
                    var read: Int
                    while (stream.read(buffer).also { read = it } != -1) {
                        totalBytes += read
                        measured = true
                        val elapsed = System.currentTimeMillis() - startOverall
                        if (elapsed >= maxTimeMs || totalBytes >= maxBytes) break
                    }
                    stream.close()
                }
                conn.disconnect()
            } catch (_: Exception) {
                // Переходим к следующему зеркалу при ошибке
            }
            if (System.currentTimeMillis() - startOverall >= maxTimeMs) break
        }

        val elapsedSec = (System.currentTimeMillis() - startOverall) / 1000.0
        val mbps = if (elapsedSec > 0.2 && totalBytes > 8 * 1024) {
            (totalBytes * 8.0) / (elapsedSec * 1_000_000.0)
        } else 0.0

        Pair(mbps, latency)
    }

    // Синтез лучшей стратегии. На Билайне ТСПУ ДУШИТ пропускную способность почти
    // независимо от стратегии (замеры: 0.1–0.5 Мбит/с по всем векторам), поэтому
    // главный критерий — ДОСТУПНОСТЬ соединения, а среди равных по доступности
    // выбираем максимальную измеренную скорость. Если ничего не прошло — честно
    // сообщаем о полной блокировке (без фейковых «35 Мбит/с»).
    private fun synthesizeBestStrategy(probes: List<Probe>) {
        val validProbes = probes.filter { it.success > 0 && it.command.isNotBlank() }

        if (validProbes.isNotEmpty()) {
            val bestProbe = validProbes.maxWithOrNull(
                compareBy(
                    { it.success.toDouble() / it.total.toDouble() }, // доступность — ведущий фактор
                    { it.speedMbps }                                  // затем пропускная способность
                )
            )!!

            synthesizedStrategy = bestProbe.command
            bestSpeedMbps = bestProbe.speedMbps
            bestQualityRating = getQualityBadge(bestSpeedMbps)
            return
        }

        // Резервный профиль, если ни одна проба не прошла (честная оценка)
        synthesizedStrategy = "-Qr -o1 -d3+s -r-5+se -a1"
        bestSpeedMbps = 0.0
        bestQualityRating = "Нет рабочей стратегии — полная блокировка ТСПУ"
    }

    private fun testDns(): List<DnsTestResult> {
        val list = mutableListOf(
            DnsTestResult("Google DoH", "https://dns.google/resolve?name=youtube.com&type=A", "8.8.8.8"),
            DnsTestResult("Cloudflare DoH", "https://cloudflare-dns.com/dns-query?name=youtube.com&type=A", "1.1.1.1"),
            DnsTestResult("AdGuard DoH", "https://dns.adguard-dns.com/resolve?name=youtube.com&type=A", "94.140.14.14"),
            DnsTestResult("Quad9 DoH", "https://dns.quad9.net:5053/dns-query?name=youtube.com&type=A", "9.9.9.9")
        )

        try {
            val startSys = System.currentTimeMillis()
            val addrs = InetAddress.getAllByName("youtube.com")
            val latSys = System.currentTimeMillis() - startSys
            log("• Системный DNS (UDP 53): OK (${latSys} мс, IP: ${addrs.firstOrNull()?.hostAddress})")
        } catch (e: Exception) {
            log("• Системный DNS (UDP 53): ОШИБКА (${e.message})")
        }

        for (item in list) {
            try {
                var conn: HttpURLConnection? = null
                val time = measureTimeMillis {
                    val url = URL(item.endpoint)
                    conn = url.openConnection() as HttpURLConnection
                    conn?.connectTimeout = 3000
                    conn?.readTimeout = 3000
                    conn?.setRequestProperty("Accept", "application/dns-json")
                    val code = conn?.responseCode ?: 0
                    if (code in 200..299) {
                        item.isWorking = true
                    }
                }
                item.latencyMs = time
                conn?.disconnect()

                if (item.isWorking) {
                    log("• ${item.name}: РАБОТАЕТ (${time} мс)")
                } else {
                    log("• ${item.name}: БЛОКИРУЕТСЯ (код ответа)")
                }
            } catch (e: Exception) {
                log("• ${item.name}: БЛОКИРУЕТСЯ (${e.message})")
            }
        }
        return list
    }

    private suspend fun waitForStatus(needed: AppStatus): Boolean {
        val start = System.currentTimeMillis()
        while (System.currentTimeMillis() - start < 3500) {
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
            prefs.edit(commit = true) { putString("byedpi_cmd_args", originalCmd) }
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
                putString("dns_ip", recommendedDnsIp)
            }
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
                Toast.makeText(this@DpiDiagnosticsActivity, "✨ Стратегия успешно применена и запущена!", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun copyReportToClipboard() {
        val text = fullReportBuilder.toString()
        if (text.isBlank()) return
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("dpi_diagnostic_report", text)
        clipboard.setPrimaryClip(clip)
        Toast.makeText(this, "Отчёт скопирован в буфер обмена!", Toast.LENGTH_SHORT).show()
    }
}
