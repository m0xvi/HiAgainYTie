package io.github.romanvht.byedpi.activities

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.util.Log
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import io.github.romanvht.byedpi.R
import io.github.romanvht.byedpi.adapters.StrategyResultAdapter
import io.github.romanvht.byedpi.data.Mode
import io.github.romanvht.byedpi.data.AppStatus
import io.github.romanvht.byedpi.data.HostInfo
import io.github.romanvht.byedpi.data.SiteResult
import io.github.romanvht.byedpi.data.StrategyResult
import io.github.romanvht.byedpi.data.StrategyScoring
import io.github.romanvht.byedpi.services.appStatus
import io.github.romanvht.byedpi.services.ServiceManager
import io.github.romanvht.byedpi.utility.ClipboardUtils
import io.github.romanvht.byedpi.utility.DnsUtils
import io.github.romanvht.byedpi.utility.HistoryUtils
import io.github.romanvht.byedpi.utility.getPreferences
import io.github.romanvht.byedpi.utility.SiteCheckUtils
import io.github.romanvht.byedpi.utility.StrategyLinter
import io.github.romanvht.byedpi.utility.TestReportUtils
import io.github.romanvht.byedpi.utility.YoutubeNodeUtils
import io.github.romanvht.byedpi.utility.ProxyLock
import io.github.romanvht.byedpi.utility.PenaltyGuard
import io.github.romanvht.byedpi.utility.getCmdEnable
import io.github.romanvht.byedpi.utility.getIntStringNotNull
import io.github.romanvht.byedpi.utility.getLongStringNotNull
import androidx.core.content.edit
import io.github.romanvht.byedpi.utility.getStringNotNull
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.reflect.TypeToken
import io.github.romanvht.byedpi.utility.DomainListUtils
import io.github.romanvht.byedpi.utility.getCmdArgs
import io.github.romanvht.byedpi.utility.mode
import kotlinx.coroutines.*
import java.io.File
import kotlin.math.roundToInt
import kotlin.random.Random

class TestActivity : BaseActivity() {

    private lateinit var strategiesRecyclerView: RecyclerView
    private lateinit var progressTextView: TextView
    private lateinit var disclaimerTextView: TextView
    private lateinit var startStopButton: Button
    private lateinit var strategyAdapter: StrategyResultAdapter

    private lateinit var siteChecker: SiteCheckUtils
    private lateinit var cmdHistoryUtils: HistoryUtils
    private lateinit var sites: List<String>
    private lateinit var cmds: List<String>

    private var savedCmd: String = ""
    private var testJob: Job? = null
    private var nodeJob: Job? = null
    private val strategies = mutableListOf<StrategyResult>()
    private val gson = Gson()

    /** Метаданные последнего прогона (классы хостов, настройки, контроль дрейфа) — для отчёта. */
    private data class TestMeta(
        var hosts: List<HostInfo> = emptyList(),
        var settings: Map<String, Any?> = emptyMap(),
        var drift: String? = null,
        var duplicates: List<String> = emptyList(),
        var skipped: List<String> = emptyList(),
        var startedAt: Long = 0,
        var finishedAt: Long = 0,
        var baselineCanaryRate: Double = 0.0,
        var summary: String? = null,
        /** окружение на момент старта теста (после остановки VPN-сервиса) */
        var environment: Map<String, Any?>? = null,
        /** заблокированные хосты, не открывшиеся ни одной стратегией (исключены из знаменателя) */
        var unreachable: List<String> = emptyList(),
        /** предупреждения о корректности прогона (подмена настроек, сеть, «ничего не открылось») */
        var warnings: List<String> = emptyList(),
        /** «штрафы ТСПУ»: периоды, когда Google не отвечал на TCP SYN (см. PenaltyGuard) */
        var penalties: List<String> = emptyList()
    )

    private var meta = TestMeta()

    @Volatile
    private var hostInfos: Map<String, HostInfo> = emptyMap()

    @Volatile
    private var baselineCanaryRate: Double = 0.0
    private var runCounter = 0

    private var isTesting: Boolean
        get() = prefs.getBoolean("is_test_running", false)
        set(value) {
            prefs.edit(commit = true) { putBoolean("is_test_running", value) }
        }

    private val prefs by lazy { getPreferences() }

    /** Стратегии из истории (ByeByeDPI 1.8.3: «Проверить» / «Проверить все»); null — обычный подбор. */
    private val requestedCommands: List<String>? by lazy {
        intent.getStringArrayListExtra(EXTRA_COMMANDS)?.map { it.trim() }?.filter { it.isNotEmpty() }?.distinct()
    }
    private val historyMode: Boolean get() = requestedCommands != null

    /** Результаты проверки из истории хранятся отдельно и не затирают последний полный подбор. */
    private val resultsFile: String get() = if (historyMode) "proxy_test_results_history.json" else "proxy_test_results.json"
    private val metaFile: String get() = if (historyMode) "proxy_test_meta_history.json" else META_FILE

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_proxy_test)
        setupToolbar()
        if (historyMode) setTitle(intent.getIntExtra(EXTRA_TITLE, R.string.title_test))

        val ip = prefs.getStringNotNull("byedpi_proxy_ip", "127.0.0.1")
        val port = prefs.getIntStringNotNull("byedpi_proxy_port", 1080)

        siteChecker = SiteCheckUtils(ip, port)
        cmdHistoryUtils = HistoryUtils(this)
        migrateTestDefaults()

        strategiesRecyclerView = findViewById(R.id.strategiesRecyclerView)
        startStopButton = findViewById(R.id.startStopButton)
        val btnSmartDiagnostics: Button = findViewById(R.id.btnSmartDiagnostics)
        progressTextView = findViewById(R.id.progressTextView)
        disclaimerTextView = findViewById(R.id.disclaimerTextView)

        btnSmartDiagnostics.setOnClickListener {
            if (!isTesting) {
                startActivity(Intent(this, DpiDiagnosticsActivity::class.java))
            } else {
                Toast.makeText(this, "Сначала остановите текущий тест", Toast.LENGTH_SHORT).show()
            }
        }

        strategyAdapter = StrategyResultAdapter(this,
            onApply = { command ->
                addToHistory(command)
            }
        )

        strategiesRecyclerView.layoutManager = LinearLayoutManager(this)
        strategiesRecyclerView.adapter = strategyAdapter

        lifecycleScope.launch {
            val previousResults = withContext(Dispatchers.IO) { loadResults() }
            val previousMeta = withContext(Dispatchers.IO) { loadMeta() }
            if (previousMeta != null) {
                meta = previousMeta
                hostInfos = previousMeta.hosts.associateBy { it.host }
                baselineCanaryRate = previousMeta.baselineCanaryRate
            }

            val requested = requestedCommands
            val sameHistorySet = requested != null && previousResults
                .filter { it.kindOrDefault == StrategyResult.KIND_STRATEGY }
                .map { it.command }.toSet() == requested.toSet()
            if (requested != null && !sameHistorySet) {
                // Новый набор из истории: показываем стратегии, которые будут проверены
                strategies.clear()
                strategies.addAll(requested.map { lintedResult(it, StrategyResult.KIND_STRATEGY) })
                strategyAdapter.updateStrategies(strategies)
                progressTextView.text = "Стратегий из истории: ${requested.size}. Нажмите «${getString(R.string.test_start)}» " +
                    "(сначала пройдёт базовая проверка без обхода)"
                disclaimerTextView.visibility = View.GONE
            } else if (previousResults.isNotEmpty()) {
                progressTextView.text = meta.summary ?: getString(R.string.test_complete)
                disclaimerTextView.visibility = View.GONE

                strategies.clear()
                strategies.addAll(previousResults)

                strategyAdapter.updateStrategies(strategies)
            }

            if (isTesting) {
                // Прошлый тест упал посреди прогона: возвращаем пользовательские настройки
                restoreSavedSettings()
                ProxyLock.release(LOCK_OWNER)
                progressTextView.text = getString(R.string.test_proxy_error)
                disclaimerTextView.text = getString(R.string.test_crash)
                disclaimerTextView.visibility = View.VISIBLE
                isTesting = false
            }
        }

        startStopButton.setOnClickListener {
            startStopButton.isClickable = false

            if (isTesting) {
                stopTesting()
            } else {
                startTesting()
            }

            startStopButton.postDelayed({ startStopButton.isClickable = true }, 1000)
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (isTesting) {
                    stopTesting()
                } else {
                    // Из истории возвращаемся в настройки командной строки, а не на главный экран
                    if (!historyMode && appStatus.first == AppStatus.Running) {
                        val intent = Intent(this@TestActivity, MainActivity::class.java)
                        intent.flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                        startActivity(intent)
                    }
                }

                finish()
            }
        })

        supportActionBar?.setDisplayHomeAsUpEnabled(true)
    }

    override fun onCreateOptionsMenu(menu: Menu?): Boolean {
        menuInflater.inflate(R.menu.menu_test, menu)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.action_dpi_analyzer -> {
                if (!isTesting) {
                    val intent = Intent(this, DpiDiagnosticsActivity::class.java)
                    startActivity(intent)
                } else {
                    Toast.makeText(this, "Сначала остановите текущий тест", Toast.LENGTH_SHORT).show()
                }
                true
            }
            R.id.action_copy_log -> {
                copyLog()
                true
            }
            R.id.action_share_report -> {
                shareReport()
                true
            }
            R.id.action_lint_list -> {
                showLintReport()
                true
            }
            R.id.action_load_next_list -> {
                if (!isTesting) showLoadNextListDialog()
                else Toast.makeText(this, R.string.settings_unavailable, Toast.LENGTH_SHORT).show()
                true
            }
            R.id.action_find_node -> {
                if (!isTesting) findYoutubeNode()
                else Toast.makeText(this, R.string.settings_unavailable, Toast.LENGTH_SHORT).show()
                true
            }
            R.id.action_settings -> {
                if (!isTesting) {
                    val intent = Intent(this, TestSettingsActivity::class.java)
                    startActivity(intent)
                } else {
                    Toast.makeText(this, R.string.settings_unavailable, Toast.LENGTH_SHORT).show()
                }
                true
            }
            android.R.id.home -> {
                onBackPressedDispatcher.onBackPressed()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    /**
     * Однократно (1.8.0) переводит СТАРЫЕ значения по умолчанию на рекомендованные анализом:
     * 1 запрос -> 3, 20 параллельных -> 8, пауза 1 -> 2, таймаут 5 -> 6. Значения, которые
     * пользователь менял сам, не трогаем.
     */
    private fun migrateTestDefaults() {
        // 1.8.6: базовый прогон без обхода по умолчанию выключен — прямые запросы к YouTube-SNI
        // вызывают «штраф ТСПУ» (Google не отвечает ~15 мин) и портят весь последующий тест.
        // Классы хостов определяются по итогам прогона (posthocClassify).
        if (!prefs.getBoolean(KEY_DEFAULTS_V3, false)) {
            prefs.edit(commit = true) {
                putBoolean("byedpi_proxytest_baseline", false)
                putBoolean(KEY_DEFAULTS_V3, true)
            }
        }
        if (prefs.getBoolean(KEY_DEFAULTS_V2, false)) return
        prefs.edit(commit = true) {
            fun upgrade(key: String, old: String, new: String) {
                val cur = prefs.getString(key, null)
                if (cur == null || cur == old) putString(key, new)
            }
            upgrade("byedpi_proxytest_requests", "1", "3")
            upgrade("byedpi_proxytest_limit", "20", "8")
            upgrade("byedpi_proxytest_delay", "1", "2")
            upgrade("byedpi_proxytest_timeout", "5", "6")
            putBoolean(KEY_DEFAULTS_V2, true)
        }
    }

    private suspend fun waitForProxyStatus(statusNeeded: AppStatus): Boolean {
        val startTime = System.currentTimeMillis()
        while (System.currentTimeMillis() - startTime < 4000) {
            if (appStatus.first == statusNeeded) {
                delay(500)
                return true
            }
            delay(100)
        }
        return false
    }

    private suspend fun isProxyRunning(): Boolean = withContext(Dispatchers.IO) {
        appStatus.first == AppStatus.Running
    }

    private fun updateCmdArgs(cmd: String) {
        prefs.edit(commit = true) { putString("byedpi_cmd_args", cmd) }
    }

    /** Записать стратегию И включить командный режим (каждый прогон, а не только на старте). */
    private fun applyTestCmd(cmd: String) {
        prefs.edit(commit = true) {
            putString("byedpi_cmd_args", cmd)
            putBoolean("byedpi_enable_cmd_settings", true)
        }
    }

    /** Прокси запустится именно с [cmd]: командный режим включён и строка совпадает. */
    private fun cmdApplied(cmd: String): Boolean =
        prefs.getCmdEnable() && prefs.getCmdArgs() == cmd

    private suspend fun failIntegrity(reason: String) {
        Log.e(RUN_TAG, "=== INTEGRITY: $reason")
        meta.warnings = meta.warnings + "⛔ Тест прерван: $reason. Результаты недействительны — повторите тест"
        withContext(Dispatchers.Main) {
            Toast.makeText(this@TestActivity, "Тест прерван: настройки прокси подменены", Toast.LENGTH_LONG).show()
        }
        stopTesting()
    }

    private suspend fun setProgress(text: String) {
        withContext(Dispatchers.Main) { progressTextView.text = text }
    }

    // ------------------------------------------------------------------
    // План прогона: дедупликация, линтер, перемешивание, контрольные пробы
    // ------------------------------------------------------------------

    private data class Plan(
        val items: List<StrategyResult>,
        val duplicates: List<String>,
        val skipped: List<String>
    )

    private fun lintedResult(command: String, kind: String): StrategyResult {
        val issues = StrategyLinter.lint(command)
        return StrategyResult(
            command = command,
            kind = kind,
            lintWarnings = issues.map { it.toString() }.ifEmpty { null },
            lintHasErrors = StrategyLinter.hasErrors(issues)
        )
    }

    private fun buildPlan(
        commands: List<String>,
        shuffle: Boolean,
        seed: Long,
        controls: Boolean,
        controlCmd: String,
        skipBroken: Boolean
    ): Plan {
        val seen = HashSet<String>()
        val duplicates = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        val items = mutableListOf<StrategyResult>()

        for (c in commands) {
            if (!seen.add(StrategyLinter.normalize(c))) {
                duplicates.add(c)
                continue
            }
            val r = lintedResult(c, StrategyResult.KIND_STRATEGY)
            if (skipBroken && r.lintHasErrors) {
                skipped.add(c)
                continue
            }
            items.add(r)
        }

        val ordered = (if (shuffle) items.shuffled(Random(seed)) else items).toMutableList()

        if (controls && controlCmd.isNotBlank() && ordered.size >= 2) {
            // Контроль дрейфа: эталонная стратегия в начале, середине и конце прогона
            ordered.add(ordered.size / 2, lintedResult(controlCmd, StrategyResult.KIND_CONTROL))
            ordered.add(0, lintedResult(controlCmd, StrategyResult.KIND_CONTROL))
            ordered.add(lintedResult(controlCmd, StrategyResult.KIND_CONTROL))
        }
        return Plan(ordered, duplicates, skipped)
    }

    // ------------------------------------------------------------------
    // Прогон
    // ------------------------------------------------------------------

    private fun startTesting() {
        sites = loadSites()
        cmds = loadCmds()

        if (sites.isEmpty()) {
            Toast.makeText(this, R.string.test_settings_domain_empty, Toast.LENGTH_LONG).show()
            return
        }
        if (cmds.isEmpty()) {
            Toast.makeText(this, "Список стратегий пуст", Toast.LENGTH_LONG).show()
            return
        }
        if (nodeJob?.isActive == true) {
            Toast.makeText(this, "Дождитесь окончания определения узла YouTube", Toast.LENGTH_LONG).show()
            return
        }
        if (!ProxyLock.tryAcquire(LOCK_OWNER)) {
            Toast.makeText(this, "Прокси занят: ${ProxyLock.holder()}. Дождитесь окончания", Toast.LENGTH_LONG).show()
            return
        }

        val baselineEnabled = prefs.getBoolean("byedpi_proxytest_baseline", false)
        val shuffle = prefs.getBoolean("byedpi_proxytest_shuffle", true)
        // Проверка из истории: только выбранные стратегии (база без обхода остаётся — она нужна
        // для классов хостов и вердиктов), без контрольных проб и финальной перепроверки
        val controls = !historyMode && prefs.getBoolean("byedpi_proxytest_controls", true)
        val controlCmd = prefs.getStringNotNull("byedpi_proxytest_control_cmd", DEFAULT_CONTROL_CMD).trim()
        val finalTop = if (historyMode) 0 else prefs.getIntStringNotNull("byedpi_proxytest_final_top", 5).coerceIn(0, 20)
        val skipBroken = prefs.getBoolean("byedpi_proxytest_skip_broken", false)

        val delaySec = prefs.getIntStringNotNull("byedpi_proxytest_delay", 2)
        val requestsCount = prefs.getIntStringNotNull("byedpi_proxytest_requests", 3).coerceAtLeast(1)
        val requestTimeout = prefs.getLongStringNotNull("byedpi_proxytest_timeout", 6).coerceAtLeast(1)
        val requestLimit = prefs.getIntStringNotNull("byedpi_proxytest_limit", 8).coerceAtLeast(1)
        val sniValue = prefs.getStringNotNull("byedpi_proxytest_sni", "google.com")

        testJob = lifecycleScope.launch(Dispatchers.IO) {
            isTesting = true
            savedCmd = prefs.getCmdArgs()
            prefs.edit(commit = true) {
                putString(KEY_SAVED_CMD, savedCmd)
                putBoolean(KEY_SAVED_CMD_ENABLE, prefs.getCmdEnable())
                putBoolean(KEY_HAS_SAVED, true)
                // Тестируем именно командную строку, даже если в настройках выбран UI-режим
                putBoolean("byedpi_enable_cmd_settings", true)
            }

            val seed = System.currentTimeMillis()
            val plan = buildPlan(cmds, shuffle, seed, controls, controlCmd, skipBroken)
            runCounter = 0
            hostInfos = emptyMap()
            baselineCanaryRate = 0.0

            meta = TestMeta(
                warnings = emptyList(),
                settings = linkedMapOf(
                    "requests" to requestsCount,
                    "timeout_s" to requestTimeout,
                    "concurrency" to requestLimit,
                    "delay_s" to delaySec,
                    "sni" to sniValue,
                    "baseline" to baselineEnabled,
                    "shuffle" to shuffle,
                    "shuffle_seed" to seed,
                    "controls" to controls,
                    "control_cmd" to controlCmd,
                    "final_top" to finalTop,
                    "skip_broken" to skipBroken,
                    "strategies_total" to cmds.size,
                    "strategies_planned" to plan.items.size,
                    "sites_total" to sites.size,
                    "user_commands" to prefs.getBoolean("byedpi_proxytest_usercommands", false),
                    "domain_lists" to DomainListUtils.getLists(this@TestActivity).filter { it.isActive }.map { it.name }
                ),
                duplicates = plan.duplicates,
                skipped = plan.skipped,
                startedAt = System.currentTimeMillis()
            )

            withContext(Dispatchers.Main) {
                strategies.clear()
                strategies.addAll(plan.items)

                disclaimerTextView.visibility = View.GONE

                window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                startStopButton.text = getString(R.string.test_stop)
                progressTextView.text = ""

                strategyAdapter.setTestingState(true)
                strategyAdapter.updateStrategies(strategies, sortByPercentage = false)
            }

            if (isProxyRunning()) {
                ServiceManager.stop(this@TestActivity)
                waitForProxyStatus(AppStatus.Halted)
            }
            // После остановки VPN-сервиса сеть перестраивается — выждать (иначе «direct 0/5»)
            delay(1500)

            // Окружение фиксируем на старте: к моменту «Поделиться» VPN уже снова поднят
            meta.environment = try {
                TestReportUtils.environment(this@TestActivity)
            } catch (_: Exception) {
                null
            }
            // logcat пишем в файл весь прогон (кольцевой буфер хранит только последние минуты)
            TestReportUtils.LogcatRecorder.start(this@TestActivity)
            Log.i(RUN_TAG, "=== test start: ${cmds.size} strategies, ${sites.size} sites, seed=$seed")

            // ---------- 1. DNS: отсев несуществующих хостов ----------
            setProgress("Базовая проверка: DNS ${sites.size} хостов…")
            val infos = classifyDns(sites)
            val dead = infos.values.filter { it.hostClass == HostInfo.CLASS_DEAD }
            if (dead.size == infos.size) {
                setProgress("Ни один хост не разрешается через DNS — проверьте подключение к сети")
                meta.hosts = infos.values.toList()
                stopTesting()
                return@launch
            }
            val testSites = sites.filter { infos[it]?.hostClass != HostInfo.CLASS_DEAD }
            hostInfos = infos

            // ---------- 2. Базовый прогон без обхода ----------
            if (baselineEnabled && isActive) {
                val baseline = StrategyResult(command = BASELINE_CMD, kind = StrategyResult.KIND_BASELINE)
                withContext(Dispatchers.Main) {
                    strategies.add(0, baseline)
                    strategyAdapter.updateStrategies(strategies, sortByPercentage = false)
                }
                setProgress("Базовая проверка без обхода (${testSites.size} хостов, мёртвых ${dead.size})…")

                val ok = runStrategy(
                    baseline, testSites, requestsCount.coerceAtLeast(2),
                    requestTimeout, requestLimit, delaySec, null
                )
                if (!ok) return@launch

                withContext(Dispatchers.Main) {
                    for (sr in baseline.siteResults) {
                        val info = infos[sr.site] ?: continue
                        info.baselineSuccess = sr.successCount
                        info.baselineTotal = sr.totalCount
                        val failErrors = sr.attempts.orEmpty().filter { !it.ok }.mapNotNull { it.error }
                        info.hostClass = when {
                            sr.successCount > 0 -> HostInfo.CLASS_CANARY
                            // сервер ответил, но ответ не принят (сертификат/редиректы) — это не DPI
                            failErrors.isNotEmpty() && failErrors.all { it in SiteCheckUtils.NON_DPI_ERRORS } ->
                                HostInfo.CLASS_UNREACHABLE
                            else -> HostInfo.CLASS_BLOCKED
                        }
                    }
                    hostInfos = infos
                    computeStats(baseline)
                    baselineCanaryRate = if (baseline.canaryTotal > 0) {
                        baseline.canarySuccess.toDouble() / baseline.canaryTotal
                    } else 0.0
                    strategyAdapter.updateStrategies(strategies, sortByPercentage = true)
                }
            }
            meta.hosts = infos.values.toList()
            meta.baselineCanaryRate = baselineCanaryRate

            val canaries = infos.values.filter { it.hostClass == HostInfo.CLASS_CANARY }
            // Прогрев — на «живучую» канарейку: gosuslugi.ru роняют почти все стратегии
            // (в тесте 1.8.0 прогрев «не прошёл» у 45 из 56 стратегий только из-за этого)
            val warmupHost = WARMUP_PREFERRED.firstOrNull { p -> canaries.any { DnsUtils.hostOf(it.host) == p } }
                ?: canaries.firstOrNull { DnsUtils.hostOf(it.host) !in WARMUP_AVOID }?.let { DnsUtils.hostOf(it.host) }
            val warmupUrl = warmupHost?.let { "https://$it" }

            // ---------- 3. Основной прогон ----------
            val planned = plan.items
            for ((i, strategy) in planned.withIndex()) {
                if (!isActive) break
                setProgress(getString(R.string.test_process, i + 1, planned.size) + stageSuffix(strategy))
                if (!runStrategy(strategy, testSites, requestsCount, requestTimeout, requestLimit, delaySec, warmupUrl)) {
                    return@launch
                }
            }

            // ---------- 4. Финал: перепроверка лучших ----------
            if (finalTop > 0 && isActive) {
                val top = withContext(Dispatchers.Main) {
                    strategies.filter {
                        it.kindOrDefault == StrategyResult.KIND_STRATEGY && it.isCompleted &&
                            (it.verdict == StrategyResult.VERDICT_TOP || it.verdict == StrategyResult.VERDICT_OK)
                    }.sortedWith(StrategyScoring.comparator).take(finalTop)
                }
                val finals = top.map { lintedResult(it.command, StrategyResult.KIND_FINAL) }
                if (finals.isNotEmpty()) {
                    withContext(Dispatchers.Main) {
                        strategies.addAll(finals)
                        strategyAdapter.updateStrategies(strategies, sortByPercentage = true)
                    }
                }
                for ((i, f) in finals.withIndex()) {
                    if (!isActive) break
                    setProgress("Финал: перепроверка лучших ${i + 1}/${finals.size}")
                    if (!runStrategy(f, testSites, requestsCount, requestTimeout, requestLimit, delaySec, warmupUrl)) {
                        return@launch
                    }
                }
            }

            stopTesting()
        }
    }

    private fun stageSuffix(s: StrategyResult): String = when (s.kindOrDefault) {
        StrategyResult.KIND_CONTROL -> " · контроль"
        else -> ""
    }

    /** DNS-классификация хостов: NXDOMAIN = dead (исключается из проверки и знаменателя). */
    private suspend fun classifyDns(list: List<String>): MutableMap<String, HostInfo> = coroutineScope {
        val resolved = list.map { site ->
            async { site to DnsUtils.resolve(DnsUtils.hostOf(site), 5000) }
        }.awaitAll()

        val result = LinkedHashMap<String, HostInfo>()
        for ((site, r) in resolved) {
            result[site] = HostInfo(
                host = site,
                hostClass = if (r.isNxDomain) HostInfo.CLASS_DEAD else HostInfo.CLASS_BLOCKED,
                ips = r.ips.take(4),
                dnsMs = r.ms,
                dnsError = r.error
            )
        }
        result
    }

    /**
     * Один запуск стратегии: старт прокси -> прогрев -> проверка хостов -> статистика -> стоп.
     * false — прогон прерван (ошибка прокси), тест уже останавливается.
     */
    private suspend fun runStrategy(
        strategy: StrategyResult,
        testSites: List<String>,
        requestsCount: Int,
        requestTimeout: Long,
        requestLimit: Int,
        delaySec: Int,
        warmupUrl: String?
    ): Boolean {
        // Штраф ТСПУ уже действует — ждём его снятия, иначе стратегия получит «Host unreachable»
        awaitPenalty("перед «${strategy.command}»")
        if (isProxyRunning()) {
            ServiceManager.stop(this@TestActivity)
            waitForProxyStatus(AppStatus.Halted)
        }
        applyTestCmd(strategy.command)
        if (!cmdApplied(strategy.command)) {
            failIntegrity("не удалось записать стратегию в настройки перед прогоном: ${strategy.command}")
            return false
        }
        ServiceManager.start(this@TestActivity, Mode.Proxy)

        if (!waitForProxyStatus(AppStatus.Running)) {
            stopTesting()
            return false
        }

        delay(delaySec * 500L)

        strategy.runOrder = ++runCounter
        for (attempt in 0..1) {
            if (attempt > 0) {
                // Перепроверка после штрафа: результаты первой попытки недействительны
                withContext(Dispatchers.Main) {
                    strategy.currentProgress = 0
                    strategy.successCount = 0
                    strategy.siteResults.clear()
                    strategyAdapter.notifyStrategyChanged(strategy)
                }
            }
            strategy.startedAt = System.currentTimeMillis()
            Log.i(RUN_TAG, "=== run #${strategy.runOrder} [${strategy.kindOrDefault}] ${strategy.command}" + if (attempt > 0) " (повтор после штрафа)" else "")
            strategy.warmupOk = if (warmupUrl != null) siteChecker.warmUp(warmupUrl, 3) else siteChecker.warmUp()
            strategy.totalRequests = testSites.size * requestsCount

            withContext(Dispatchers.Main) {
                strategyAdapter.notifyStrategyChanged(strategy)
            }

            val start = System.currentTimeMillis()
            val details = siteChecker.checkSitesDetailed(
                sites = testSites,
                requestsCount = requestsCount,
                requestTimeout = requestTimeout,
                concurrentRequests = requestLimit,
                onSiteChecked = { d ->
                    val sr = SiteResult(
                        site = d.site,
                        successCount = d.successCount,
                        totalCount = d.totalCount,
                        hostClass = hostInfos[d.site]?.hostClass,
                        avgTtfbMs = d.avgTtfbMs,
                        avgTotalMs = d.avgTotalMs,
                        medianMs = d.medianMs,
                        errors = d.errors.ifEmpty { null },
                        lastHttpCode = d.lastHttpCode,
                        attempts = d.attempts
                    )
                    lifecycleScope.launch(Dispatchers.Main) {
                        strategy.currentProgress += d.totalCount
                        strategy.successCount += d.successCount
                        strategy.siteResults.add(sr)

                        strategyAdapter.notifyStrategyChanged(strategy)
                    }
                }
            )
            strategy.durationMs = System.currentTimeMillis() - start

            // Много «Host unreachable» = возможно, штраф ТСПУ начался посреди прогона:
            // ждём снятия и перепроверяем стратегию один раз
            val share = PenaltyGuard.unreachShare(details.map { it.errors }, details.sumOf { it.totalCount })
            if (attempt == 0 && share >= 0.25 &&
                awaitPenalty("во время «${strategy.command}» (unreach ${(share * 100).roundToInt()}%)")
            ) {
                continue
            }
            break
        }

        // Настройки могли подменить посреди прогона (в 1.8.1 — определение узла YouTube):
        // тогда прокси работал не с этой стратегией, а результат недействителен
        if (!cmdApplied(strategy.command)) {
            failIntegrity(
                "во время прогона «${strategy.command}» настройки изменились " +
                    "(cmd_enabled=${prefs.getCmdEnable()}, cmd='${prefs.getCmdArgs()}')"
            )
            return false
        }

        withContext(Dispatchers.Main) {
            computeStats(strategy)
            strategy.isCompleted = true
            Log.i(
                RUN_TAG,
                "=== done #${strategy.runOrder}: ${strategy.verdict} blocked=${strategy.blockedSuccess}/${strategy.blockedTotal} " +
                    "canary=${strategy.canarySuccess}/${strategy.canaryTotal} ${strategy.durationMs}ms"
            )
            strategyAdapter.updateStrategies(strategies, sortByPercentage = true)
            saveResults(strategies)
        }

        if (isProxyRunning()) ServiceManager.stop(this@TestActivity)

        if (!waitForProxyStatus(AppStatus.Halted)) {
            stopTesting()
            return false
        }

        delay(delaySec * 500L)
        return true
    }

    /**
     * Проверка «штрафа ТСПУ» (Google не отвечает на TCP SYN). Если штраф есть — ждём снятия
     * с обратным отсчётом в статусе. true — штраф был (результаты во время него недействительны).
     */
    private suspend fun awaitPenalty(context: String): Boolean {
        val first = PenaltyGuard.probe()
        if (first.state != PenaltyGuard.State.BANNED) return false
        val t0 = System.currentTimeMillis()
        val clock = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US)
        Log.w(RUN_TAG, "=== penalty detected $context: ${first.summary}")
        val lifted = PenaltyGuard.waitUntilLifted { elapsed, r ->
            setProgress(
                "⏸ Штраф ТСПУ: Google не отвечает на TCP (${r.summary}).\n" +
                    "Обычно снимается через ~${PenaltyGuard.TYPICAL_MINUTES} мин, прошло ${PenaltyGuard.minutes(elapsed)} мин. " +
                    "Тест продолжится сам — не открывайте YouTube"
            )
        }
        val waited = System.currentTimeMillis() - t0
        val note = "${clock.format(java.util.Date(t0))} $context: " +
            (if (lifted) "штраф снят через ${PenaltyGuard.minutes(waited)} мин" else "не снят за ${PenaltyGuard.minutes(waited)} мин")
        Log.w(RUN_TAG, "=== penalty end: $note")
        withContext(Dispatchers.Main) {
            meta.penalties = meta.penalties + note
            if (!lifted && meta.warnings.none { it.startsWith("⛔") }) {
                meta.warnings = meta.warnings + (
                    "⛔ Google недоступен по IP дольше 20 мин: это не DPI, стратегии не помогут. " +
                        "Возможны белые списки мобильного оператора — проверьте на Wi-Fi"
                    )
            }
        }
        return true
    }

    /** Пересчёт показателей стратегии по классам хостов. Вызывать на главном потоке. */
    private fun computeStats(s: StrategyResult) {
        var bS = 0
        var bT = 0
        var bH = 0
        var bHok = 0
        var cS = 0
        var cT = 0
        var cH = 0
        var cHok = 0
        val errs = LinkedHashMap<String, Int>()
        var ttfbSum = 0L
        var ttfbN = 0

        for (sr in s.siteResults) {
            val cls = hostInfos[sr.site]?.hostClass ?: sr.hostClass
            sr.hostClass = cls
            when (cls) {
                HostInfo.CLASS_DEAD, HostInfo.CLASS_UNREACHABLE -> Unit
                HostInfo.CLASS_CANARY -> {
                    cS += sr.successCount
                    cT += sr.totalCount
                    cH++
                    if (sr.successCount > 0) cHok++
                }
                else -> {
                    bS += sr.successCount
                    bT += sr.totalCount
                    bH++
                    if (sr.successCount > 0) bHok++
                }
            }
            sr.errors?.forEach { (k, v) -> errs[k] = (errs[k] ?: 0) + v }
            sr.attempts?.forEach {
                if (it.ok) {
                    ttfbSum += it.ttfbMs
                    ttfbN++
                }
            }
        }

        s.blockedSuccess = bS
        s.blockedTotal = bT
        s.blockedHosts = bH
        s.blockedHostsOk = bHok
        s.canarySuccess = cS
        s.canaryTotal = cT
        s.canaryHosts = cH
        s.canaryHostsOk = cHok
        s.errorSummary = if (errs.isEmpty()) null else errs
        s.avgTtfbMs = if (ttfbN > 0) ttfbSum / ttfbN else 0
        // Медиана по хостам от медиан их успешных попыток (как в ByeByeDPI 1.8.3); для результатов
        // старых версий (без medianMs у хостов) — медиана по попыткам
        val perSite = s.siteResults.map { sr ->
            if (sr.medianMs > 0) sr.medianMs
            else StrategyScoring.median(sr.attempts.orEmpty().filter { it.ok }.map { it.totalMs }) ?: 0L
        }.filter { it > 0 }
        s.medianMs = StrategyScoring.median(perSite) ?: 0L
        val (lo, hi) = TestReportUtils.wilson(bS, bT)
        s.ciLow = (lo * 100).roundToInt()
        s.ciHigh = (hi * 100).roundToInt()
        s.verdict = if (s.kindOrDefault == StrategyResult.KIND_BASELINE) {
            StrategyResult.VERDICT_BASE
        } else {
            StrategyScoring.verdict(bS, bT, cS, cT, baselineCanaryRate)
        }
    }

    /**
     * Без базового прогона классы хостов неизвестны: определяем их по итогам как анализатор —
     * канарейка = открылась в ≥60% завершённых стратегий. Вызывать на главном потоке.
     */
    private fun posthocClassify() {
        val runs = strategies.filter { it.isCompleted && it.kindOrDefault != StrategyResult.KIND_BASELINE }
        if (runs.size < 3) return
        val seen = HashMap<String, Int>()
        val ok = HashMap<String, Int>()
        for (r in runs) for (sr in r.siteResults) {
            seen[sr.site] = (seen[sr.site] ?: 0) + 1
            if (sr.successCount > 0) ok[sr.site] = (ok[sr.site] ?: 0) + 1
        }
        val infos = LinkedHashMap(hostInfos)
        for ((site, n) in seen) {
            val share = (ok[site] ?: 0).toDouble() / n
            val info = infos[site] ?: HostInfo(site, HostInfo.CLASS_BLOCKED).also { infos[site] = it }
            if (info.hostClass == HostInfo.CLASS_DEAD) continue
            info.hostClass = when {
                (ok[site] ?: 0) == 0 -> HostInfo.CLASS_BLOCKED
                share >= 0.6 -> HostInfo.CLASS_CANARY
                else -> HostInfo.CLASS_BLOCKED
            }
        }
        hostInfos = infos
        meta.hosts = infos.values.toList()
        strategies.filter { it.isCompleted }.forEach { computeStats(it) }
    }

    /**
     * Заблокированные хосты, которые не открыла НИ ОДНА стратегия, не различают стратегии,
     * но занижают все проценты (в тесте 1.8.0: sberbank.ru — УЦ Минцифры, ozon.ru — цикл редиректов).
     * Переводим их в «недоступные» и пересчитываем. Вызывать на главном потоке.
     */
    private fun refineUnreachable() {
        val runs = strategies.filter { it.isCompleted && it.kindOrDefault != StrategyResult.KIND_BASELINE }
        if (runs.size < 5) return
        val infos = hostInfos

        fun errorsOf(h: String): Map<String, Int> {
            val errs = HashMap<String, Int>()
            runs.forEach { r ->
                r.siteResults.firstOrNull { it.site == h }?.errors?.forEach { (k, v) -> errs[k] = (errs[k] ?: 0) + v }
            }
            return errs
        }

        val blocked = infos.values.filter { it.hostClass == HostInfo.CLASS_BLOCKED }.map { it.host }
        val never = blocked.filter { h ->
            runs.all { r -> r.siteResults.firstOrNull { it.site == h }?.successCount == 0 }
        }
        // «Недоступен» (вне знаменателя) — только если сервер ОТВЕЧАЕТ, но ответ не принят
        // (сертификат, петля редиректов). Таймауты/RST — это DPI или сломанный прогон, а не
        // «недоступность»: в 1.8.1 так «спрятали» youtube.com, youtubei и 12 узлов googlevideo.
        val nonDpi = never.filter { h ->
            val errs = errorsOf(h)
            val total = errs.values.sum()
            total > 0 && errs.filterKeys { it in SiteCheckUtils.NON_DPI_ERRORS }.values.sum() * 2 > total
        }
        val alreadyUnreachable = infos.values.filter { it.hostClass == HostInfo.CLASS_UNREACHABLE }.map { it.host }
        val all = alreadyUnreachable + never
        if (all.isEmpty()) return
        meta.unreachable = all.map { h ->
            val top = errorsOf(h).entries.sortedByDescending { it.value }.take(2).joinToString(",") { "${it.key}:${it.value}" }
            val tag = if (h in alreadyUnreachable || h in nonDpi) " [не DPI]" else ""
            if (top.isEmpty()) "$h$tag" else "$h ($top)$tag"
        }
        if (blocked.size >= 3 && never.size * 4 >= blocked.size * 3) {
            meta.warnings = meta.warnings + (
                "⚠️ Ни одна стратегия не открыла ${never.size} из ${blocked.size} заблокированных хостов. " +
                    "Так бывает, если прокси работал не с тестируемыми стратегиями, сеть деградировала " +
                    "или список стратегий не подходит. Сверьте logcat (строки ProxyArgs) и повторите тест"
                )
        }
        if (nonDpi.isEmpty()) return
        nonDpi.forEach { infos[it]?.hostClass = HostInfo.CLASS_UNREACHABLE }
        meta.hosts = infos.values.toList()
        strategies.filter { it.isCompleted }.forEach { computeStats(it) }
    }

    /** Контроль дрейфа по контрольным пробам. Вызывать на главном потоке. */
    private fun computeDrift(): String? {
        val ctrl = strategies.filter { it.kindOrDefault == StrategyResult.KIND_CONTROL && it.isCompleted }
        if (ctrl.size < 2) return null
        val rates = ctrl.sortedBy { it.runOrder }.map {
            if (it.blockedTotal > 0) it.blockedRate else it.successPercentage / 100.0
        }
        val min = (rates.minOrNull() ?: 0.0) * 100
        val max = (rates.maxOrNull() ?: 0.0) * 100
        val series = rates.joinToString(" → ") { "${(it * 100).roundToInt()}%" }
        return if (max - min > 20.0) {
            "⚠️ Дрейф сети: контроль ($series) — результаты прогона ненадёжны, повторите тест"
        } else {
            "Контроль стабилен ($series)"
        }
    }

    private fun buildSummary(): String {
        val done = strategies.filter { it.isCompleted && it.kindOrDefault != StrategyResult.KIND_BASELINE }
        val byVerdict = done.groupingBy { it.verdict ?: "?" }.eachCount()
        val infos = hostInfos.values
        return buildString {
            append(getString(R.string.test_complete))
            if (byVerdict.isNotEmpty()) {
                append("\nTOP ${byVerdict[StrategyResult.VERDICT_TOP] ?: 0} · OK ${byVerdict[StrategyResult.VERDICT_OK] ?: 0} · ")
                append("без эффекта ${byVerdict[StrategyResult.VERDICT_NO_EFFECT] ?: 0} · вредных ${byVerdict[StrategyResult.VERDICT_HARMFUL] ?: 0}")
            }
            if (infos.isNotEmpty()) {
                append("\nХосты: заблок. ${infos.count { it.hostClass == HostInfo.CLASS_BLOCKED }}, ")
                append("канарейки ${infos.count { it.hostClass == HostInfo.CLASS_CANARY }}, ")
                append("мёртвые ${infos.count { it.hostClass == HostInfo.CLASS_DEAD }}")
                val un = infos.count { it.hostClass == HostInfo.CLASS_UNREACHABLE }
                if (un > 0) append(", недоступные $un")
            }
            if (meta.duplicates.isNotEmpty()) append("\nДубликатов пропущено: ${meta.duplicates.size}")
            if (meta.skipped.isNotEmpty()) append("\nПропущено по линтеру: ${meta.skipped.size}")
            meta.drift?.let { append("\n").append(it) }
            meta.warnings.forEach { append("\n").append(it) }
            if (meta.penalties.isNotEmpty()) {
                append("\n⏸ Штрафы ТСПУ (Google не отвечал, стратегии перепроверены): ").append(meta.penalties.joinToString("; "))
            }
            if (meta.unreachable.isNotEmpty()) {
                append("\nНе открылись ни разу: ").append(meta.unreachable.joinToString("; "))
            }
        }
    }

    private fun restoreSavedSettings() {
        if (!prefs.getBoolean(KEY_HAS_SAVED, false)) return
        prefs.edit(commit = true) {
            putString("byedpi_cmd_args", prefs.getStringNotNull(KEY_SAVED_CMD, savedCmd))
            putBoolean("byedpi_enable_cmd_settings", prefs.getBoolean(KEY_SAVED_CMD_ENABLE, true))
            putBoolean(KEY_HAS_SAVED, false)
        }
    }

    private fun stopTesting() {
        if (!isTesting) {
            return
        }

        lifecycleScope.launch(Dispatchers.IO) {
            isTesting = false
            restoreSavedSettings()
            ProxyLock.release(LOCK_OWNER)
            Log.i(RUN_TAG, "=== test stop")

            testJob?.cancel()
            testJob = null

            if (isProxyRunning()) {
                ServiceManager.stop(this@TestActivity)
            }

            withContext(Dispatchers.Main) {
                if (meta.hosts.none { it.hostClass == HostInfo.CLASS_CANARY } &&
                    strategies.none { it.kindOrDefault == StrategyResult.KIND_BASELINE && it.isCompleted }
                ) {
                    posthocClassify()
                }
                refineUnreachable()
                meta.drift = computeDrift()
                meta.finishedAt = System.currentTimeMillis()
                meta.summary = buildSummary()

                window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                startStopButton.text = getString(R.string.test_start)
                progressTextView.text = meta.summary

                strategyAdapter.setTestingState(false)
                strategyAdapter.updateStrategies(strategies, sortByPercentage = true)

                saveResults(strategies)
                saveMeta(meta)
            }
            // дать logcat дописать последние строки и остановить запись
            delay(500)
            TestReportUtils.LogcatRecorder.stop()
        }
    }

    private fun addToHistory(command: String) {
        lifecycleScope.launch(Dispatchers.IO) {
            updateCmdArgs(command)
            prefs.edit(commit = true) { putBoolean("byedpi_enable_cmd_settings", true) }
            cmdHistoryUtils.addCommand(command)

            val mode = prefs.mode()
            if (mode == Mode.VPN && VpnService.prepare(this@TestActivity) != null) return@launch

            val toastText = if (appStatus.first == AppStatus.Running) {
                ServiceManager.restart(this@TestActivity, mode)
                R.string.service_restart
            } else {
                R.string.cmd_history_applied
            }

            withContext(Dispatchers.Main) {
                Toast.makeText(this@TestActivity, toastText, Toast.LENGTH_SHORT).show()
            }
        }
    }

    // ------------------------------------------------------------------
    // Сохранение
    // ------------------------------------------------------------------

    private fun saveResults(results: List<StrategyResult>) {
        try {
            val file = File(filesDir, resultsFile)
            val json = gson.toJson(results)
            file.writeText(json)
        } catch (_: Exception) {
        }
    }

    private fun loadResults(): List<StrategyResult> {
        val file = File(filesDir, resultsFile)
        return if (file.exists()) {
            try {
                val json = file.readText()
                val type = object : TypeToken<List<StrategyResult>>() {}.type
                gson.fromJson<List<StrategyResult>>(json, type) ?: emptyList()
            } catch (e: Exception) {
                emptyList()
            }
        } else {
            emptyList()
        }
    }

    private fun saveMeta(m: TestMeta) {
        try {
            File(filesDir, metaFile).writeText(gson.toJson(m))
        } catch (_: Exception) {
        }
    }

    private fun loadMeta(): TestMeta? {
        val file = File(filesDir, metaFile)
        if (!file.exists()) return null
        return try {
            val m = gson.fromJson(file.readText(), TestMeta::class.java) ?: return null
            // Gson может оставить null в не-null полях старого/битого файла
            if (m.hosts == null) m.hosts = emptyList()
            if (m.settings == null) m.settings = emptyMap()
            if (m.duplicates == null) m.duplicates = emptyList()
            if (m.skipped == null) m.skipped = emptyList()
            if (m.unreachable == null) m.unreachable = emptyList()
            if (m.warnings == null) m.warnings = emptyList()
            m
        } catch (_: Exception) {
            null
        }
    }

    private fun loadSites(): List<String> {
        DomainListUtils.syncLists(this)
        return DomainListUtils.getActiveDomains(this)
    }

    private fun parseCommandList(content: String): List<String> {
        val sniValue = prefs.getStringNotNull("byedpi_proxytest_sni", "google.com")
        return content.replace("{sni}", "\"${sniValue}\"")
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
    }

    private fun loadCmds(): List<String> {
        requestedCommands?.let { return it }
        val userCommands = prefs.getBoolean("byedpi_proxytest_usercommands", false)

        return if (userCommands) {
            parseCommandList(prefs.getStringNotNull("byedpi_proxytest_commands", ""))
        } else {
            parseCommandList(assets.open("proxytest_strategies.list").bufferedReader().readText())
        }
    }

    // ------------------------------------------------------------------
    // Логи и отчёты
    // ------------------------------------------------------------------

    private fun sortedCompleted(): List<StrategyResult> =
        strategies.filter { it.isCompleted }.sortedWith(StrategyScoring.comparator)

    /**
     * Текстовый лог. Строки «host - k/n» и «X/Y» в прежнем формате (их разбирает
     * scripts/analyze_proxytest_log.py), всё дополнительное — в строках, начинающихся с «#».
     */
    private fun buildTextLog(env: Map<String, Any?>?): String {
        val sb = StringBuilder()
        val completed = sortedCompleted()
        val infos = hostInfos.values

        sb.appendLine("# HiAgainYTie — отчёт «Подбор стратегий» (формат v2)")
        if (env != null) sb.append(TestReportUtils.environmentText(env))
        if (meta.startedAt > 0) sb.appendLine("# started: ${TestReportUtils.iso(meta.startedAt)}")
        if (meta.finishedAt > 0) sb.appendLine("# finished: ${TestReportUtils.iso(meta.finishedAt)}")
        if (meta.settings.isNotEmpty()) {
            // после загрузки из JSON числа становятся Double (3.0, 1.79E12) — печатаем целыми
            fun fmt(v: Any?): String = if (v is Double && v % 1.0 == 0.0) v.toLong().toString() else v.toString()
            sb.appendLine("# settings: " + meta.settings.entries.joinToString(", ") { "${it.key}=${fmt(it.value)}" })
        }
        if (infos.isNotEmpty()) {
            for (cls in listOf(HostInfo.CLASS_DEAD, HostInfo.CLASS_CANARY, HostInfo.CLASS_BLOCKED, HostInfo.CLASS_UNREACHABLE)) {
                val hs = infos.filter { it.hostClass == cls }
                sb.appendLine("# hosts $cls (${hs.size}): " + hs.joinToString(", ") { it.host })
            }
            infos.filter { it.hostClass == HostInfo.CLASS_DEAD || it.dnsError != null }.forEach {
                sb.appendLine("#   dns ${it.host}: ${it.dnsError ?: "ok"}")
            }
        }
        if (meta.duplicates.isNotEmpty()) sb.appendLine("# duplicates skipped: " + meta.duplicates.joinToString(" | "))
        if (meta.skipped.isNotEmpty()) sb.appendLine("# lint skipped: " + meta.skipped.joinToString(" | "))
        meta.drift?.let { sb.appendLine("# drift: $it") }
        if (meta.penalties.isNotEmpty()) sb.appendLine("# penalties: ${meta.penalties.joinToString("; ")}")
        meta.warnings.forEach { sb.appendLine("# warning: $it") }
        if (meta.unreachable.isNotEmpty()) sb.appendLine("# never opened: " + meta.unreachable.joinToString("; "))
        sb.appendLine("-------------")

        completed.forEach { strategy ->
            sb.appendLine(strategy.command)
            val info = buildList {
                add("kind=${strategy.kindOrDefault}")
                strategy.verdict?.let { add("verdict=$it") }
                if (strategy.blockedTotal > 0) {
                    add("blocked=${strategy.blockedSuccess}/${strategy.blockedTotal} hosts=${strategy.blockedHostsOk}/${strategy.blockedHosts} ci=${strategy.ciLow}-${strategy.ciHigh}%")
                }
                if (strategy.canaryTotal > 0) {
                    add("canary=${strategy.canarySuccess}/${strategy.canaryTotal} hosts=${strategy.canaryHostsOk}/${strategy.canaryHosts}")
                }
                if (strategy.avgTtfbMs > 0) add("ttfb=${strategy.avgTtfbMs}ms")
                if (strategy.medianMs > 0) add("median=${strategy.medianMs}ms")
                if (strategy.runOrder > 0) add("order=${strategy.runOrder}")
                if (strategy.durationMs > 0) add("duration=${strategy.durationMs}ms")
                strategy.warmupOk?.let { add("warmup=${if (it) "ok" else "fail"}") }
                strategy.errorSummary?.let { e ->
                    if (e.isNotEmpty()) add("errors=" + e.entries.joinToString(",") { "${it.key}:${it.value}" })
                }
            }
            sb.appendLine("# " + info.joinToString(" "))
            strategy.lintWarnings?.forEach { sb.appendLine("# lint: $it") }
            sb.appendLine()

            strategy.siteResults.forEach { site ->
                sb.appendLine("${site.site} - ${site.successCount}/${site.totalCount}")
                val extra = buildList {
                    site.hostClass?.let { add(it) }
                    if (site.avgTtfbMs > 0) add("ttfb=${site.avgTtfbMs}ms")
                    if (site.medianMs > 0) add("median=${site.medianMs}ms")
                    if (site.lastHttpCode > 0) add("http=${site.lastHttpCode}")
                    site.errors?.let { e ->
                        if (e.isNotEmpty()) add(e.entries.joinToString(",") { "${it.key}:${it.value}" })
                    }
                }
                if (extra.isNotEmpty()) sb.appendLine("#   ${site.site}: ${extra.joinToString(" ")}")
            }

            sb.appendLine("\n${strategy.successCount}/${strategy.totalRequests}")
            sb.appendLine("-------------")
        }
        return sb.toString()
    }

    private fun buildJsonReport(env: Map<String, Any?>): String {
        val report = linkedMapOf<String, Any?>(
            "format" to "hiagainytie-proxytest-v2",
            "environment" to env,
            "settings" to meta.settings,
            "started" to if (meta.startedAt > 0) TestReportUtils.iso(meta.startedAt) else null,
            "finished" to if (meta.finishedAt > 0) TestReportUtils.iso(meta.finishedAt) else null,
            "baseline_canary_rate" to baselineCanaryRate,
            "drift" to meta.drift,
            "penalties" to meta.penalties,
            "never_opened" to meta.unreachable,
            "warnings" to meta.warnings,
            "environment_at_share" to try {
                TestReportUtils.environment(this)
            } catch (_: Exception) {
                null
            },
            "duplicates_skipped" to meta.duplicates,
            "lint_skipped" to meta.skipped,
            "hosts" to hostInfos.values.toList(),
            "strategies" to sortedCompleted().map { it.copy(isExpanded = false) }
        )
        return GsonBuilder().setPrettyPrinting().create().toJson(report)
    }

    private fun copyLog() {
        val completeStrategies = strategies.filter { it.isCompleted }

        if (completeStrategies.isEmpty()) {
            Toast.makeText(this, "Нет завершённых проверок", Toast.LENGTH_SHORT).show()
            return
        }

        lifecycleScope.launch(Dispatchers.Default) {
            val text = try {
                buildTextLog(meta.environment ?: TestReportUtils.environment(this@TestActivity))
            } catch (_: Exception) {
                buildTextLog(null)
            }
            withContext(Dispatchers.Main) {
                val clipboard = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
                val clip = android.content.ClipData.newPlainText("proxy_test_log", text)
                clipboard.setPrimaryClip(clip)
                Toast.makeText(this@TestActivity, R.string.toast_copied, Toast.LENGTH_SHORT).show()
            }
        }
    }

    /** JSON (все попытки) + текстовый лог + logcat (теги proxy/SiteChecker) через «Поделиться». */
    private fun shareReport() {
        if (strategies.none { it.isCompleted }) {
            Toast.makeText(this, "Нет завершённых проверок", Toast.LENGTH_SHORT).show()
            return
        }
        Toast.makeText(this, "Готовлю отчёт…", Toast.LENGTH_SHORT).show()
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val env = meta.environment ?: TestReportUtils.environment(this@TestActivity)
                val stamp = TestReportUtils.fileStamp()
                val logcat = if (isTesting) {
                    TestReportUtils.collectLogcat()
                } else {
                    TestReportUtils.LogcatRecorder.read(this@TestActivity) ?: TestReportUtils.collectLogcat()
                }
                val files = TestReportUtils.writeReportFiles(
                    this@TestActivity,
                    listOf(
                        "proxytest_$stamp.json" to buildJsonReport(env),
                        "proxytest_$stamp.txt" to buildTextLog(env),
                        "logcat_$stamp.txt" to logcat
                    )
                )
                withContext(Dispatchers.Main) {
                    TestReportUtils.shareFiles(this@TestActivity, files, "HiAgainYTie: отчёт подбора стратегий $stamp")
                }
            } catch (e: Exception) {
                withContext(Dispatchers.Main) {
                    Toast.makeText(this@TestActivity, "Ошибка экспорта: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun showLintReport() {
        val list = try {
            loadCmds()
        } catch (_: Exception) {
            emptyList()
        }
        val text = StrategyLinter.formatReport(StrategyLinter.lintList(list))
        AlertDialog.Builder(this)
            .setTitle("Проверка списка стратегий")
            .setMessage(text)
            .setPositiveButton(android.R.string.ok, null)
            .setNeutralButton(R.string.cmd_history_copy) { _, _ ->
                ClipboardUtils.copy(this, text, "lint")
            }
            .show()
    }

    private fun showLoadNextListDialog() {
        val content = try {
            assets.open(NEXT_LIST_ASSET).bufferedReader().readText()
        } catch (_: Exception) {
            ""
        }
        if (content.isBlank()) return
        val count = content.lines().count { it.isNotBlank() && !it.trim().startsWith("#") }

        AlertDialog.Builder(this)
            .setTitle("Набор для следующего теста")
            .setMessage(
                "Загрузить $count стратегий в «Свой список стратегий»? Что проверяем: число частей нарезки " +
                    "при -d1, роль -d1, OOB только для googlevideo (-H) и -A с -T3.\n\n" +
                    "Рекомендуемые настройки: 3 запроса на хост, таймаут 6 с, 8 параллельных запросов, " +
                    "пауза 2 с, без базового прогона (он вызывает штраф ТСПУ), перемешивание, контроль, финал топ-5.\n\n" +
                    "После загрузки откроется поиск ВАШЕГО узла YouTube — добавьте его в проверку: " +
                    "в прошлом тесте один узел Билайна (sn-8ph2xajvh) открывался только с OOB."
            )
            .setPositiveButton("Загрузить + настройки") { _, _ ->
                prefs.edit(commit = true) {
                    putBoolean("byedpi_proxytest_usercommands", true)
                    putString("byedpi_proxytest_commands", content.trim())
                    putString("byedpi_proxytest_requests", "3")
                    putString("byedpi_proxytest_timeout", "6")
                    putString("byedpi_proxytest_limit", "8")
                    putString("byedpi_proxytest_delay", "2")
                    putBoolean("byedpi_proxytest_baseline", false)
                    putBoolean("byedpi_proxytest_shuffle", true)
                    putBoolean("byedpi_proxytest_controls", true)
                    putString("byedpi_proxytest_final_top", "5")
                }
                Toast.makeText(this, "Набор загружен ($count стратегий)", Toast.LENGTH_SHORT).show()
                findYoutubeNode()
            }
            .setNeutralButton("Только список") { _, _ ->
                prefs.edit(commit = true) {
                    putBoolean("byedpi_proxytest_usercommands", true)
                    putString("byedpi_proxytest_commands", content.trim())
                }
                Toast.makeText(this, "Список загружен ($count стратегий)", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun findYoutubeNode() {
        if (nodeJob?.isActive == true) return
        progressTextView.text = "Определяю узел YouTube (redirector report_mapping)…"
        nodeJob = lifecycleScope.launch {
            val info = YoutubeNodeUtils.detect(this@TestActivity)
            progressTextView.text = if (info.isOk) "Узел YouTube: ${info.nodes.joinToString(", ")}"
            else "Узел YouTube не определён"
            val text = info.describe()
            val builder = AlertDialog.Builder(this@TestActivity)
                .setTitle("Мой узел YouTube")
                .setMessage(text)
                .setNegativeButton(android.R.string.cancel, null)
                .setNeutralButton(R.string.cmd_history_copy) { _, _ ->
                    ClipboardUtils.copy(this@TestActivity, text, "youtube_node")
                }
            if (info.isOk) {
                builder.setPositiveButton("Добавить в проверку") { _, _ ->
                    val ok = YoutubeNodeUtils.addToTestLists(this@TestActivity, info)
                    Toast.makeText(
                        this@TestActivity,
                        if (ok) "Список «${YoutubeNodeUtils.LIST_NAME}» включён в проверку" else "Нет хостов для добавления",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
            builder.show()
        }
    }

    companion object {
        private const val EXTRA_COMMANDS = "test_commands"
        private const val EXTRA_TITLE = "test_title"

        /** Окно теста для стратегий из истории командной строки (ByeByeDPI 1.8.3). */
        fun historyIntent(context: Context, commands: List<String>, title: Int): Intent =
            Intent(context, TestActivity::class.java)
                .putStringArrayListExtra(EXTRA_COMMANDS, ArrayList(commands))
                .putExtra(EXTRA_TITLE, title)

        /** -a1 = только UDP-фейки (QUIC); TCP идёт без десинхронизации, т.е. «без обхода» */
        const val BASELINE_CMD = "-a1"
        const val DEFAULT_CONTROL_CMD = "-o1 -r-5+se -a1"
        const val NEXT_LIST_ASSET = "proxytest_next.list"
        private const val META_FILE = "proxy_test_meta.json"
        private const val KEY_SAVED_CMD = "proxytest_saved_cmd"
        private const val LOCK_OWNER = "Подбор стратегий"
        private const val KEY_SAVED_CMD_ENABLE = "proxytest_saved_cmd_enable"
        private const val KEY_HAS_SAVED = "proxytest_has_saved"
        private const val KEY_DEFAULTS_V2 = "proxytest_defaults_v2"
        private const val KEY_DEFAULTS_V3 = "proxytest_defaults_v3"
        private const val RUN_TAG = "TestRun"
        private val WARMUP_PREFERRED = listOf("ya.ru", "vk.com", "googleapis.com", "mail.ru")
        private val WARMUP_AVOID = setOf("gosuslugi.ru", "rutube.ru", "sberbank.ru")
    }
}
