package io.github.romanvht.byedpi.utility

import android.content.Context
import android.util.Log
import io.github.romanvht.byedpi.data.AppStatus
import io.github.romanvht.byedpi.data.Mode
import io.github.romanvht.byedpi.services.ServiceManager
import io.github.romanvht.byedpi.services.appStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/**
 * Определение «своего» узла YouTube (googlevideo) через redirector report_mapping.
 * YouTube назначает узел по IP клиента; именно его и нужно тестировать в первую очередь.
 */
object YoutubeNodeUtils {
    private const val TAG = "YoutubeNode"
    const val MAPPING_URL = "https://redirector.googlevideo.com/report_mapping?di=no"
    const val LIST_ID = "my_youtube_node"
    const val LIST_NAME = "Мой узел YouTube"
    const val LOCK_OWNER = "определение узла YouTube"

    /**
     * Стратегии, стабильно открывавшие YouTube в тестах 2026-12-20/21 (Билайн). Каждая неудача,
     * где DPI видит SNI googlevideo, приближает «штраф ТСПУ», поэтому кандидатов немного.
     */
    private val FALLBACK_STRATEGIES = listOf(
        "-d1 -s1:12:3+s -a1",
        "-d1 -s1+s -s3+s -s6+s -s9+s -s12+s -s15+s -s20+s -s30+s -a1",
        "-o3 -a1"
    )

    data class NodeInfo(
        val raw: String?,
        val nodes: List<String>,
        val hosts: List<String>,
        val via: String,
        val error: String?
    ) {
        val isOk: Boolean get() = nodes.isNotEmpty()

        fun describe(): String = buildString {
            appendLine("Источник: $MAPPING_URL (через: $via)")
            if (raw != null) {
                appendLine("Ответ redirector:")
                raw.lines().filter { it.isNotBlank() }.take(6).forEach { appendLine("  $it") }
            }
            if (error != null) appendLine("Ошибка: $error")
            if (nodes.isNotEmpty()) {
                appendLine("Узел(ы): " + nodes.joinToString(", ") { n ->
                    val sn = GooglevideoNodeCodec.encode(n)
                    if (sn != null && sn != n) "$n (= $sn)" else n
                })
            }
            if (hosts.isNotEmpty()) {
                appendLine("Хосты узла (резолвятся):")
                hosts.forEach { appendLine("  $it") }
            } else if (nodes.isNotEmpty()) {
                appendLine("Хосты rrN---<узел>.googlevideo.com не резолвятся через DNS — в тест будет добавлен rr1")
            }
        }
    }

    private val ARROW_RE = Regex("=>\\s*([a-z0-9][a-z0-9-]+)")
    private val SN_RE = Regex("\\b(sn-[a-z0-9-]+)")

    fun parseNodes(raw: String): List<String> {
        val nodes = LinkedHashSet<String>()
        ARROW_RE.findAll(raw).forEach { nodes.add(it.groupValues[1]) }
        if (nodes.isEmpty()) SN_RE.findAll(raw).forEach { nodes.add(it.groupValues[1]) }
        return nodes.toList()
    }

    private fun fetch(proxy: Proxy?, timeoutMs: Int): Pair<String?, String?> {
        var conn: HttpURLConnection? = null
        return try {
            val url = URL(MAPPING_URL)
            conn = (if (proxy != null) url.openConnection(proxy) else url.openConnection()) as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android) HiAgainYTie")
            val code = conn.responseCode
            val text = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText().take(4000) }
            if (code in 200..299 && !text.isNullOrBlank()) text to null
            else text to "HTTP $code"
        } catch (e: Exception) {
            null to "${e.javaClass.simpleName}: ${e.message}"
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    /** Запросить report_mapping через [proxy] (null — напрямую) и разобрать узел. */
    suspend fun fetchInfo(proxy: Proxy?, via: String, timeoutMs: Int = 7000): NodeInfo = withContext(Dispatchers.IO) {
        val (raw, err) = fetch(proxy, timeoutMs)
        if (raw != null && err == null) {
            val nodes = parseNodes(raw)
            NodeInfo(raw, nodes, resolveNodeHosts(nodes), via, if (nodes.isEmpty()) "узел не найден в ответе" else null)
        } else {
            NodeInfo(raw, emptyList(), emptyList(), via, err ?: "пустой ответ")
        }
    }

    /** Хосты rr1…rr4---<узел>.googlevideo.com, которые реально резолвятся. */
    suspend fun resolveNodeHosts(nodes: List<String>): List<String> = coroutineScope {
        // report_mapping отдаёт имя вида vimpelcom-kgd2 — переводим в sn-8ph2xajvh-3bql
        val candidates = nodes.mapNotNull { GooglevideoNodeCodec.encode(it) }.distinct()
            .flatMap { node -> (1..4).map { "rr$it---$node.googlevideo.com" } }
        candidates.map { host ->
            async { if (DnsUtils.resolve(host, 4000).isOk) host else null }
        }.awaitAll().filterNotNull()
    }

    private suspend fun waitFor(status: AppStatus, timeoutMs: Long = 4000): Boolean {
        val start = System.currentTimeMillis()
        while (System.currentTimeMillis() - start < timeoutMs) {
            if (appStatus.first == status) return true
            delay(100)
        }
        return false
    }

    /**
     * Узнать свой узел. Порядок: через уже запущенный сервис (прокси-порт byedpi слушает и
     * в режиме VPN) -> проверка штрафа ТСПУ -> временно запустить прокси с текущей стратегией.
     */
    suspend fun detect(context: Context): NodeInfo = withContext(Dispatchers.IO) {
        val prefs = context.getPreferences()
        val (ip, portStr) = prefs.getProxyIpAndPort()
        val port = portStr.toIntOrNull() ?: 1080
        val socks = Proxy(Proxy.Type.SOCKS, InetSocketAddress(ip, port))
        val errors = mutableListOf<String>()

        suspend fun finish(raw: String?, via: String): NodeInfo {
            val nodes = parseNodes(raw ?: "")
            val hosts = resolveNodeHosts(nodes)
            Log.i(TAG, "Mapping via $via: nodes=$nodes hosts=$hosts")
            return NodeInfo(raw, nodes, hosts, via, if (nodes.isEmpty()) "узел не найден в ответе" else null)
        }

        if (appStatus.first == AppStatus.Running) {
            val (raw, err) = fetch(socks, 7000)
            if (raw != null && err == null) return@withContext finish(raw, "запущенный сервис ByeDPI")
            errors.add("через сервис: $err")
        }

        // Прямой запрос к redirector (SNI googlevideo без обхода) убран: DPI его видит, и ТСПУ
        // «штрафует» — Google перестаёт отвечать на TCP ~15 мин (тест 2026-12-21).
        // Если штраф уже действует — узел не определить, и пробовать стратегии бесполезно.
        val penalty = PenaltyGuard.probe()
        if (penalty.state == PenaltyGuard.State.BANNED) {
            errors.add(
                "штраф ТСПУ: Google не отвечает на TCP (${penalty.summary}). Это не DPI — стратегии " +
                    "не помогут. Обычно снимается через ~${PenaltyGuard.TYPICAL_MINUTES} мин; не открывайте YouTube и повторите позже"
            )
            return@withContext NodeInfo(null, emptyList(), emptyList(), "—", errors.joinToString("; "))
        }

        if (appStatus.first != AppStatus.Running && !ProxyLock.tryAcquire(LOCK_OWNER)) {
            errors.add("прокси занят: ${ProxyLock.holder()}")
        } else if (appStatus.first != AppStatus.Running) {
            // Текущая стратегия может не открывать redirector (тест 1.8.0: таймаут) — пробуем
            // её, а затем проверенные стратегии; настройки восстанавливаем в finally.
            val savedArgs = prefs.getString("byedpi_cmd_args", null)
            // По умолчанию командный режим ВКЛЮЧЁН (getCmdEnable); в 1.8.1 здесь было false —
            // при отсутствии ключа узел-поиск выключал командную строку
            val hadEnable = prefs.contains("byedpi_enable_cmd_settings")
            val savedEnable = prefs.getCmdEnable()
            val candidates = listOf<String?>(null) + FALLBACK_STRATEGIES
            try {
                for (cmd in candidates) {
                    if (cmd != null) {
                        prefs.edit()
                            .putString("byedpi_cmd_args", cmd)
                            .putBoolean("byedpi_enable_cmd_settings", true)
                            .commit()
                    }
                    val label = if (cmd == null) "текущая стратегия" else cmd
                    ServiceManager.start(context, Mode.Proxy)
                    if (waitFor(AppStatus.Running)) {
                        delay(500)
                        val (raw, err) = fetch(socks, 7000)
                        ServiceManager.stop(context)
                        waitFor(AppStatus.Halted)
                        if (raw != null && err == null) return@withContext finish(raw, "прокси: $label")
                        errors.add("прокси ($label): $err")
                    } else {
                        errors.add("не удалось запустить прокси ($label)")
                        break
                    }
                }
            } finally {
                if (appStatus.first == AppStatus.Running) {
                    ServiceManager.stop(context)
                    waitFor(AppStatus.Halted)
                }
                prefs.edit()
                    .putString("byedpi_cmd_args", savedArgs)
                    .also { e ->
                        if (hadEnable) e.putBoolean("byedpi_enable_cmd_settings", savedEnable)
                        else e.remove("byedpi_enable_cmd_settings")
                    }
                    .commit()
                ProxyLock.release(LOCK_OWNER)
            }
        }

        NodeInfo(null, emptyList(), emptyList(), "—", errors.joinToString("; "))
    }

    /** Добавить/обновить активный список «Мой узел YouTube» для «Подбора стратегий». */
    fun addToTestLists(context: Context, info: NodeInfo): Boolean {
        val hosts = info.hosts.ifEmpty {
            info.nodes.mapNotNull { GooglevideoNodeCodec.host(it) }
        }
        if (hosts.isEmpty()) return false
        val domains = (hosts + "redirector.googlevideo.com").distinct()
        DomainListUtils.upsertActiveList(context, LIST_ID, LIST_NAME, domains)
        return true
    }
}
