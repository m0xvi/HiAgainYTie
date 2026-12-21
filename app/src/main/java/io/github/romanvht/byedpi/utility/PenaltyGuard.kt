package io.github.romanvht.byedpi.utility

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * «Штраф ТСПУ» (тест 2026-12-21, Билайн): после того как DPI увидел SNI YouTube
 * (прямой запрос, слабая стратегия, QUIC), через ~20–120 с у абонента перестают отвечать
 * на TCP SYN ВСЕ адреса Google, включая кэши GGC у операторов, примерно на 15 минут.
 * Любая стратегия в это время даёт «SOCKS: Host unreachable», а результаты теста — мусор.
 *
 * Проверка — голый TCP connect к :443 без TLS (SNI не отправляется, поэтому
 * сама проверка штраф не продлевает) к адресам Google и к контролю (ya.ru, vk.com).
 */
object PenaltyGuard {
    private const val TAG = "PenaltyGuard"

    enum class State { OK, BANNED, NO_NETWORK }

    data class Result(
        val state: State,
        val googleOk: Int,
        val googleTotal: Int,
        val controlOk: Int,
        val controlTotal: Int
    ) {
        val summary: String
            get() = "Google TCP $googleOk/$googleTotal, контроль $controlOk/$controlTotal"
    }

    val GOOGLE_HOSTS = listOf("www.youtube.com", "i.ytimg.com", "redirector.googlevideo.com", "www.google.com")
    val CONTROL_HOSTS = listOf("ya.ru", "vk.com")

    /** Обычная длительность штрафа по наблюдениям (13:37:30 → 13:52:36). */
    const val TYPICAL_MINUTES = 15

    private fun resolve4(host: String): InetAddress? = try {
        InetAddress.getAllByName(host).firstOrNull { it is Inet4Address }
    } catch (_: Exception) {
        null
    }

    private fun tcpConnect(addr: InetAddress, timeoutMs: Int): Boolean = try {
        Socket().use { s ->
            s.connect(InetSocketAddress(addr, 443), timeoutMs)
            true
        }
    } catch (_: Exception) {
        false
    }

    /** Один замер. [extraGoogle] — например, хосты своего узла googlevideo. */
    suspend fun probe(
        extraGoogle: List<String> = emptyList(),
        timeoutMs: Int = 3000
    ): Result = withContext(Dispatchers.IO) {
        coroutineScope {
            val g = (GOOGLE_HOSTS + extraGoogle).distinct().map { h ->
                async { resolve4(h)?.let { tcpConnect(it, timeoutMs) } }
            }
            val c = CONTROL_HOSTS.map { h ->
                async { resolve4(h)?.let { tcpConnect(it, timeoutMs) } }
            }
            val gr = g.awaitAll().filterNotNull()
            val cr = c.awaitAll().filterNotNull()
            val gOk = gr.count { it }
            val cOk = cr.count { it }
            val state = when {
                // Google не резолвится (DNS-подмена) — это не IP-штраф, не блокируем тест
                gr.isEmpty() -> State.OK
                gOk > 0 -> State.OK
                cOk > 0 -> State.BANNED
                else -> State.NO_NETWORK
            }
            Result(state, gOk, gr.size, cOk, cr.size).also { Log.i(TAG, "${it.state}: ${it.summary}") }
        }
    }

    /**
     * Ждать снятия штрафа. [onTick] вызывается после каждого замера (прошло мс, результат).
     * true — штрафа нет (снят), false — не дождались за [maxMs].
     */
    suspend fun waitUntilLifted(
        extraGoogle: List<String> = emptyList(),
        maxMs: Long = 20L * 60 * 1000,
        pollMs: Long = 20_000,
        onTick: suspend (elapsedMs: Long, r: Result) -> Unit
    ): Boolean {
        val start = System.currentTimeMillis()
        while (true) {
            val r = probe(extraGoogle)
            val elapsed = System.currentTimeMillis() - start
            if (r.state == State.OK) return true
            onTick(elapsed, r)
            if (elapsed >= maxMs) return false
            delay(pollMs)
        }
    }

    /** Доля ошибок «хост недоступен» (TCP SYN без ответа) среди всех запросов прогона. */
    fun unreachShare(errors: List<Map<String, Int>>, totalRequests: Int): Double {
        if (totalRequests <= 0) return 0.0
        val n = errors.sumOf { it["unreach"] ?: 0 }
        return n.toDouble() / totalRequests
    }

    fun minutes(ms: Long): String = String.format(java.util.Locale.US, "%.1f", ms / 60000.0)
}
