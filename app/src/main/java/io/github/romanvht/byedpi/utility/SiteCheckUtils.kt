package io.github.romanvht.byedpi.utility

import android.util.Log
import io.github.romanvht.byedpi.data.AttemptResult
import io.github.romanvht.byedpi.data.StrategyScoring
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.EOFException
import java.io.IOException
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URL
import java.net.UnknownHostException
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.SSLHandshakeException

class SiteCheckUtils(
    private val proxyIp: String,
    private val proxyPort: Int
) {

    /** Подробный результат проверки одного хоста. */
    data class SiteCheckDetail(
        val site: String,
        val successCount: Int,
        val totalCount: Int,
        val attempts: List<AttemptResult>
    ) {
        val avgTtfbMs: Long
            get() {
                val ok = attempts.filter { it.ok }
                return if (ok.isEmpty()) 0L else ok.sumOf { it.ttfbMs } / ok.size
            }

        val avgTotalMs: Long
            get() = if (attempts.isEmpty()) 0L else attempts.sumOf { it.totalMs } / attempts.size

        /** Медиана полного времени успешных попыток (ByeByeDPI 1.8.3), 0 — успешных нет. */
        val medianMs: Long
            get() = StrategyScoring.median(attempts.filter { it.ok }.map { it.totalMs }) ?: 0L

        val errors: Map<String, Int>
            get() = attempts.filter { !it.ok && it.error != null }
                .groupingBy { it.error!! }
                .eachCount()

        val lastHttpCode: Int
            get() = attempts.lastOrNull { it.httpCode > 0 }?.httpCode ?: 0
    }

    suspend fun checkSitesAsync(
        sites: List<String>,
        requestsCount: Int,
        requestTimeout: Long,
        concurrentRequests: Int = 20,
        fullLog: Boolean,
        onSiteChecked: ((String, Int, Int) -> Unit)? = null
    ): List<Pair<String, Int>> {
        val details = checkSitesDetailed(
            sites = sites,
            requestsCount = requestsCount,
            requestTimeout = requestTimeout,
            concurrentRequests = concurrentRequests,
            onSiteChecked = { d: SiteCheckDetail ->
                if (fullLog) onSiteChecked?.invoke(d.site, d.successCount, d.totalCount)
            }
        )
        return details.map { it.site to it.successCount }
    }

    suspend fun checkSitesDetailed(
        sites: List<String>,
        requestsCount: Int,
        requestTimeout: Long,
        concurrentRequests: Int = 20,
        onSiteChecked: ((SiteCheckDetail) -> Unit)? = null
    ): List<SiteCheckDetail> {
        val semaphore = Semaphore(concurrentRequests.coerceAtLeast(1))
        return withContext(Dispatchers.IO) {
            // Свой TLS-контекст на каждую проверку (ByeByeDPI 1.8.3): кэш TLS-сессий не переносится
            // между стратегиями, и каждая стратегия проходит полное рукопожатие с ClientHello/SNI
            val ssl = newSslFactory()
            sites.map { site ->
                async {
                    semaphore.withPermit {
                        val detail = checkSiteAccess(site, requestsCount, requestTimeout, ssl)
                        coroutineContext.ensureActive()
                        onSiteChecked?.invoke(detail)
                        detail
                    }
                }
            }.awaitAll()
        }
    }

    /**
     * Прогревочный запрос через прокси (не учитывается в результатах): убеждаемся, что
     * SOCKS-сервер уже принимает соединения (gstatic не блокируется; лучше передать «канарейку»).
     */
    suspend fun warmUp(
        url: String = "https://www.gstatic.com/generate_204",
        timeoutSec: Long = 3
    ): Boolean = withContext(Dispatchers.IO) {
        val a = attemptOnce(URL(url), proxy(), (timeoutSec * 1000).toInt(), 1, newSslFactory())
        Log.i(TAG, "Warm-up $url: ok=${a.ok} err=${a.error} ${a.totalMs}ms")
        a.ok
    }

    private fun proxy(): Proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress(proxyIp, proxyPort))

    private fun newSslFactory(): SSLSocketFactory? = try {
        SSLContext.getInstance("TLS").apply { init(null, null, null) }.socketFactory
    } catch (e: Exception) {
        Log.w(TAG, "SSLContext init failed, using default: ${e.message}")
        null
    }

    private suspend fun checkSiteAccess(
        site: String,
        requestsCount: Int,
        timeout: Long,
        ssl: SSLSocketFactory?
    ): SiteCheckDetail = withContext(Dispatchers.IO) {
        val formattedUrl = if (site.startsWith("http://") || site.startsWith("https://")) site
        else "https://$site"

        val url = try {
            URL(formattedUrl)
        } catch (_: Exception) {
            Log.e(TAG, "Invalid URL: $formattedUrl")
            return@withContext SiteCheckDetail(
                site, 0, requestsCount,
                listOf(AttemptResult(attempt = 1, ok = false, error = "bad-url", ts = System.currentTimeMillis()))
            )
        }

        val proxy = proxy()
        val attempts = mutableListOf<AttemptResult>()

        repeat(requestsCount) { attempt ->
            coroutineContext.ensureActive()
            Log.i(TAG, "Attempt ${attempt + 1}/$requestsCount for $site")
            attempts.add(attemptOnce(url, proxy, (timeout * 1000).toInt(), attempt + 1, ssl))
        }

        SiteCheckDetail(site, attempts.count { it.ok }, requestsCount, attempts)
    }

    private fun attemptOnce(url: URL, proxy: Proxy, timeoutMs: Int, attempt: Int, ssl: SSLSocketFactory?): AttemptResult {
        val ts = System.currentTimeMillis()
        val start = System.nanoTime()
        fun elapsed(): Long = (System.nanoTime() - start) / 1_000_000L

        var connection: HttpURLConnection? = null
        var headersReceived = false
        var responseCode = 0
        var ttfb = 0L
        var declaredLength = -1L
        var actualLength = 0L

        try {
            connection = url.openConnection(proxy) as HttpURLConnection
            if (ssl != null && connection is HttpsURLConnection) connection.sslSocketFactory = ssl
            connection.connectTimeout = timeoutMs
            connection.readTimeout = timeoutMs
            // Редиректы не следуем: любой HTTP-ответ = сервер достигнут через DPI.
            // (ozon.ru и др. уходят в цикл редиректов с антибот-cookie — 1.8.0 считал это ошибкой)
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("Connection", "close")

            responseCode = connection.responseCode
            ttfb = elapsed()
            headersReceived = true

            declaredLength = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.N) {
                connection.contentLengthLong
            } else {
                connection.contentLength.toLong()
            }

            var readError: Exception? = null
            try {
                val inputStream = if (responseCode < 400) connection.inputStream else connection.errorStream
                if (inputStream != null) {
                    val buffer = ByteArray(8192)
                    var bytesRead: Int

                    val limit = if (declaredLength > 0) declaredLength else 1024L * 1024

                    while (actualLength < limit) {
                        val remaining = limit - actualLength
                        val toRead = if (remaining > buffer.size) buffer.size else remaining.toInt()
                        bytesRead = inputStream.read(buffer, 0, toRead)
                        if (bytesRead == -1) break
                        actualLength += bytesRead
                    }
                }
            } catch (e: IOException) {
                readError = e
            }

            val total = elapsed()
            return if (declaredLength <= 0L || actualLength >= declaredLength) {
                Log.i(TAG, "Response for $url: $responseCode, Declared: $declaredLength, Actual: $actualLength, ttfb=${ttfb}ms")
                AttemptResult(
                    attempt = attempt, ok = true, error = null,
                    message = readError?.let { "body: ${it.javaClass.simpleName}: ${it.message}".take(160) },
                    httpCode = responseCode, ttfbMs = ttfb, totalMs = total,
                    bytes = actualLength, declared = declaredLength, ts = ts
                )
            } else {
                Log.w(TAG, "Block detected for $url, Declared: $declaredLength, Actual: $actualLength")
                AttemptResult(
                    attempt = attempt, ok = false,
                    error = if (readError != null) classifyError(readError, true) else "partial",
                    message = (readError?.let { "${it.javaClass.simpleName}: ${it.message}" }
                        ?: "обрыв тела: $actualLength из $declaredLength байт").take(160),
                    httpCode = responseCode, ttfbMs = ttfb, totalMs = total,
                    bytes = actualLength, declared = declaredLength, ts = ts
                )
            }
        } catch (e: Exception) {
            val cls = classifyError(e, headersReceived)
            Log.e(TAG, "Error accessing $url: [$cls] ${e.javaClass.simpleName}: ${e.message}")
            return AttemptResult(
                attempt = attempt, ok = false, error = cls,
                message = "${e.javaClass.simpleName}: ${e.message}".take(160),
                httpCode = responseCode, ttfbMs = ttfb, totalMs = elapsed(),
                bytes = actualLength, declared = declaredLength, ts = ts
            )
        } finally {
            try {
                connection?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    companion object {
        private const val TAG = "SiteChecker"

        /**
         * Класс ошибки: позволяет отличить «хоста нет» (dns), «DPI молча дропнул» (timeout),
         * «соединение сброшено» (rst), «сломан TLS» (tls*), «оборвали поток» (stall/partial/eof).
         */
        fun classifyError(e: Throwable, afterHeaders: Boolean): String {
            val msg = (e.message ?: "").lowercase()
            return when {
                e is UnknownHostException -> "dns"
                isCertError(e) -> "tls-cert"
                e is java.net.ProtocolException && msg.contains("follow-up") -> "redirect-loop"
                e is SocketTimeoutException || msg.contains("timed out") || msg.contains("timeout") ->
                    if (afterHeaders) "stall" else "timeout"
                msg.contains("reset") -> "rst"
                msg.contains("refused") -> "refused"
                msg.contains("unreachable") -> "unreach"
                msg.contains("socks") || msg.contains("general failure") -> "socks"
                msg.contains("broken pipe") -> "pipe"
                e is EOFException || msg.contains("end of stream") || msg.contains("closed by peer") ||
                    msg.contains("connection closed") -> "eof"
                e is SSLHandshakeException -> "tls-handshake"
                e is SSLException -> "tls"
                e is ConnectException -> "connect"
                e is SocketException -> "socket"
                else -> "other"
            }
        }

        /** Ошибка проверки сертификата: TLS дошёл до сервера, но цепочке не доверяем (напр., УЦ Минцифры). */
        private fun isCertError(e: Throwable): Boolean {
            var t: Throwable? = e
            var depth = 0
            while (t != null && depth < 6) {
                if (t is java.security.cert.CertificateException) return true
                if (t is javax.net.ssl.SSLPeerUnverifiedException) return true
                val m = (t.message ?: "").lowercase()
                if (m.contains("trust anchor") || m.contains("certpathvalidator") ||
                    m.contains("not verified") || m.contains("certificate")
                ) return true
                t = t.cause
                depth++
            }
            return false
        }

        /**
         * Ошибки, которые не связаны с DPI (сервер ответил, но клиент не принял ответ).
         * Хост, у которого база падает только так, не считается «заблокированным».
         */
        val NON_DPI_ERRORS = setOf("tls-cert", "redirect-loop", "bad-url")

        /** Человекочитаемое описание класса ошибки. */
        fun describeError(cls: String): String = when (cls) {
            "dns" -> "DNS: имя не разрешается"
            "timeout" -> "таймаут до ответа (тихий дроп DPI)"
            "stall" -> "таймаут посреди тела (обрыв/удушение)"
            "rst" -> "сброс соединения (RST)"
            "refused" -> "соединение отклонено"
            "unreach" -> "хост/сеть недоступны"
            "socks" -> "ошибка SOCKS (byedpi не смог подключиться)"
            "pipe" -> "broken pipe"
            "eof" -> "соединение закрыто сервером"
            "tls-handshake" -> "ошибка TLS-рукопожатия"
            "tls-cert" -> "сертификат не доверен (сервер ответил; напр. российский УЦ) — не DPI"
            "redirect-loop" -> "цикл редиректов (антибот) — не DPI"
            "tls" -> "ошибка TLS"
            "partial" -> "неполное тело ответа"
            "connect" -> "ошибка подключения"
            "socket" -> "ошибка сокета"
            "bad-url" -> "неверный адрес"
            else -> "прочее"
        }
    }
}
