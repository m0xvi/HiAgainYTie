package io.github.romanvht.byedpi.utility

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.Proxy
import java.net.URL
import java.net.UnknownHostException

/**
 * DNS-утилиты для диагностики:
 *  - системное разрешение имени с НАСТОЯЩИМ таймаутом (InetAddress блокирующий и не отменяется);
 *  - DoH по RFC 8484 (GET ?dns=<base64url>, формат application/dns-message) на порту 443 —
 *    так работают все провайдеры, включая Quad9 (JSON-API у него только на :5053).
 */
object DnsUtils {

    data class Resolution(
        val host: String,
        val ips: List<String>,
        val error: String?,
        val ms: Long
    ) {
        val isNxDomain: Boolean get() = error == ERR_NXDOMAIN
        val isOk: Boolean get() = error == null && ips.isNotEmpty()
    }

    data class DohResult(
        val ok: Boolean,
        val ips: List<String>,
        val rcode: Int,
        val httpCode: Int,
        val ms: Long,
        val error: String?
    )

    const val ERR_NXDOMAIN = "NXDOMAIN"
    const val ERR_TIMEOUT = "timeout"

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /** Хост из записи списка («https://host/path», «host:443», «host»). */
    fun hostOf(site: String): String =
        site.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore(':')

    suspend fun resolve(host: String, timeoutMs: Long = 5000): Resolution {
        val t0 = System.nanoTime()
        val deferred = scope.async {
            try {
                val ips = InetAddress.getAllByName(host).mapNotNull { it.hostAddress }
                Resolution(host, ips, if (ips.isEmpty()) "empty" else null, 0)
            } catch (_: UnknownHostException) {
                Resolution(host, emptyList(), ERR_NXDOMAIN, 0)
            } catch (e: Exception) {
                Resolution(host, emptyList(), e.javaClass.simpleName, 0)
            }
        }
        val r = withTimeoutOrNull(timeoutMs) { deferred.await() }
            ?: Resolution(host, emptyList(), ERR_TIMEOUT, 0)
        return r.copy(ms = (System.nanoTime() - t0) / 1_000_000L)
    }

    // ----------------------------- DoH (RFC 8484) -----------------------------

    /** DNS-запрос типа [qtype] (1 = A) с RD=1 и ID=0 (рекомендовано RFC 8484 для кэширования). */
    fun buildQuery(name: String, qtype: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        for (label in name.trimEnd('.').split('.')) {
            val b = label.toByteArray(Charsets.US_ASCII)
            out.write(b.size)
            out.write(b)
        }
        out.write(0)
        out.write(qtype shr 8)
        out.write(qtype and 0xFF)
        out.write(0)
        out.write(1)
        return out.toByteArray()
    }

    private const val B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    fun base64Url(data: ByteArray): String {
        val sb = StringBuilder()
        var i = 0
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            val b1 = if (i + 1 < data.size) data[i + 1].toInt() and 0xFF else -1
            val b2 = if (i + 2 < data.size) data[i + 2].toInt() and 0xFF else -1
            sb.append(B64URL[b0 shr 2])
            sb.append(B64URL[((b0 and 0x03) shl 4) or (if (b1 >= 0) b1 shr 4 else 0)])
            if (b1 >= 0) sb.append(B64URL[((b1 and 0x0F) shl 2) or (if (b2 >= 0) b2 shr 6 else 0)])
            if (b2 >= 0) sb.append(B64URL[b2 and 0x3F])
            i += 3
        }
        return sb.toString()
    }

    private fun u16(b: ByteArray, pos: Int): Int =
        ((b[pos].toInt() and 0xFF) shl 8) or (b[pos + 1].toInt() and 0xFF)

    private fun skipName(b: ByteArray, start: Int): Int {
        var pos = start
        while (pos < b.size) {
            val len = b[pos].toInt() and 0xFF
            when {
                len == 0 -> return pos + 1
                (len and 0xC0) == 0xC0 -> return pos + 2
                else -> pos += len + 1
            }
        }
        throw IllegalArgumentException("bad name")
    }

    /** Разбор ответа: rcode и IPv4-адреса из A-записей. */
    fun parseResponse(b: ByteArray): Pair<Int, List<String>> {
        require(b.size >= 12) { "short response" }
        val rcode = b[3].toInt() and 0x0F
        val qd = u16(b, 4)
        val an = u16(b, 6)
        var pos = 12
        repeat(qd) { pos = skipName(b, pos) + 4 }
        val ips = mutableListOf<String>()
        repeat(an) {
            pos = skipName(b, pos)
            val type = u16(b, pos)
            val rdlen = u16(b, pos + 8)
            val rd = pos + 10
            if (type == 1 && rdlen == 4 && rd + 4 <= b.size) {
                ips.add((0 until 4).joinToString(".") { (b[rd + it].toInt() and 0xFF).toString() })
            }
            pos = rd + rdlen
        }
        return rcode to ips
    }

    /** Блокирующий DoH-запрос (вызывать на IO). [endpoint] вида https://dns.google/dns-query. */
    fun dohQuery(endpoint: String, name: String, timeoutMs: Int = 4000, proxy: Proxy? = null): DohResult {
        val t0 = System.nanoTime()
        fun ms() = (System.nanoTime() - t0) / 1_000_000L
        var conn: HttpURLConnection? = null
        return try {
            val url = URL(endpoint + "?dns=" + base64Url(buildQuery(name)))
            conn = (if (proxy != null) url.openConnection(proxy) else url.openConnection()) as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.setRequestProperty("Accept", "application/dns-message")
            val code = conn.responseCode
            if (code !in 200..299) {
                return DohResult(false, emptyList(), -1, code, ms(), "HTTP $code")
            }
            val body = conn.inputStream.use { it.readBytes() }
            val (rcode, ips) = parseResponse(body)
            DohResult(rcode == 0 && ips.isNotEmpty(), ips, rcode, code, ms(), if (rcode != 0) "rcode=$rcode" else null)
        } catch (e: Exception) {
            DohResult(false, emptyList(), -1, 0, ms(), "${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try {
                conn?.disconnect()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * Обычный DNS-запрос по UDP/53 к [serverIp] — именно так используется адрес из настройки
     * «DNS» (dns_ip) в режиме VPN. Блокирующий, вызывать на IO.
     */
    fun udpQuery(serverIp: String, name: String, timeoutMs: Int = 2500): DohResult {
        val t0 = System.nanoTime()
        fun ms() = (System.nanoTime() - t0) / 1_000_000L
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            socket.soTimeout = timeoutMs
            val q = buildQuery(name)
            val addr = InetAddress.getByName(serverIp)
            socket.send(DatagramPacket(q, q.size, addr, 53))
            val buf = ByteArray(1500)
            val packet = DatagramPacket(buf, buf.size)
            socket.receive(packet)
            val (rcode, ips) = parseResponse(buf.copyOf(packet.length))
            DohResult(rcode == 0 && ips.isNotEmpty(), ips, rcode, 0, ms(), if (rcode != 0) "rcode=$rcode" else null)
        } catch (e: Exception) {
            DohResult(false, emptyList(), -1, 0, ms(), "${e.javaClass.simpleName}: ${e.message}")
        } finally {
            try {
                socket?.close()
            } catch (_: Exception) {
            }
        }
    }

    /** Признак подмены: системный DNS вернул «серый»/служебный адрес. */
    fun isBogon(ip: String): Boolean {
        val p = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (p.size != 4) return false
        return p[0] == 0 || p[0] == 10 || p[0] == 127 ||
            (p[0] == 100 && p[1] in 64..127) ||
            (p[0] == 169 && p[1] == 254) ||
            (p[0] == 172 && p[1] in 16..31) ||
            (p[0] == 192 && p[1] == 168) ||
            p[0] >= 224
    }
}
