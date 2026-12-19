package io.github.romanvht.byedpi.utility

import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.telephony.TelephonyManager
import android.util.Log
import androidx.core.content.FileProvider
import io.github.romanvht.byedpi.BuildConfig
import java.io.File
import java.net.Inet6Address
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlin.math.sqrt

/**
 * Сбор метаданных прогона (устройство, сеть, оператор, настройки), экспорт отчётов
 * в файлы и отправка через «Поделиться», чтение собственного logcat (теги proxy/SiteChecker).
 */
object TestReportUtils {
    private const val TAG = "TestReport"

    fun isoNow(): String = iso(System.currentTimeMillis())

    fun iso(ts: Long): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.US).format(Date(ts))

    fun fileStamp(): String =
        SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())

    /** Метаданные окружения. Всё в try/catch: на части прошивок API ведут себя странно. */
    fun environment(context: Context): LinkedHashMap<String, Any?> {
        val env = LinkedHashMap<String, Any?>()
        val prefs = context.getPreferences()

        env["time"] = isoNow()
        env["timezone"] = TimeZone.getDefault().id
        env["app_version"] = BuildConfig.VERSION_NAME
        env["device"] = "${Build.MANUFACTURER} ${Build.MODEL}"
        env["android"] = "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"

        try {
            val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
            if (tm != null) {
                env["operator_name"] = tm.networkOperatorName
                env["operator_mccmnc"] = tm.networkOperator
                env["sim_operator"] = tm.simOperatorName
                env["roaming"] = tm.isNetworkRoaming
            }
        } catch (e: Exception) {
            env["operator_error"] = e.javaClass.simpleName
        }

        try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            if (cm != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    val net = cm.activeNetwork
                    val caps = net?.let { cm.getNetworkCapabilities(it) }
                    if (caps != null) {
                        val transports = mutableListOf<String>()
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.add("cellular")
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.add("wifi")
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.add("ethernet")
                        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) transports.add("vpn")
                        env["network"] = transports.joinToString("+").ifEmpty { "unknown" }
                        env["metered"] = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                        env["link_down_kbps"] = caps.linkDownstreamBandwidthKbps
                        env["link_up_kbps"] = caps.linkUpstreamBandwidthKbps
                    }
                    val lp = net?.let { cm.getLinkProperties(it) }
                    if (lp != null) {
                        env["interface"] = lp.interfaceName
                        env["dns_servers"] = lp.dnsServers.mapNotNull { it.hostAddress }
                        env["ipv6"] = lp.linkAddresses.any {
                            val a = it.address
                            a is Inet6Address && !a.isLinkLocalAddress && !a.isLoopbackAddress
                        }
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            env["private_dns_active"] = lp.isPrivateDnsActive
                            env["private_dns_server"] = lp.privateDnsServerName
                        }
                    }
                } else {
                    @Suppress("DEPRECATION")
                    val info = cm.activeNetworkInfo
                    @Suppress("DEPRECATION")
                    val desc = info?.let { "${it.typeName}/${it.subtypeName}" } ?: "none"
                    env["network"] = desc
                }
            }
        } catch (e: Exception) {
            env["network_error"] = "${e.javaClass.simpleName}: ${e.message}"
        }

        env["app_mode"] = prefs.getStringNotNull("byedpi_mode", "vpn")
        env["cmd_enabled"] = prefs.getCmdEnable()
        env["dns_ip"] = prefs.getStringNotNull("dns_ip", "")
        env["ipv6_enable"] = prefs.getBoolean("ipv6_enable", false)
        env["block_quic"] = prefs.getBoolean("block_quic", true)
        return env
    }

    /** Окружение в виде строк «# ключ: значение» (их игнорирует парсер анализатора). */
    fun environmentText(env: Map<String, Any?>): String = buildString {
        for ((k, v) in env) {
            val value = when (v) {
                is List<*> -> v.joinToString(", ")
                null -> "—"
                else -> v.toString()
            }
            appendLine("# $k: $value")
        }
    }

    /**
     * 95% доверительный интервал Вилсона для доли успехов.
     * Две стратегии надо считать равными, если их интервалы пересекаются.
     */
    fun wilson(success: Int, total: Int): Pair<Double, Double> {
        if (total <= 0) return 0.0 to 0.0
        val z = 1.96
        val n = total.toDouble()
        val p = success / n
        val denom = 1 + z * z / n
        val center = (p + z * z / (2 * n)) / denom
        val half = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
        return (center - half).coerceAtLeast(0.0) to (center + half).coerceAtMost(1.0)
    }

    /** Последние строки собственного logcat (приложение видит только свои логи, root не нужен). */
    fun collectLogcat(maxLines: Int = 5000): String {
        return try {
            val process = Runtime.getRuntime().exec(arrayOf("logcat", "-d", "-v", "time", "-t", maxLines.toString()))
            val text = process.inputStream.bufferedReader().use { it.readText() }
            try {
                process.waitFor()
            } catch (_: InterruptedException) {
            }
            text
        } catch (e: Exception) {
            Log.e(TAG, "logcat failed", e)
            "logcat недоступен: ${e.javaClass.simpleName}: ${e.message}"
        }
    }

    /**
     * logcat за ВЕСЬ прогон: кольцевой буфер Android хранит лишь ~1–2 минуты подробного лога byedpi
     * (в отчёте 1.8.0 был только последний прогон). Пишем поток в файл с первой секунды теста,
     * выкидывая шум (new event / pollout / sock_has_notsent / desync TCP).
     */
    object LogcatRecorder {
        private const val MAX_LINES = 200_000
        private val NOISE = listOf("new event: fd", "pollout (fd", "sock_has_notsent", "desync TCP: group")

        @Volatile
        private var process: Process? = null

        fun file(context: Context, name: String): File {
            val dir = File(context.cacheDir, "reports")
            if (!dir.exists()) dir.mkdirs()
            return File(dir, name)
        }

        @Synchronized
        fun start(context: Context, name: String = "logcat_live.txt") {
            stop()
            val out = file(context, name)
            try {
                val p = Runtime.getRuntime().exec(
                    arrayOf(
                        "logcat", "-v", "time", "-T", "1",
                        "proxy:D", "ProxyArgs:I", "SiteChecker:I", "TestRun:I", "Diagnostics:I", "YoutubeNode:I", "*:S"
                    )
                )
                process = p
                val t = Thread {
                    try {
                        out.bufferedWriter().use { w ->
                            w.write("# logcat recorder started ${iso(System.currentTimeMillis())}")
                            w.newLine()
                            var n = 0
                            p.inputStream.bufferedReader().forEachLine { line ->
                                if (n < MAX_LINES && NOISE.none { line.contains(it) }) {
                                    w.write(line)
                                    w.newLine()
                                    n++
                                    if (n % 200 == 0) w.flush()
                                }
                            }
                        }
                    } catch (_: Exception) {
                        // поток закрыт при stop()
                    }
                }
                t.isDaemon = true
                t.start()
            } catch (e: Exception) {
                Log.e(TAG, "logcat recorder failed", e)
            }
        }

        @Synchronized
        fun stop() {
            try {
                process?.destroy()
            } catch (_: Exception) {
            }
            process = null
        }

        /** Содержимое записи или null, если её нет. */
        fun read(context: Context, name: String = "logcat_live.txt"): String? {
            val f = file(context, name)
            return if (f.exists() && f.length() > 64) f.readText() else null
        }
    }

    /** Пишет файлы в cache/reports и возвращает их. */
    fun writeReportFiles(context: Context, files: List<Pair<String, String>>): List<File> {
        val dir = File(context.cacheDir, "reports")
        if (!dir.exists()) dir.mkdirs()
        // старые отчёты не копим
        dir.listFiles()?.filter { System.currentTimeMillis() - it.lastModified() > 3L * 24 * 3600 * 1000 }
            ?.forEach { it.delete() }
        return files.map { (name, content) ->
            val f = File(dir, name)
            f.writeText(content)
            f
        }
    }

    /** Открывает системный диалог «Поделиться» для нескольких файлов. */
    fun shareFiles(context: Context, files: List<File>, subject: String) {
        if (files.isEmpty()) return
        val authority = context.packageName + ".fileprovider"
        val uris = ArrayList<Uri>(files.map { FileProvider.getUriForFile(context, authority, it) })

        val intent = if (uris.size == 1) {
            Intent(Intent.ACTION_SEND).apply { putExtra(Intent.EXTRA_STREAM, uris[0]) }
        } else {
            Intent(Intent.ACTION_SEND_MULTIPLE).apply { putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris) }
        }
        intent.type = "text/plain"
        intent.putExtra(Intent.EXTRA_SUBJECT, subject)
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)

        val clip = ClipData.newRawUri(subject, uris[0])
        for (i in 1 until uris.size) clip.addItem(ClipData.Item(uris[i]))
        intent.clipData = clip

        val chooser = Intent.createChooser(intent, subject)
        chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(chooser)
    }
}
