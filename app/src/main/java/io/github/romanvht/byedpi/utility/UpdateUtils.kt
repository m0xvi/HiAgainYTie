package io.github.romanvht.byedpi.utility

import android.content.Context
import android.os.Build
import android.util.Log
import io.github.romanvht.byedpi.BuildConfig
import io.github.romanvht.byedpi.data.AppStatus
import io.github.romanvht.byedpi.services.appStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import kotlin.coroutines.coroutineContext

/**
 * Обновление приложения из GitHub-релизов (m0xvi/HiAgainYTie): проверка последней версии,
 * выбор APK под архитектуру устройства, загрузка. Установку делает [UpdateUi].
 *
 * Своё приложение исключено из VPN, поэтому запрос идёт напрямую; если напрямую не вышло,
 * а ByeDPI запущен — повторяем через его SOCKS-прокси (GitHub может открываться только с обходом).
 */
object UpdateUtils {
    private const val TAG = "Updater"
    const val REPO = "m0xvi/HiAgainYTie"
    const val RELEASES_URL = "https://github.com/$REPO/releases"
    private const val API_LATEST = "https://api.github.com/repos/$REPO/releases/latest"
    private const val UPDATES_DIR = "updates"

    data class Asset(val name: String, val url: String, val size: Long)

    data class Release(
        val tag: String,
        val name: String,
        val notes: String,
        val htmlUrl: String,
        val assets: List<Asset>
    ) {
        val version: String get() = tag.removePrefix("v").removePrefix(".")
    }

    sealed class CheckResult {
        data class Available(val release: Release, val asset: Asset?) : CheckResult()
        data class UpToDate(val release: Release) : CheckResult()
        data class Error(val message: String) : CheckResult()
    }

    /** Текущая версия без суффикса сборки: «1.8.3-Mod-debug» → «1.8.3-Mod». */
    val currentVersion: String
        get() = BuildConfig.VERSION_NAME.removeSuffix("-debug")

    fun isNewer(remote: String, current: String): Boolean = UpdateLogic.isNewer(remote, current)

    /** APK под архитектуру устройства (порядок Build.SUPPORTED_ABIS), иначе universal, иначе любой. */
    fun pickAsset(assets: List<Asset>): Asset? {
        val name = UpdateLogic.pickApk(assets.map { it.name }, supportedAbis()) ?: return null
        return assets.firstOrNull { it.name == name }
    }

    @Suppress("DEPRECATION")
    private fun supportedAbis(): List<String> =
        if (Build.VERSION.SDK_INT >= 21) Build.SUPPORTED_ABIS.toList() else listOf(Build.CPU_ABI)

    fun parseRelease(json: String): Release {
        val o = JSONObject(json)
        val arr = o.optJSONArray("assets")
        val assets = (0 until (arr?.length() ?: 0)).map { i ->
            val a = arr!!.getJSONObject(i)
            Asset(a.optString("name"), a.optString("browser_download_url"), a.optLong("size", -1))
        }
        return Release(
            tag = o.optString("tag_name"),
            name = o.optString("name"),
            notes = o.optString("body").replace("\r\n", "\n").trim(),
            htmlUrl = o.optString("html_url", RELEASES_URL),
            assets = assets
        )
    }

    /** Прокси ByeDPI, если сервис запущен (для повторной попытки). */
    private fun byeDpiProxy(context: Context): Proxy? {
        if (appStatus.first != AppStatus.Running) return null
        val (ip, port) = context.getPreferences().getProxyIpAndPort()
        val p = port.toIntOrNull() ?: return null
        return Proxy(Proxy.Type.SOCKS, InetSocketAddress(ip, p))
    }

    /** Сначала напрямую, затем через ByeDPI (если запущен). */
    private fun routes(context: Context): List<Proxy?> = listOf<Proxy?>(null) + listOfNotNull(byeDpiProxy(context))

    private fun open(url: String, proxy: Proxy?, timeoutMs: Int): HttpURLConnection {
        val u = URL(url)
        val c = (if (proxy != null) u.openConnection(proxy) else u.openConnection()) as HttpURLConnection
        c.connectTimeout = timeoutMs
        c.readTimeout = timeoutMs
        c.instanceFollowRedirects = true
        c.setRequestProperty("User-Agent", "HiAgainYTie/${BuildConfig.VERSION_NAME} (Android)")
        return c
    }

    private fun fetchText(url: String, proxy: Proxy?): String {
        val c = open(url, proxy, 10_000)
        try {
            c.setRequestProperty("Accept", "application/vnd.github+json")
            val code = c.responseCode
            if (code == 404) throw IllegalStateException("HTTP 404 — репозиторий $REPO недоступен без входа (приватный?) или в нём нет релизов")
            if (code == 403) throw IllegalStateException("HTTP 403 — превышен лимит запросов к GitHub API, попробуйте через час")
            if (code != 200) throw IllegalStateException("HTTP $code")
            return c.inputStream.bufferedReader().use { it.readText() }
        } finally {
            c.disconnect()
        }
    }

    suspend fun check(context: Context): CheckResult = withContext(Dispatchers.IO) {
        val errors = mutableListOf<String>()
        for (proxy in routes(context)) {
            try {
                val release = parseRelease(fetchText(API_LATEST, proxy))
                Log.i(TAG, "latest=${release.tag} current=$currentVersion via=${proxy ?: "direct"}")
                return@withContext if (isNewer(release.version, currentVersion)) {
                    CheckResult.Available(release, pickAsset(release.assets))
                } else {
                    CheckResult.UpToDate(release)
                }
            } catch (e: Exception) {
                val via = if (proxy == null) "напрямую" else "через ByeDPI"
                Log.w(TAG, "check $via failed: $e")
                errors.add("$via: ${e.javaClass.simpleName}: ${e.message}")
            }
        }
        CheckResult.Error(errors.joinToString("\n"))
    }

    private fun updatesDir(context: Context): File {
        // До Android 7 установщик не читает content://, поэтому кладём во внешний кэш (file://)
        val base = context.externalCacheDir ?: context.cacheDir
        return File(base, UPDATES_DIR).apply { mkdirs() }
    }

    /** Скачать APK; [onProgress] получает (скачано, всего) — всего = -1, если неизвестно. */
    suspend fun download(
        context: Context,
        asset: Asset,
        onProgress: (Long, Long) -> Unit
    ): File = withContext(Dispatchers.IO) {
        val dir = updatesDir(context)
        dir.listFiles()?.forEach { it.delete() }
        val target = File(dir, asset.name)
        val part = File(dir, asset.name + ".part")
        var lastError: Exception? = null
        for (proxy in routes(context)) {
            try {
                val c = open(asset.url, proxy, 20_000)
                try {
                    val code = c.responseCode
                    if (code != 200) throw IllegalStateException("HTTP $code")
                    val total = c.contentLength.toLong().takeIf { it > 0 } ?: asset.size
                    var done = 0L
                    c.inputStream.use { input ->
                        part.outputStream().use { out ->
                            val buf = ByteArray(64 * 1024)
                            while (true) {
                                coroutineContext.ensureActive()
                                val n = input.read(buf)
                                if (n < 0) break
                                out.write(buf, 0, n)
                                done += n
                                onProgress(done, total)
                            }
                        }
                    }
                    if (total > 0 && done < total) throw IllegalStateException("загрузка оборвалась: $done из $total байт")
                } finally {
                    c.disconnect()
                }
                if (!part.renameTo(target)) throw IllegalStateException("не удалось сохранить файл")
                return@withContext target
            } catch (e: kotlinx.coroutines.CancellationException) {
                part.delete()
                throw e
            } catch (e: Exception) {
                Log.w(TAG, "download via ${proxy ?: "direct"} failed: $e")
                lastError = e
                part.delete()
            }
        }
        throw lastError ?: IllegalStateException("загрузка не удалась")
    }
}
