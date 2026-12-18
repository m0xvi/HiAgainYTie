package io.github.romanvht.byedpi.utility

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.core.content.edit
import androidx.lifecycle.lifecycleScope
import io.github.romanvht.byedpi.R
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale

/**
 * Кнопка «Обновить»: проверка релиза на GitHub → диалог с описанием → загрузка с прогрессом →
 * системный установщик. Автопроверка при запуске — не чаще раза в сутки и только если есть
 * новая версия (без всплывающих ошибок).
 */
object UpdateUi {
    private const val KEY_AUTO = "update_auto_check"
    private const val KEY_LAST_CHECK = "update_last_check"
    private const val KEY_SKIPPED = "update_skipped_version"
    private const val AUTO_INTERVAL_MS = 24L * 60 * 60 * 1000

    private var pendingApk: File? = null

    /** Ручная проверка (кнопка): показывает и «последняя версия», и ошибки. */
    fun checkNow(activity: AppCompatActivity) {
        val progress = AlertDialog.Builder(activity)
            .setTitle(R.string.update_title)
            .setMessage(R.string.update_checking)
            .setCancelable(true)
            .create()
        val job = activity.lifecycleScope.launch {
            val result = UpdateUtils.check(activity)
            if (activity.isFinishing) return@launch
            progress.dismiss()
            activity.getPreferences().edit { putLong(KEY_LAST_CHECK, System.currentTimeMillis()) }
            when (result) {
                is UpdateUtils.CheckResult.Available -> showAvailable(activity, result)
                is UpdateUtils.CheckResult.UpToDate -> AlertDialog.Builder(activity)
                    .setTitle(R.string.update_title)
                    .setMessage(activity.getString(R.string.update_latest, UpdateUtils.currentVersion))
                    .setPositiveButton(android.R.string.ok, null)
                    .show()
                is UpdateUtils.CheckResult.Error -> AlertDialog.Builder(activity)
                    .setTitle(R.string.update_title)
                    .setMessage(activity.getString(R.string.update_error, result.message))
                    .setPositiveButton(R.string.update_open_releases) { _, _ -> openReleases(activity) }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
            }
        }
        progress.setOnCancelListener { job.cancel() }
        progress.show()
    }

    /** Тихая автопроверка при запуске (раз в сутки, если включена в настройках). */
    fun autoCheck(activity: AppCompatActivity) {
        val prefs = activity.getPreferences()
        if (!prefs.getBoolean(KEY_AUTO, true)) return
        val now = System.currentTimeMillis()
        if (now - prefs.getLong(KEY_LAST_CHECK, 0) < AUTO_INTERVAL_MS) return
        activity.lifecycleScope.launch {
            val result = UpdateUtils.check(activity)
            if (result is UpdateUtils.CheckResult.Error) return@launch
            prefs.edit { putLong(KEY_LAST_CHECK, now) }
            if (result is UpdateUtils.CheckResult.Available &&
                prefs.getString(KEY_SKIPPED, null) != result.release.version &&
                !activity.isFinishing
            ) {
                showAvailable(activity, result, allowSkip = true)
            }
        }
    }

    private fun showAvailable(
        activity: AppCompatActivity,
        result: UpdateUtils.CheckResult.Available,
        allowSkip: Boolean = false
    ) {
        val r = result.release
        val asset = result.asset
        val notes = r.notes.lines().take(25).joinToString("\n").take(2500)
        val size = asset?.size?.takeIf { it > 0 }?.let { " · " + mb(it) } ?: ""
        val message = activity.getString(R.string.update_available, r.version, UpdateUtils.currentVersion) +
            (if (asset != null) "\nAPK: ${asset.name}$size" else "") +
            (if (notes.isNotBlank()) "\n\n$notes" else "")
        val b = AlertDialog.Builder(activity)
            .setTitle(R.string.update_title)
            .setMessage(message)
            .setNegativeButton(R.string.update_later, null)
        if (asset != null) {
            b.setPositiveButton(R.string.update_install) { _, _ -> download(activity, asset) }
        } else {
            b.setPositiveButton(R.string.update_open_releases) { _, _ -> openReleases(activity, r.htmlUrl) }
        }
        if (allowSkip) {
            b.setNeutralButton(R.string.update_skip) { _, _ ->
                activity.getPreferences().edit { putString(KEY_SKIPPED, r.version) }
            }
        }
        b.show()
    }

    private fun download(activity: AppCompatActivity, asset: UpdateUtils.Asset) {
        val pad = (24 * activity.resources.displayMetrics.density).toInt()
        val bar = ProgressBar(activity, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            max = 1000
        }
        val label = TextView(activity).apply {
            text = activity.getString(R.string.update_downloading)
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(0, pad / 3, 0, 0)
        }
        val box = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
            addView(bar)
            addView(label)
        }
        var job: Job? = null
        val dialog = AlertDialog.Builder(activity)
            .setTitle(asset.name)
            .setView(box)
            .setCancelable(false)
            .setNegativeButton(android.R.string.cancel) { _, _ -> job?.cancel() }
            .show()

        var lastUi = 0L
        job = activity.lifecycleScope.launch {
            try {
                val file = UpdateUtils.download(activity, asset) onProgress@{ done, total ->
                    val now = System.currentTimeMillis()
                    if (now - lastUi < 150 && done != total) return@onProgress
                    lastUi = now
                    activity.runOnUiThread {
                        if (total > 0) {
                            bar.isIndeterminate = false
                            bar.progress = (done * 1000 / total).toInt()
                            label.text = "${mb(done)} / ${mb(total)}"
                        } else {
                            label.text = mb(done)
                        }
                    }
                }
                dialog.dismiss()
                install(activity, file)
            } catch (e: kotlinx.coroutines.CancellationException) {
                dialog.dismiss()
            } catch (e: Exception) {
                dialog.dismiss()
                AlertDialog.Builder(activity)
                    .setTitle(R.string.update_title)
                    .setMessage(activity.getString(R.string.update_error, "${e.javaClass.simpleName}: ${e.message}"))
                    .setPositiveButton(R.string.update_open_releases) { _, _ -> openReleases(activity) }
                    .setNegativeButton(android.R.string.cancel, null)
                    .show()
            }
        }
    }

    /** Открыть установщик. На Android 8+ сначала нужно разрешение «Установка неизвестных приложений». */
    fun install(activity: AppCompatActivity, file: File) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !activity.packageManager.canRequestPackageInstalls()) {
            pendingApk = file
            AlertDialog.Builder(activity)
                .setTitle(R.string.update_title)
                .setMessage(R.string.update_need_permission)
                .setPositiveButton(R.string.update_grant) { _, _ ->
                    try {
                        activity.startActivity(
                            Intent(
                                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                Uri.parse("package:${activity.packageName}")
                            )
                        )
                    } catch (_: ActivityNotFoundException) {
                        activity.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS))
                    }
                }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
            return
        }
        pendingApk = null
        val uri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            FileProvider.getUriForFile(activity, "${activity.packageName}.fileprovider", file)
        } else {
            Uri.fromFile(file)
        }
        val intent = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            activity.startActivity(intent)
        } catch (e: Exception) {
            Toast.makeText(activity, activity.getString(R.string.update_error, e.message ?: ""), Toast.LENGTH_LONG).show()
        }
    }

    /** Вызывать из onResume: если пользователь вернулся из настроек с разрешением — продолжить установку. */
    fun resumePendingInstall(activity: AppCompatActivity) {
        val file = pendingApk ?: return
        if (!file.exists()) {
            pendingApk = null
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && activity.packageManager.canRequestPackageInstalls()) {
            install(activity, file)
        }
    }

    fun openReleases(activity: AppCompatActivity, url: String = UpdateUtils.RELEASES_URL + "/latest") {
        try {
            activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        } catch (_: Exception) {
            Toast.makeText(activity, url, Toast.LENGTH_LONG).show()
        }
    }

    private fun mb(bytes: Long): String = String.format(Locale.US, "%.1f МБ", bytes / 1048576.0)
}
