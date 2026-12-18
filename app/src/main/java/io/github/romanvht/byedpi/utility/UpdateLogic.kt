package io.github.romanvht.byedpi.utility

/** Чистая логика обновлений (без Android) — покрыта юнит-тестами. */
object UpdateLogic {
    private val NUM_RE = Regex("""(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?""")

    /** Числовая часть версии: «v1.8.10-Mod» → [1, 8, 10, 0]. */
    fun parseVersion(v: String): List<Int>? {
        val m = NUM_RE.find(v) ?: return null
        return (1..4).map { m.groupValues[it].toIntOrNull() ?: 0 }
    }

    /** true, если [remote] новее [current] (сравнение по числам, суффиксы вроде «-Mod» игнорируются). */
    fun isNewer(remote: String, current: String): Boolean {
        val r = parseVersion(remote) ?: return false
        val c = parseVersion(current) ?: return true
        for (i in r.indices) {
            if (r[i] != c[i]) return r[i] > c[i]
        }
        return false
    }

    /** Имя APK под ABI устройства (в порядке предпочтения), иначе universal, иначе первый APK. */
    fun pickApk(names: List<String>, abis: List<String>): String? {
        val apks = names.filter { it.endsWith(".apk", ignoreCase = true) }
        for (abi in abis) {
            apks.firstOrNull { it.contains("-$abi-") || it.contains("-$abi.") }?.let { return it }
        }
        return apks.firstOrNull { it.contains("universal", ignoreCase = true) } ?: apks.firstOrNull()
    }
}
