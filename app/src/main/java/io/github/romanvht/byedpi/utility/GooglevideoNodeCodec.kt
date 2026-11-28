package io.github.romanvht.byedpi.utility

/**
 * Преобразование «человеческого» имени узла googlevideo (как его отдаёт redirector
 * report_mapping, например `vimpelcom-kgd2`) в имя хоста `sn-…` (`sn-8ph2xajvh-3bql`) и обратно.
 *
 * Шифр — посимвольная подстановка над алфавитом [0-9a-z]; дефисы сохраняются. Проверено
 * на узлах из тестов: sn-8ph2xajvh-5xge = vimpelcom-aer1, sn-gvnuxaxjvh-o8ge = rostelecom-nvr1,
 * sn-4axm-n8vs = flex-svo3, sn-q4fl6ndl = dfw25s62.
 */
object GooglevideoNodeCodec {
    private const val ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"

    private val ENCODE: Map<Char, Char> = ALPHABET.mapIndexed { i, c ->
        c to ALPHABET[(i + 7 + 6 * (i % 6)) % ALPHABET.length]
    }.toMap()

    private val DECODE: Map<Char, Char> = ENCODE.entries.associate { (k, v) -> v to k }

    private val NAME_RE = Regex("^[a-z0-9]+(-[a-z0-9]+)*$")

    /** `vimpelcom-kgd2` → `sn-8ph2xajvh-3bql`. Уже закодированные имена (`sn-…`) не меняются. */
    fun encode(name: String): String? {
        val n = name.trim().lowercase()
        if (n.startsWith("sn-")) return n
        if (!NAME_RE.matches(n)) return null
        return "sn-" + n.map { ENCODE[it] ?: it }.joinToString("")
    }

    /** `sn-8ph2xajvh-3bql` → `vimpelcom-kgd2`. */
    fun decode(node: String): String? {
        val n = node.trim().lowercase()
        if (!n.startsWith("sn-")) return null
        val body = n.removePrefix("sn-")
        if (!NAME_RE.matches(body)) return null
        return body.map { DECODE[it] ?: it }.joinToString("")
    }

    /** Имя хоста `rrN---sn-….googlevideo.com` для узла в любом формате. */
    fun host(node: String, n: Int = 1): String? = encode(node)?.let { "rr$n---$it.googlevideo.com" }
}
