package io.github.romanvht.byedpi.utility

import java.util.concurrent.atomic.AtomicReference

/**
 * Монопольный доступ к прокси и к настройкам byedpi_cmd_args / byedpi_enable_cmd_settings.
 *
 * Подбор стратегий, «Анализ ТСПУ» и определение узла YouTube временно подменяют эти настройки
 * и перезапускают прокси. В 1.8.1 определение узла, ещё не завершившись, вернуло
 * byedpi_enable_cmd_settings=false посреди «Подбора стратегий» — все 22 прогона пошли
 * с UI-настройками (-o1), а не с тестируемыми стратегиями. Теперь владелец один.
 */
object ProxyLock {
    private val owner = AtomicReference<String?>(null)

    fun tryAcquire(who: String): Boolean = owner.compareAndSet(null, who) || owner.get() == who

    fun release(who: String) {
        owner.compareAndSet(who, null)
    }

    fun holder(): String? = owner.get()
}
