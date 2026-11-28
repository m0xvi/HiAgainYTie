package io.github.romanvht.byedpi.core

import android.util.Log

class ByeDpiProxy {
    companion object {
        init {
            System.loadLibrary("byedpi")
        }
    }

    fun startProxy(preferences: ByeDpiProxyPreferences): Int {
        val args = prepareArgs(preferences)
        // Фактическая командная строка — в logcat (тег ProxyArgs пишет LogcatRecorder):
        // по ней видно, с чем реально работал прокси (в 1.8.1 весь «Подбор» шёл в UI-режиме)
        val mode = if (preferences is ByeDpiProxyCmdPreferences) "cmd" else "ui"
        Log.i("ProxyArgs", "mode=$mode args=${args.drop(1).joinToString(" ").take(1500)}")
        return jniStartProxy(args)
    }

    fun stopProxy(): Int {
        return jniStopProxy()
    }

    private fun prepareArgs(preferences: ByeDpiProxyPreferences): Array<String> =
        when (preferences) {
            is ByeDpiProxyCmdPreferences -> preferences.args
            is ByeDpiProxyUIPreferences -> preferences.uiargs
        }

    private external fun jniStartProxy(args: Array<String>): Int
    private external fun jniStopProxy(): Int
    external fun jniForceClose(): Int
}