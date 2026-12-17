package io.github.romanvht.byedpi.utility

import android.content.Context
import io.github.romanvht.byedpi.R

/** «k/n» или «k/n · N мс» (ByeByeDPI 1.8.3: время ответа рядом с результатом). */
fun Context.formatTestResult(successCount: Int, totalCount: Int, responseTimeMs: Long?): String =
    if (responseTimeMs == null || responseTimeMs <= 0 || responseTimeMs == Long.MAX_VALUE) "$successCount/$totalCount"
    else getString(R.string.test_result_time, successCount, totalCount, responseTimeMs.toInt())
