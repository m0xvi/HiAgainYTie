package io.github.romanvht.byedpi.utility

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateLogicTest {

    @Test
    fun versionComparison() {
        assertTrue(UpdateLogic.isNewer("1.8.4-Mod", "1.8.3-Mod"))
        assertTrue(UpdateLogic.isNewer("v1.8.10-Mod", "1.8.9-Mod"))
        assertTrue(UpdateLogic.isNewer("1.9.0-Mod", "1.8.3-Mod-debug"))
        assertFalse(UpdateLogic.isNewer("1.8.3-Mod", "1.8.3-Mod"))
        assertFalse(UpdateLogic.isNewer("v1.8.2-Mod", "1.8.3-Mod"))
        assertFalse(UpdateLogic.isNewer("latest", "1.8.3-Mod"))
    }

    private val names = listOf(
        "app-arm64-v8a-debug.apk", "app-armeabi-v7a-debug.apk", "app-universal-debug.apk",
        "app-x86-debug.apk", "app-x86_64-debug.apk"
    )

    @Test
    fun picksApkForAbi() {
        assertEquals("app-arm64-v8a-debug.apk", UpdateLogic.pickApk(names, listOf("arm64-v8a", "armeabi-v7a")))
        assertEquals("app-armeabi-v7a-debug.apk", UpdateLogic.pickApk(names, listOf("armeabi-v7a", "armeabi")))
        // x86 не должен совпасть с x86_64
        assertEquals("app-x86_64-debug.apk", UpdateLogic.pickApk(names, listOf("x86_64", "x86")))
        assertEquals("app-x86-debug.apk", UpdateLogic.pickApk(names, listOf("x86")))
        assertEquals("app-universal-debug.apk", UpdateLogic.pickApk(names, listOf("mips")))
        assertNull(UpdateLogic.pickApk(listOf("notes.txt"), listOf("arm64-v8a")))
    }
}
