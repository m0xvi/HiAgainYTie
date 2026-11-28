package io.github.romanvht.byedpi.utility

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsUtilsTest {

    @Test
    fun buildsRfc8484Query() {
        val q = DnsUtils.buildQuery("youtube.com")
        assertEquals("AAABAAABAAAAAAAAB3lvdXR1YmUDY29tAAABAAE", DnsUtils.base64Url(q))
    }

    @Test
    fun parsesCompressedAnswers() {
        val name = byteArrayOf(7) + "youtube".toByteArray() + byteArrayOf(3) + "com".toByteArray() + byteArrayOf(0)
        val header = byteArrayOf(0, 0, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 2, 0, 0, 0, 0)
        val question = name + byteArrayOf(0, 1, 0, 1)
        val cname = byteArrayOf(0xC0.toByte(), 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3) + "www".toByteArray() +
            byteArrayOf(0xC0.toByte(), 12)
        val a = byteArrayOf(0xC0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 142.toByte(), 250.toByte(), 74, 46)
        val (rcode, ips) = DnsUtils.parseResponse(header + question + cname + a)
        assertEquals(0, rcode)
        assertEquals(listOf("142.250.74.46"), ips)
    }

    @Test
    fun hostOfStripsSchemeAndPath() {
        assertEquals("redirector.googlevideo.com", DnsUtils.hostOf("https://redirector.googlevideo.com/report_mapping?di=no"))
        assertEquals("youtube.com", DnsUtils.hostOf("youtube.com"))
    }

    @Test
    fun bogons() {
        assertTrue(DnsUtils.isBogon("10.10.34.35"))
        assertTrue(DnsUtils.isBogon("127.0.0.1"))
        assertFalse(DnsUtils.isBogon("142.250.74.46"))
    }
}
