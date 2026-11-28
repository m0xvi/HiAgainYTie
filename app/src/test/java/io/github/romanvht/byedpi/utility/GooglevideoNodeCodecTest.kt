package io.github.romanvht.byedpi.utility

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class GooglevideoNodeCodecTest {

    @Test
    fun decodesKnownNodes() {
        assertEquals("vimpelcom-aer1", GooglevideoNodeCodec.decode("sn-8ph2xajvh-5xge"))
        assertEquals("rostelecom-nvr1", GooglevideoNodeCodec.decode("sn-gvnuxaxjvh-o8ge"))
        assertEquals("flex-svo3", GooglevideoNodeCodec.decode("sn-4axm-n8vs"))
        assertEquals("dfw25s62", GooglevideoNodeCodec.decode("sn-q4fl6ndl"))
    }

    @Test
    fun encodesReportMappingName() {
        assertEquals("sn-8ph2xajvh-3bql", GooglevideoNodeCodec.encode("vimpelcom-kgd2"))
        assertEquals("sn-8ph2xajvh-5xge", GooglevideoNodeCodec.encode("vimpelcom-aer1"))
        assertEquals("rr1---sn-8ph2xajvh-3bql.googlevideo.com", GooglevideoNodeCodec.host("vimpelcom-kgd2"))
    }

    @Test
    fun roundTripAndPassThrough() {
        assertEquals("sn-q4fl6ndl", GooglevideoNodeCodec.encode("sn-q4fl6ndl"))
        val name = "transtelecom-ikt2"
        assertEquals(name, GooglevideoNodeCodec.decode(GooglevideoNodeCodec.encode(name)!!))
        assertNull(GooglevideoNodeCodec.encode("bad name!"))
        assertNull(GooglevideoNodeCodec.decode("vimpelcom-kgd2"))
    }
}
