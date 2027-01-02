package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException

class DiagnosticLogTest {
    @Before
    fun reset() {
        DiagnosticLog.clear()
    }

    @Test
    fun `entries keep stage codes and strip unsafe characters`() {
        DiagnosticLog.log("METADATA_CHANGED", "fields=size+modified declared=10 latest=11 actual=10")
        DiagnosticLog.log("COPY_FAIL", "path=/storage/emulated/0/secret file.pcv")
        val lines = DiagnosticLog.lines.value
        assertEquals(2, lines.size)
        assertTrue(lines[0].contains("METADATA_CHANGED"))
        assertTrue(lines[0].contains("fields=size+modified"))
        assertFalse(lines[1].contains("/"))
        assertFalse(lines[1].contains("secret file"))
    }

    @Test
    fun `failure entries carry the exception type only`() {
        DiagnosticLog.logFailure("SOURCE_READ_FAIL", IOException("sensitive detail"))
        val line = DiagnosticLog.lines.value.single()
        assertTrue(line.contains("ex=IOException"))
        assertFalse(line.contains("sensitive"))
    }

    @Test
    fun `log is capped and clearable`() {
        repeat(250) { DiagnosticLog.log("STAGE_$it") }
        assertEquals(200, DiagnosticLog.lines.value.size)
        DiagnosticLog.clear()
        assertTrue(DiagnosticLog.lines.value.isEmpty())
    }
}
