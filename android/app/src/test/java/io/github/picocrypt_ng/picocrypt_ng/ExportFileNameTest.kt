package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ExportFileNameTest {
    @Test
    fun contactNameBecomesClearBackupName() {
        assertEquals("Ahmed backup.txt", exportFileNameFor("Ahmed"))
        assertEquals("أحمد backup.txt", exportFileNameFor("أحمد"))
    }

    @Test
    fun hostileNameIsSanitized() {
        val name = exportFileNameFor("../etc/passwd")
        assertFalse(name.contains('/'))
        assertFalse(name.startsWith("."))
        assertEquals("vault backup.txt", exportFileNameFor("   "))
        assertEquals("vault backup.txt", exportFileNameFor("..."))
    }
}
