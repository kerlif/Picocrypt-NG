package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class VaultSchemaTest {
    @Test
    fun legacyV1EntriesStillDecode() {
        val legacy = """{"entries":[{"name":"Wi-Fi","secret":"home-2026","type":"password"}]}"""
        val decoded = VaultSchema.decode(legacy)
        assertEquals(1, decoded.entries.size)
        assertEquals("Wi-Fi", decoded.entries[0].name)
        assertTrue(decoded.identities.isEmpty())
        assertTrue(decoded.contacts.isEmpty())
    }

    @Test
    fun worstCaseFitsSlot() {
        val name = "n".repeat(VaultSchema.MAX_NAME_BYTES)
        val secret = "s".repeat(VaultSchema.MAX_SECRET_BYTES)
        val public = "3DNI1:" + "A".repeat(176)
        val fingerprint = "AB12 ".repeat(16).trim()
        val content = VaultSlotContent(
            entries = List(VaultSchema.MAX_KEYS) {
                VaultEntry(name, secret, createdAtMs = 1767225600000, expiresAtMs = 1798761600000)
            },
            contacts = List(VaultSchema.MAX_CONTACTS) {
                VaultContact(name, public, fingerprint, 1767225600000)
            },
        )
        val encoded = VaultSchema.encode(content)
        assertTrue(
            encoded.toByteArray(Charsets.UTF_8).size <= VaultSchema.MAX_CONTENT_BYTES,
        )
        val decoded = VaultSchema.decode(encoded)
        assertEquals(VaultSchema.MAX_KEYS, decoded.entries.size)
        assertEquals(VaultSchema.MAX_CONTACTS, decoded.contacts.size)
    }

    @Test
    fun limitsRejectClearly() {
        val name = "n".repeat(VaultSchema.MAX_NAME_BYTES + 1)
        try {
            VaultSchema.encode(VaultSlotContent(entries = listOf(VaultEntry(name, "x"))))
            fail("long name accepted")
        } catch (expected: VaultSchema.VaultFullException) {
        }
        try {
            VaultSchema.encode(
                VaultSlotContent(
                    contacts = List(VaultSchema.MAX_CONTACTS + 1) {
                        VaultContact("c", "3DNI1:x", "f")
                    },
                ),
            )
            fail("101 contacts accepted")
        } catch (expected: VaultSchema.VaultFullException) {
        }
        try {
            VaultSchema.encode(
                VaultSlotContent(
                    entries = List(VaultSchema.MAX_KEYS) { VaultEntry("e", "x") },
                    identities = listOf(VaultIdentity("i", "a", "s", "p")),
                ),
            )
            fail("101 keys accepted")
        } catch (expected: VaultSchema.VaultFullException) {
        }
    }
}
