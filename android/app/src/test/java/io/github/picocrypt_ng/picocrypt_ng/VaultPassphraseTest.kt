package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Vault creation policy: generated passphrases are six words from the
 * full 512-word list, and short passwords are refused at creation.
 * Unlock is deliberately not covered: existing vaults still open.
 */
class VaultPassphraseTest {

    @Test
    fun `word list has 512 unique words`() {
        assertEquals(512, VaultPassphrase.WORDS.size)
        assertEquals(512, VaultPassphrase.WORDS.toSet().size)
    }

    @Test
    fun `generated passphrase is six listed words and acceptable`() {
        repeat(50) {
            val phrase = VaultPassphrase.generate()
            val words = phrase.split("-")
            assertEquals(VaultPassphrase.WORD_COUNT, words.size)
            assertTrue(words.all { it in VaultPassphrase.WORDS })
            assertTrue(VaultPassphrase.isAcceptable(phrase))
        }
    }

    @Test
    fun `short passwords are not acceptable`() {
        assertFalse(VaultPassphrase.isAcceptable(""))
        assertFalse(VaultPassphrase.isAcceptable("short"))
        assertFalse(VaultPassphrase.isAcceptable("123456789012345"))
        assertTrue(VaultPassphrase.isAcceptable("1234567890123456"))
    }
}
