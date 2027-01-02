package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Vault creation/export policy (P1-3, P1-4): generated passphrases
 * are six words from the full 7776-word list, short vault passwords
 * are refused at creation, and short-token export passwords are
 * refused. Unlock/import are deliberately not covered: existing
 * vaults and backups still open.
 */
class VaultPassphraseTest {

    @Test
    fun `word list has 7776 unique words`() {
        assertEquals(7776, VaultPassphrase.WORDS.size)
        assertEquals(7776, VaultPassphrase.WORDS.toSet().size)
        assertTrue(VaultPassphrase.WORDS.all { it.length >= 3 })
    }

    @Test
    fun `draw pool has no hyphenated words`() {
        // Regression: hyphenated EFF entries (drop-down, felt-tip)
        // joined with "-" made six words split into seven tokens.
        assertEquals(7772, VaultPassphrase.DRAW_WORDS.size)
        assertTrue(VaultPassphrase.DRAW_WORDS.none { '-' in it })
    }

    @Test
    fun `generated passphrase is six listed words and acceptable`() {
        repeat(50) {
            val phrase = VaultPassphrase.generate()
            val words = phrase.split("-")
            assertEquals(VaultPassphrase.WORD_COUNT, words.size)
            assertTrue(words.all { it in VaultPassphrase.WORDS })
            assertTrue(VaultPassphrase.isAcceptable(phrase))
            // A generated passphrase also clears the export floor.
            assertTrue(VaultPassphrase.isAcceptableExportPassword(phrase))
        }
    }

    @Test
    fun `short passwords are not acceptable`() {
        assertFalse(VaultPassphrase.isAcceptable(""))
        assertFalse(VaultPassphrase.isAcceptable("short"))
        assertFalse(VaultPassphrase.isAcceptable("123456789012345"))
        assertTrue(VaultPassphrase.isAcceptable("1234567890123456"))
    }

    @Test
    fun `export password rejects short tokens`() {
        // The P1-4 regression: six tokens, no strength.
        assertFalse(VaultPassphrase.isAcceptableExportPassword("a b c d e f"))
        assertFalse(VaultPassphrase.isAcceptableExportPassword("a-b-c-d-e-f"))
        assertFalse(VaultPassphrase.isAcceptableExportPassword("aa bb cc dd ee ff"))
        // Six real but short words stay under the length floor.
        assertFalse(VaultPassphrase.isAcceptableExportPassword("cat dog pig hen fox owl"))
        // Fewer than six words, however long.
        assertFalse(
            VaultPassphrase.isAcceptableExportPassword(
                "correct horse battery staple extra",
            ),
        )
        // One short word among long ones.
        assertFalse(
            VaultPassphrase.isAcceptableExportPassword(
                "correct horse battery staple random a",
            ),
        )
        assertFalse(VaultPassphrase.isAcceptableExportPassword(""))
    }

    @Test
    fun `export password accepts six substantial words`() {
        assertTrue(
            VaultPassphrase.isAcceptableExportPassword(
                "correct horse battery staple random lantern",
            ),
        )
        assertTrue(
            VaultPassphrase.isAcceptableExportPassword(
                "correct-horse-battery-staple-random-lantern",
            ),
        )
        // Boundary: exactly 32 characters, six words of 3+ letters.
        val boundary = "aaaa bbbb cccc dddd eeee fff ggg"
        assertEquals(32, boundary.length)
        assertTrue(VaultPassphrase.isAcceptableExportPassword(boundary))
        // One character shorter, still seven words of 3+ letters.
        assertFalse(
            VaultPassphrase.isAcceptableExportPassword(
                "aaa bbbb cccc dddd eeee fff ggg",
            ),
        )
    }
}
