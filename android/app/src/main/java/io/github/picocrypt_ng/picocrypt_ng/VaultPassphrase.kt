package io.github.picocrypt_ng.picocrypt_ng

import java.security.SecureRandom

/**
 * Vault passphrase generation and creation/export policy.
 *
 * Six words drawn uniformly with [SecureRandom] from the 7776-word
 * [VaultWordlist] give 6 * log2(7776) ~= 77.5 bits of entropy,
 * behind Argon2id (64 MiB, 3 passes) in the vault slot. The list
 * is public by design; secrecy is the draw. See [VaultWordlist]
 * for the list's source/attribution note.
 */
object VaultPassphrase {
    const val WORD_COUNT = 6

    /** Minimum length for a new vault password (real or decoy). */
    const val MIN_LENGTH = 16

    /** Export backup password floor (P1-4); see [isAcceptableExportPassword]. */
    const val EXPORT_MIN_WORDS = 6
    const val EXPORT_MIN_WORD_LENGTH = 3
    const val EXPORT_MIN_LENGTH = 32

    internal val WORDS: List<String> get() = VaultWordlist.WORDS

    /**
     * Draw pool: the EFF list stays verbatim at 7776 words, but its
     * four hyphenated entries (drop-down, felt-tip, t-shirt, yo-yo)
     * are never drawn -- joined with "-" they would make the phrase
     * ambiguous (six words reading as seven tokens). Entropy cost
     * is negligible: 6 * log2(7772) ~= 77.49 bits.
     */
    internal val DRAW_WORDS: List<String> = VaultWordlist.WORDS.filterNot { '-' in it }

    fun isAcceptable(password: String): Boolean = password.length >= MIN_LENGTH

    /**
     * Password backup export (3DNE1 mode 2) floor. Counting tokens
     * alone accepted "a b c d e f", so every word must be at least
     * [EXPORT_MIN_WORD_LENGTH] characters and the whole password at
     * least [EXPORT_MIN_LENGTH] characters: six short dictionary
     * words (e.g. "cat dog pig hen fox owl", 23 chars) are refused,
     * while a generated six-word passphrase (typically ~57 chars)
     * passes with margin. This is a floor, not an entropy proof for
     * user-chosen words; the UI hint says to use random words.
     * Import is deliberately not gated: existing backups still open.
     */
    fun isAcceptableExportPassword(password: String): Boolean {
        val trimmed = password.trim()
        if (trimmed.length < EXPORT_MIN_LENGTH) return false
        val words = trimmed.split(Regex("[-\\s]+")).filter { it.isNotEmpty() }
        return words.size >= EXPORT_MIN_WORDS &&
            words.all { it.length >= EXPORT_MIN_WORD_LENGTH }
    }

    fun generate(random: SecureRandom = SecureRandom()): String {
        // Redraw the rare all-short draw so a generated passphrase
        // always clears the export floor above.
        while (true) {
            val phrase =
                (1..WORD_COUNT).joinToString("-") { DRAW_WORDS[random.nextInt(DRAW_WORDS.size)] }
            if (isAcceptableExportPassword(phrase)) return phrase
        }
    }
}
