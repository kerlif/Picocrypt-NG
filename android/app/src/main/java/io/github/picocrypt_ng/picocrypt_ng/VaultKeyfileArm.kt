package io.github.picocrypt_ng.picocrypt_ng

/**
 * Expiry logic for an armed vault file key (P1-7). Pure and
 * clock-injected so the timeout is unit-testable without the Go
 * bridge: [TextVaultBridge] owns the scheduler and the actual
 * clear, this tracker only decides whether a scheduled expiry is
 * still the current arm and is due.
 *
 * A generation counter makes a stale timer harmless: re-arming or
 * clearing invalidates every previously scheduled expiry, so an old
 * timer can never clear a newer arm.
 */
internal class VaultKeyfileArmTracker(
    private val timeoutMs: Long = ARM_TIMEOUT_MS,
) {
    private var generation = 0L
    private var armedAtMs: Long? = null

    /** Starts a new arm at [nowMs]; returns its generation. */
    @Synchronized
    fun arm(nowMs: Long): Long {
        generation++
        armedAtMs = nowMs
        return generation
    }

    /** Disarms now (lock, manual clear, consumption path). */
    @Synchronized
    fun clear() {
        generation++
        armedAtMs = null
    }

    @Synchronized
    fun isArmed(nowMs: Long): Boolean {
        val armedAt = armedAtMs ?: return false
        // A clock step backwards must not expire the arm early.
        return nowMs - armedAt < timeoutMs
    }

    /**
     * True exactly once, when the expiry scheduled for [gen] fires
     * at or after the timeout and that arm is still current. The
     * caller then clears the key in the Go bridge.
     */
    @Synchronized
    fun expireIfDue(nowMs: Long, gen: Long): Boolean {
        if (gen != generation) return false
        val armedAt = armedAtMs ?: return false
        if (nowMs - armedAt < timeoutMs) return false
        armedAtMs = null
        generation++
        return true
    }

    companion object {
        /**
         * Short bound on how long an armed vault file key may sit
         * in the Go bridge unused, aligned with the 120 s vault
         * idle lock: arming also touches vault activity, so the
         * two expire together instead of the key outliving the
         * unlocked vault that produced it.
         */
        const val ARM_TIMEOUT_MS = 120_000L
    }
}
