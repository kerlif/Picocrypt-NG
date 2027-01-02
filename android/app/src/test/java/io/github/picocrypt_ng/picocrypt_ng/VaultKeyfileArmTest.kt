package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * P1-7: an armed vault file key expires after the short timeout,
 * a stale timer never clears a newer arm, and clearing (vault
 * lock / manual clear) disarms immediately.
 */
class VaultKeyfileArmTest {
    private val timeout = VaultKeyfileArmTracker.ARM_TIMEOUT_MS

    @Test
    fun `armed key expires at the timeout exactly once`() {
        val tracker = VaultKeyfileArmTracker()
        val generation = tracker.arm(nowMs = 1_000)
        assertTrue(tracker.isArmed(nowMs = 1_000))
        assertTrue(tracker.isArmed(nowMs = 1_000 + timeout - 1))
        assertFalse(tracker.expireIfDue(nowMs = 1_000 + timeout - 1, gen = generation))
        assertTrue(tracker.expireIfDue(nowMs = 1_000 + timeout, gen = generation))
        assertFalse(tracker.isArmed(nowMs = 1_000 + timeout))
        // The same expiry cannot fire twice.
        assertFalse(tracker.expireIfDue(nowMs = 1_000 + timeout, gen = generation))
    }

    @Test
    fun `stale timer does not clear a newer arm`() {
        val tracker = VaultKeyfileArmTracker()
        val first = tracker.arm(nowMs = 0)
        val second = tracker.arm(nowMs = timeout - 1)
        assertFalse(tracker.expireIfDue(nowMs = timeout, gen = first))
        assertTrue(tracker.isArmed(nowMs = timeout))
        assertTrue(tracker.expireIfDue(nowMs = timeout - 1 + timeout, gen = second))
    }

    @Test
    fun `clear disarms immediately and invalidates the timer`() {
        val tracker = VaultKeyfileArmTracker()
        val generation = tracker.arm(nowMs = 0)
        tracker.clear()
        assertFalse(tracker.isArmed(nowMs = 0))
        assertFalse(tracker.expireIfDue(nowMs = timeout, gen = generation))
    }

    @Test
    fun `clock step backwards does not expire early`() {
        val tracker = VaultKeyfileArmTracker()
        val generation = tracker.arm(nowMs = 10_000)
        assertTrue(tracker.isArmed(nowMs = 5_000))
        assertFalse(tracker.expireIfDue(nowMs = 5_000, gen = generation))
    }
}
