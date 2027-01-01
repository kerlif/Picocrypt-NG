package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The system picker stops the activity; that stop must not trip the
 * fingerprint background lock or the chosen file is lost on return.
 * The grace is consumed on return, so real backgrounding still locks.
 */
class AppLockPickerGraceTest {

    @Test
    fun `picker stop is graced and return consumes the grace`() {
        AppLock.consumePickerReturn()
        assertFalse(AppLock.pickerInFlight())
        AppLock.expectPicker()
        assertTrue(AppLock.pickerInFlight())
        AppLock.consumePickerReturn()
        assertFalse(AppLock.pickerInFlight())
    }
}
