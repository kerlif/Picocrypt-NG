package io.github.picocrypt_ng.picocrypt_ng

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Regression tests for the FLAG_SECURE window decision: with the Files
 * screenshot toggle off, Text/Vault must still never be visible in an
 * unsecured window — current, settling, or partially swiped into view.
 */
class ScreenshotSecureWindowTest {

    @Test
    fun `files toggle off and files fully settled is the only unsecured state`() {
        assertFalse(
            screenshotSecureWindow(
                filesProtectionEnabled = false,
                currentPage = 0,
                settledPage = 0,
                isScrollInProgress = false,
                currentPageOffsetFraction = 0f,
            ),
        )
    }

    @Test
    fun `files toggle on secures even settled files`() {
        assertTrue(
            screenshotSecureWindow(
                filesProtectionEnabled = true,
                currentPage = 0,
                settledPage = 0,
                isScrollInProgress = false,
                currentPageOffsetFraction = 0f,
            ),
        )
    }

    @Test
    fun `text and vault stay secure with files toggle off`() {
        for (page in listOf(1, 2)) {
            assertTrue(
                screenshotSecureWindow(
                    filesProtectionEnabled = false,
                    currentPage = page,
                    settledPage = page,
                    isScrollInProgress = false,
                    currentPageOffsetFraction = 0f,
                ),
            )
        }
    }

    @Test
    fun `partial swipe toward text secures before it becomes current`() {
        assertTrue(
            screenshotSecureWindow(
                filesProtectionEnabled = false,
                currentPage = 0,
                settledPage = 0,
                isScrollInProgress = true,
                currentPageOffsetFraction = 0.2f,
            ),
        )
        // Offset alone, even if scroll state momentarily reports idle.
        assertTrue(
            screenshotSecureWindow(
                filesProtectionEnabled = false,
                currentPage = 0,
                settledPage = 0,
                isScrollInProgress = false,
                currentPageOffsetFraction = 0.2f,
            ),
        )
    }

    @Test
    fun `settling back to files stays secure until fully settled`() {
        assertTrue(
            screenshotSecureWindow(
                filesProtectionEnabled = false,
                currentPage = 0,
                settledPage = 1,
                isScrollInProgress = true,
                currentPageOffsetFraction = -0.3f,
            ),
        )
    }
}
