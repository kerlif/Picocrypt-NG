package io.github.picocrypt_ng.picocrypt_ng

import android.content.SharedPreferences
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.verify
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test

/**
 * Unit tests for SettingsRepository.
 *
 * Built via the internal constructor with a mockk'd SharedPreferences so the
 * persistence behavior can be asserted without a device or Robolectric.
 */
class SettingsRepositoryTest {

    private lateinit var editor: SharedPreferences.Editor
    private lateinit var prefs: SharedPreferences

    @Before
    fun setUp() {
        editor = mockk<SharedPreferences.Editor>(relaxed = true)
        prefs = mockk<SharedPreferences>()
        every { prefs.edit() } returns editor
        every { prefs.getBoolean(SettingsRepository.KEY_BIOMETRIC_LOCK, false) } returns false
        every { prefs.getString(SettingsRepository.KEY_APP_LANGUAGE, null) } returns null
        every { editor.putBoolean(any(), any()) } returns editor
        every { editor.putString(any(), any()) } returns editor
        every { editor.remove(any()) } returns editor
        every { editor.apply() } just Runs
    }

    @Test
    fun `screenshotProtectionEnabled defaults to true and is seeded from prefs`() {
        every { prefs.getBoolean(SettingsRepository.KEY, true) } returns true

        val repo = SettingsRepository(prefs)

        // Asserts the production default is true. Fails if the default is flipped
        // to false, because the seed read passes `true` as the prefs fallback.
        assertEquals(true, repo.screenshotProtectionEnabled.value)
        verify { prefs.getBoolean(SettingsRepository.KEY, true) }
    }

    @Test
    fun `setScreenshotProtectionEnabled false persists and updates state`() {
        every { prefs.getBoolean(SettingsRepository.KEY, true) } returns true
        val repo = SettingsRepository(prefs)

        repo.setScreenshotProtectionEnabled(false)

        verify { editor.putBoolean(SettingsRepository.KEY, false) }
        verify { editor.apply() }
        assertEquals(false, repo.screenshotProtectionEnabled.value)
    }

    @Test
    fun `setScreenshotProtectionEnabled true round-trips from a false seed`() {
        every { prefs.getBoolean(SettingsRepository.KEY, true) } returns false
        val repo = SettingsRepository(prefs)
        assertEquals(false, repo.screenshotProtectionEnabled.value)

        repo.setScreenshotProtectionEnabled(true)

        verify { editor.putBoolean(SettingsRepository.KEY, true) }
        verify { editor.apply() }
        assertEquals(true, repo.screenshotProtectionEnabled.value)
    }

    @Test
    fun `biometricLockEnabled defaults to false and persists when enabled`() {
        every { prefs.getBoolean(SettingsRepository.KEY, true) } returns true
        val repo = SettingsRepository(prefs)
        assertEquals(false, repo.biometricLockEnabled.value)

        repo.setBiometricLockEnabled(true)

        verify { editor.putBoolean(SettingsRepository.KEY_BIOMETRIC_LOCK, true) }
        verify { editor.apply() }
        assertEquals(true, repo.biometricLockEnabled.value)
    }

    @Test
    fun `appLanguage defaults to system and persists supported choices only`() {
        every { prefs.getBoolean(SettingsRepository.KEY, true) } returns true
        val repo = SettingsRepository(prefs)
        assertEquals(null, repo.appLanguage.value)

        repo.setAppLanguage("fr")
        verify { editor.putString(SettingsRepository.KEY_APP_LANGUAGE, "fr") }
        assertEquals("fr", repo.appLanguage.value)

        repo.setAppLanguage("de")
        verify { editor.remove(SettingsRepository.KEY_APP_LANGUAGE) }
        assertEquals(null, repo.appLanguage.value)
    }

    @Test
    fun `app language normalization accepts only ar fr en`() {
        assertEquals("ar", AppLanguage.normalize(" AR "))
        assertEquals("fr", AppLanguage.normalize("fr"))
        assertEquals("en", AppLanguage.normalize("en"))
        assertEquals(null, AppLanguage.normalize("de"))
        assertEquals(null, AppLanguage.normalize(null))
    }
}
