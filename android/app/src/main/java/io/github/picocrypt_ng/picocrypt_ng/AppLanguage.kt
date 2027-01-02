package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.content.res.Configuration
import java.util.Locale

/**
 * In-app language choice for the initially supported Arabic, French and
 * English interfaces. A null preference follows the system locale (which
 * also keeps Android's per-app language selector working on Android 13+).
 */
object AppLanguage {
    val supportedTags = listOf("ar", "fr", "en")

    fun normalize(tag: String?): String? =
        tag?.trim()?.lowercase(Locale.ROOT)?.takeIf { it in supportedTags }

    fun storedTag(context: Context): String? = normalize(
        context.getSharedPreferences(SettingsRepository.PREFS_NAME, Context.MODE_PRIVATE)
            .getString(SettingsRepository.KEY_APP_LANGUAGE, null),
    )

    fun wrap(base: Context): Context {
        val tag = storedTag(base) ?: return base
        val locale = Locale.forLanguageTag(tag)
        val configuration = Configuration(base.resources.configuration)
        configuration.setLocale(locale)
        configuration.setLayoutDirection(locale)
        return base.createConfigurationContext(configuration)
    }
}
