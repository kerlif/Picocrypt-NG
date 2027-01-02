package io.github.picocrypt_ng.picocrypt_ng

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Copies sensitive text (text output, vault export) and clears the
 * clipboard again after [CLEAR_DELAY_MS].
 *
 * The timer lives here, at application scope, not in a screen: leaving
 * the tab, locking the vault, or recomposing must not cancel the clear.
 * Only the application context is retained, and a newer sensitive copy
 * replaces the pending clear (the delay restarts from the latest copy).
 *
 * On API 28+ the clipboard is cleared without reading it first:
 * [ClipboardManager.clearPrimaryClip] needs no read, and reading the
 * primary clip is unreliable once this app is not in the foreground
 * (API 29+ returns nothing to background apps), which is exactly when
 * the user has pasted the secret elsewhere. The trade-off is that
 * anything copied from another app within the delay is cleared too.
 * Below API 28 there is no clearPrimaryClip, so the current clip is
 * read and only overwritten when it still holds our text.
 *
 * This is best-effort, not a guarantee: process death cancels the
 * timer, and OEM clipboard history, clipboard sync, or the receiving
 * app may retain the text regardless. UI/README wording must not
 * promise more than that (note still to be added there).
 */
object ClipboardClearer {

    const val CLEAR_DELAY_MS = 60 * 1000L

    private val handler = Handler(Looper.getMainLooper())
    private var pending: Runnable? = null

    /** Sets [text] as the primary clip and schedules its clearing. */
    fun copySensitive(context: Context, label: String, text: String) {
        val appContext = context.applicationContext
        val clipboard =
            appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        clipboard.setPrimaryClip(clip)
        scheduleClear(appContext, text)
    }

    private fun scheduleClear(appContext: Context, copiedText: String) {
        pending?.let(handler::removeCallbacks)
        // The copied text is retained only where the pre-API-28
        // compare-before-overwrite path needs it.
        val expected = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) null else copiedText
        val runnable = Runnable {
            pending = null
            clear(appContext, expected)
        }
        pending = runnable
        handler.postDelayed(runnable, CLEAR_DELAY_MS)
    }

    private fun clear(context: Context, expected: String?) {
        val clipboard =
            context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            // No read: see class doc.
            clipboard.clearPrimaryClip()
        } else {
            val current = clipboard.primaryClip
                ?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)?.text?.toString()
            if (current == expected) {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }
}
