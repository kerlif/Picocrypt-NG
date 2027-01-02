package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal

/**
 * Optional fingerprint lock for the app interface only (Android 9+,
 * framework [BiometricPrompt], no extra library).
 *
 * This is an interface lock, not encryption: it stops someone holding
 * the unlocked phone, not root or a modified copy. It is deliberately
 * never linked to opening the vault, which always asks for its own
 * password, so it reveals nothing about a decoy slot. A failed or
 * cancelled prompt wipes nothing.
 */
object AppLock {

    // Set just before launching a system picker (file, folder, save,
    // keyfile). The picker stops this activity, which would otherwise
    // trip the background lock and lose the chosen file on return.
    // Consumed on the next start, so a real backgrounding after the
    // picker still locks.
    @Volatile
    private var pickerExpected = false
    @Volatile private var pickerExpectedAtMs = 0L

    fun expectPicker() {
        pickerExpected = true; pickerExpectedAtMs = System.currentTimeMillis()
    }

    /** True when this stop is the picker opening, not backgrounding. */
    fun pickerInFlight(): Boolean = pickerExpected && System.currentTimeMillis() - pickerExpectedAtMs < 60_000

    fun consumePickerReturn() {
        pickerExpected = false
    }

    /** True only where the prompt exists and a biometric is enrolled. */
    fun canUse(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            @Suppress("DEPRECATION")
            return context.getSystemService(BiometricManager::class.java)
                ?.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS
        }
        return context.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
    }

    fun prompt(
        context: Context,
        title: String,
        cancelLabel: String,
        onUnlocked: () -> Unit,
    ) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return
        val executor = context.mainExecutor
        BiometricPrompt.Builder(context)
            .setTitle(title)
            .setNegativeButton(cancelLabel, executor) { _, _ -> }
            .build()
            .authenticate(
                CancellationSignal(),
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult?,
                    ) {
                        onUnlocked()
                    }
                    // Error or failure: stay locked, wipe nothing.
                },
            )
    }
}
