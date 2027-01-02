package io.github.picocrypt_ng.picocrypt_ng

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Experimental in-memory diagnostic log shown on the Files page.
 *
 * Entries are stage codes and exception types only. Callers must never pass
 * secrets, passwords, file names, paths, or URIs; [log] additionally strips
 * every character outside a conservative token alphabet as a second line of
 * defence. Nothing is persisted or sent anywhere.
 */
object DiagnosticLog {
    private const val MAX_LINES = 200
    private const val MAX_LINE_LENGTH = 240
    private val allowed = Regex("[^A-Za-z0-9_.:=+\\- ]")
    private val startedAt = System.currentTimeMillis()

    private val mutableLines = MutableStateFlow<List<String>>(emptyList())
    val lines: StateFlow<List<String>> = mutableLines.asStateFlow()

    fun log(stage: String, detail: String = "") {
        val elapsedSeconds = (System.currentTimeMillis() - startedAt) / 1000
        val safeDetail = if (detail.contains('/') || detail.contains('\\')) "detail=REDACTED" else detail
        val raw = if (safeDetail.isEmpty()) "t=${elapsedSeconds}s $stage" else "t=${elapsedSeconds}s $stage $safeDetail"
        val line = allowed.replace(raw, "_").take(MAX_LINE_LENGTH)
        mutableLines.update { (it + line).takeLast(MAX_LINES) }
    }

    fun logFailure(stage: String, error: Throwable) {
        val errno = (error as? android.system.ErrnoException)?.errno
        val detail = if (errno != null) {
            "ex=${error.javaClass.simpleName} errno=$errno"
        } else {
            "ex=${error.javaClass.simpleName}"
        }
        log(stage, detail)
    }

    fun clear() {
        mutableLines.value = emptyList()
    }
}
