package io.github.picocrypt_ng.picocrypt_ng

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject

data class VaultEntry(val name: String, val secret: String, val type: String = TYPE_PASSWORD) {
    val isFileKey: Boolean get() = type == TYPE_FILE_KEY

    companion object {
        const val TYPE_PASSWORD = "password"
        const val TYPE_FILE_KEY = "filekey"
    }
}

data class VaultUiState(
    val exists: Boolean = false,
    val unlocked: Boolean = false,
    val entries: List<VaultEntry> = emptyList(),
    val busy: Boolean = false,
    val showError: Boolean = false,
    val exportText: String = "",
    val importPreview: List<VaultEntry>? = null,
    val lastElapsedMs: Long? = null,
)

/**
 * Vault state. Secrets live only in memory while unlocked: no
 * SavedStateHandle, no persistence beyond the wrapped vault file. The
 * unlock password is kept in memory for saves and dropped on [lock];
 * as a Kotlin [String] it cannot be wiped, only released.
 */
class VaultViewModel(application: Application) : AndroidViewModel(application) {
    private val store = VaultStore(application)
    private val _state = MutableStateFlow(VaultUiState(exists = store.exists()))
    val state: StateFlow<VaultUiState> = _state.asStateFlow()

    private var password: String = ""

    // Decrypted import waiting for confirmation; never persisted or
    // shown beyond names/types until the user confirms the merge.
    private var pendingImport: List<VaultEntry>? = null

    var lastActivityMs: Long = System.currentTimeMillis()
        private set

    private fun touch() {
        lastActivityMs = System.currentTimeMillis()
    }

    fun refreshExists() {
        _state.update { it.copy(exists = store.exists()) }
    }

    fun create(newPassword: String, decoyPassword: String?) {
        if (_state.value.busy) return
        // Creation-only policy: short vault passwords are refused for
        // both slots. Unlock has no minimum, so existing vaults with
        // shorter passwords still open.
        if (!VaultPassphrase.isAcceptable(newPassword) ||
            (!decoyPassword.isNullOrEmpty() && !VaultPassphrase.isAcceptable(decoyPassword))
        ) {
            _state.update { it.copy(showError = true) }
            return
        }
        if (decoyPassword != null && decoyPassword == newPassword) {
            _state.update { it.copy(showError = true) }
            return
        }
        runOperation {
            val empty = encodeEntries(emptyList())
            val file = if (decoyPassword.isNullOrEmpty()) {
                TextVaultBridge.createVault(newPassword, empty)
            } else {
                TextVaultBridge.createVaultDual(
                    newPassword,
                    empty,
                    decoyPassword,
                    encodeEntries(decoyEntries()),
                )
            }
            store.write(file)
            password = newPassword
            _state.update { it.copy(exists = true, unlocked = true, entries = emptyList()) }
        }
    }

    fun unlock(candidate: String) {
        if (_state.value.busy || candidate.isEmpty()) return
        runOperation {
            val file = store.read() ?: throw IllegalStateException("no vault")
            val content = TextVaultBridge.openVault(candidate, file)
            password = candidate
            _state.update { it.copy(unlocked = true, entries = decodeEntries(content)) }
        }
    }

    fun addEntry(name: String, secret: String) {
        if (name.isBlank() || secret.isEmpty()) return
        persist(_state.value.entries + VaultEntry(name.trim(), secret))
    }

    /** Generates a 32-byte CSPRNG file key entry (Base64 in the slot). */
    fun addFileKey(name: String) {
        if (name.isBlank()) return
        val key = ByteArray(32)
        java.security.SecureRandom().nextBytes(key)
        val encoded = android.util.Base64.encodeToString(key, android.util.Base64.NO_WRAP)
        key.fill(0)
        persist(_state.value.entries + VaultEntry(name.trim(), encoded, VaultEntry.TYPE_FILE_KEY))
    }

    fun deleteEntry(index: Int) {
        persist(_state.value.entries.filterIndexed { i, _ -> i != index })
    }

    private fun persist(entries: List<VaultEntry>) {
        if (_state.value.busy || !_state.value.unlocked) return
        runOperation {
            val file = store.read() ?: throw IllegalStateException("no vault")
            val updated = TextVaultBridge.saveVault(password, file, encodeEntries(entries))
            store.write(updated)
            _state.update { it.copy(entries = entries) }
        }
    }

    fun export(exportPassword: String) {
        if (_state.value.busy || !_state.value.unlocked || exportPassword.isEmpty()) return
        runOperation {
            val file = store.read() ?: throw IllegalStateException("no vault")
            val text = TextVaultBridge.exportVault(password, file, exportPassword)
            _state.update { it.copy(exportText = text) }
        }
    }

    /**
     * Decrypts an encrypted vault export (3DNT1 or legacy PCTX1) under
     * its export password and stages a preview. Nothing is saved until
     * [confirmImport]; the other slot is never touched.
     */
    fun previewImport(exportText: String, exportPassword: String) {
        if (_state.value.busy || !_state.value.unlocked ||
            exportText.isBlank() || exportPassword.isEmpty()
        ) return
        runOperation {
            val content = TextVaultBridge.openText(exportPassword, exportText.trim())
            val entries = decodeEntries(content).filter { entry ->
                entry.name.isNotBlank() && entry.secret.isNotEmpty() &&
                    (entry.type == VaultEntry.TYPE_PASSWORD || entry.type == VaultEntry.TYPE_FILE_KEY)
            }
            if (entries.isEmpty()) throw IllegalStateException("empty import")
            pendingImport = entries
            _state.update { it.copy(importPreview = entries) }
        }
    }

    fun confirmImport() {
        val pending = pendingImport ?: return
        pendingImport = null
        _state.update { it.copy(importPreview = null) }
        val merged = _state.value.entries + pending.filterNot { it in _state.value.entries }
        persist(merged)
    }

    fun cancelImport() {
        pendingImport = null
        _state.update { it.copy(importPreview = null) }
    }

    fun clearExport() {
        _state.update { it.copy(exportText = "") }
    }

    fun dismissError() {
        _state.update { it.copy(showError = false) }
    }

    fun lock() {
        pendingImport = null
        TextVaultBridge.clearVaultKeyfile()
        password = ""
        _state.value = VaultUiState(exists = store.exists())
    }

    private fun runOperation(block: suspend () -> Unit) {
        touch()
        _state.update { it.copy(busy = true, showError = false) }
        viewModelScope.launch {
            val started = System.currentTimeMillis()
            try {
                block()
                _state.update {
                    it.copy(busy = false, lastElapsedMs = System.currentTimeMillis() - started)
                }
            } catch (e: Exception) {
                // One generic error; a corrupt file is reported, never deleted.
                _state.update { it.copy(busy = false, showError = true) }
            }
            touch()
        }
    }

    companion object {
        fun encodeEntries(entries: List<VaultEntry>): String {
            val array = JSONArray()
            for (entry in entries) {
                array.put(
                    JSONObject()
                        .put("name", entry.name)
                        .put("secret", entry.secret)
                        .put("type", entry.type),
                )
            }
            return JSONObject().put("entries", array).toString()
        }

        fun decodeEntries(content: String): List<VaultEntry> {
            val array = JSONObject(content).optJSONArray("entries") ?: return emptyList()
            return List(array.length()) { i ->
                val obj = array.getJSONObject(i)
                VaultEntry(obj.optString("name"), obj.optString("secret"), obj.optString("type", VaultEntry.TYPE_PASSWORD))
            }
        }

        // Plausible ordinary content for the decoy slot, so opening it
        // looks like a normal small vault rather than an empty shell.
        fun decoyEntries(): List<VaultEntry> = listOf(
            VaultEntry("Wi-Fi home", "home-network-2026"),
            VaultEntry("Email recovery", "blue-river-42"),
            VaultEntry("Shopping account", "market-list-7"),
        )
    }
}
