package io.github.picocrypt_ng.picocrypt_ng

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.json.JSONObject

data class TextUiState(
    val password: String = "",
    val input: String = "",
    val output: String = "",
    val busy: Boolean = false,
    val showError: Boolean = false,
    val needsPasswordConfirm: Boolean = false,
    val lastElapsedMs: Long? = null,
    // 0 none, 1 trusted contact, 2 valid signature, unknown sender.
    val senderStatus: Int = 0,
    val senderName: String = "",
)

/**
 * State for the text tab. Secrets live only in memory: no SavedStateHandle,
 * no persistence. [lock] drops password, input and output when the app goes
 * to background or after idle timeout.
 */
class TextViewModel : ViewModel() {
    private val _state = MutableStateFlow(TextUiState())
    val state: StateFlow<TextUiState> = _state.asStateFlow()

    // First encrypt of a session asks for password confirmation, so one
    // mistyped character does not produce an unopenable message.
    private var passwordConfirmedThisSession = false
    private var operationJob: Job? = null
    @Volatile private var generation = 0

    var lastActivityMs: Long = System.currentTimeMillis()
        private set

    private fun touch() {
        lastActivityMs = System.currentTimeMillis()
    }

    fun onPasswordChange(value: String) {
        touch()
        // Manual typing: first encrypt still asks confirmation.
        passwordConfirmedThisSession = false
        _state.update { it.copy(password = value) }
    }

    /** Password imported from the unlocked vault needs no confirmation:
     *  it was stored deliberately, not typed from memory. */
    fun onPasswordFromVault(value: String) {
        touch()
        passwordConfirmedThisSession = true
        _state.update { it.copy(password = value, needsPasswordConfirm = false) }
    }

    fun onInputChange(value: String) {
        touch()
        _state.update { it.copy(input = value) }
    }

    fun encrypt() {
        val current = _state.value
        if (current.busy || current.password.isEmpty() || current.input.isEmpty()) return
        if (!passwordConfirmedThisSession) {
            _state.update { it.copy(needsPasswordConfirm = true) }
            return
        }
        runOperation { TextVaultBridge.sealText(current.password, current.input) }
    }

    fun confirmPasswordAndEncrypt(confirmation: String) {
        val current = _state.value
        _state.update { it.copy(needsPasswordConfirm = false) }
        if (confirmation != current.password) {
            _state.update { it.copy(showError = true) }
            return
        }
        passwordConfirmedThisSession = true
        runOperation { TextVaultBridge.sealText(current.password, current.input) }
    }

    fun dismissPasswordConfirm() {
        _state.update { it.copy(needsPasswordConfirm = false) }
    }

    /** Encrypts to a contact, signed by one of the slot identities. */
    fun encryptToRecipient(sender: VaultIdentity, contact: VaultContact) {
        val current = _state.value
        if (current.busy || current.input.isEmpty()) return
        runOperation {
            TextVaultBridge.sealRecipient(sender, contact.publicIdentity, current.input)
        }
    }

    /** Encrypts to a contact, signed by the slot device identity. */
    fun encryptToRecipientFromDevice(device: DeviceIdentity, contact: VaultContact) {
        val current = _state.value
        if (current.busy || current.input.isEmpty()) return
        runOperation {
            TextVaultBridge.sealRecipientFromDevice(device, contact.publicIdentity, current.input)
        }
    }

    /** Encrypts under a 32-byte vault key entry (3DNK1). */
    fun encryptSymmetric(entry: VaultEntry) {
        val current = _state.value
        if (current.busy || current.input.isEmpty()) return
        runOperation { TextVaultBridge.sealSymmetric(entry.secret, current.input) }
    }

    /**
     * Decrypts a 3DNR1 by trying the open slot identities. The sender
     * is trusted only when its fingerprint matches a contact.
     */
    fun decryptRecipient(
        identities: List<VaultIdentity>,
        contacts: List<VaultContact>,
        device: DeviceIdentity? = null,
    ) {
        val current = _state.value
        if (current.busy || current.input.isEmpty() ||
            (identities.isEmpty() && device == null)
        ) return
        touch()
        _state.update { it.copy(busy = true, showError = false, senderStatus = 0, senderName = "") }
        operationJob = viewModelScope.launch {
            val started = System.currentTimeMillis()
            var done = false
            for (identity in identities) {
                try {
                    val json = JSONObject(
                        TextVaultBridge.openRecipient(identity, current.input.trim()),
                    )
                    val fingerprint = json.getString("senderFingerprint")
                    val contact = contacts.firstOrNull { it.fingerprint == fingerprint }
                    _state.update {
                        it.copy(
                            busy = false,
                            output = json.getString("content"),
                            senderStatus = if (contact != null) 1 else 2,
                            senderName = contact?.name ?: "",
                            lastElapsedMs = System.currentTimeMillis() - started,
                        )
                    }
                    done = true
                    break
                } catch (e: Exception) {
                    // Try the next identity; one generic error at the end.
                }
            }
            if (!done && device != null) {
                try {
                    val json = JSONObject(
                        TextVaultBridge.openRecipientWithDevice(device, current.input.trim()),
                    )
                    val fingerprint = json.getString("senderFingerprint")
                    val contact = contacts.firstOrNull { it.fingerprint == fingerprint }
                    _state.update {
                        it.copy(
                            busy = false,
                            output = json.getString("content"),
                            senderStatus = if (contact != null) 1 else 2,
                            senderName = contact?.name ?: "",
                            lastElapsedMs = System.currentTimeMillis() - started,
                        )
                    }
                    done = true
                } catch (e: Exception) {
                    // Not addressed to this device identity.
                }
            }
            if (!done) {
                _state.update { it.copy(busy = false, output = "", showError = true) }
            }
            touch()
        }
    }

    /** Decrypts a 3DNK1 by trying the open slot file-key entries. */
    fun decryptSymmetric(entries: List<VaultEntry>) {
        val current = _state.value
        if (current.busy || current.input.isEmpty() || entries.isEmpty()) return
        touch()
        _state.update { it.copy(busy = true, showError = false, senderStatus = 0, senderName = "") }
        operationJob = viewModelScope.launch {
            val started = System.currentTimeMillis()
            var done = false
            for (entry in entries) {
                try {
                    val result = TextVaultBridge.openSymmetric(entry.secret, current.input.trim())
                    _state.update {
                        it.copy(
                            busy = false,
                            output = result,
                            lastElapsedMs = System.currentTimeMillis() - started,
                        )
                    }
                    done = true
                    break
                } catch (e: Exception) {
                    // Try the next key; one generic error at the end.
                }
            }
            if (!done) {
                _state.update { it.copy(busy = false, output = "", showError = true) }
            }
            touch()
        }
    }

    fun decrypt() {
        val current = _state.value
        if (current.busy || current.password.isEmpty() || current.input.isEmpty()) return
        runOperation { TextVaultBridge.openText(current.password, current.input.trim()) }
    }

    private fun runOperation(block: suspend () -> String) {
        touch()
        _state.update { it.copy(busy = true, showError = false, senderStatus = 0, senderName = "") }
        operationJob = viewModelScope.launch {
            val started = System.currentTimeMillis()
            val gen = generation
            try {
                val result = block()
                if (gen != generation) return@launch
                _state.update {
                    it.copy(
                        busy = false,
                        output = result,
                        lastElapsedMs = System.currentTimeMillis() - started,
                    )
                }
            } catch (e: Exception) {
                // One generic error for wrong password, tampering, or a
                // malformed message; no partial output.
                _state.update { it.copy(busy = false, output = "", showError = true) }
            }
            touch()
        }
    }

    fun clear() {
        touch()
        _state.update { it.copy(input = "", output = "", showError = false, senderStatus = 0, senderName = "") }
    }

    fun dismissError() {
        _state.update { it.copy(showError = false) }
    }

    fun lock() {
        generation++; operationJob?.cancel(); operationJob = null
        passwordConfirmedThisSession = false
        _state.value = TextUiState()
    }
}
