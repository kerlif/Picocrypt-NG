package io.github.picocrypt_ng.picocrypt_ng

import android.app.Application
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.json.JSONObject

data class VaultEntry(
    val name: String,
    val secret: String,
    val type: String = TYPE_PASSWORD,
    val createdAtMs: Long = 0,
    val expiresAtMs: Long? = null,
    val wrapped: Boolean = false,
) {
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
    val identities: List<VaultIdentity> = emptyList(),
    val deviceIdentity: DeviceIdentityInfo? = null,
    val contacts: List<VaultContact> = emptyList(),
    val busy: Boolean = false,
    val showError: Boolean = false,
    val exportText: String = "",
    val exportFileName: String = "vault backup.txt",
    val importPreview: List<String>? = null,
    val importSenderFingerprint: String = "",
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
    private var operationJob: Job? = null
    @Volatile private var generation = 0

    // Decrypted import waiting for confirmation; never persisted or
    // shown beyond names/types until the user confirms the merge.
    private var pendingImport: VaultSlotContent? = null

    // Device-bound identity of the open slot (API 31+); private keys
    // stay in Keystore, this holder only carries the callbacks.
    private var device: DeviceIdentity? = null

    fun deviceKeys(): DeviceIdentity? = if (_state.value.unlocked) device else null

    private suspend fun loadDevice(slot: Int): DeviceIdentityInfo? {
        device = null
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return null
        val aliases = store.slotAliases().getOrNull(slot) ?: return null
        val loaded = DeviceIdentity.load(aliases) ?: return null
        device = loaded
        val json = JSONObject(TextVaultBridge.devicePublicIdentity(loaded))
        return DeviceIdentityInfo(
            publicIdentity = json.getString("publicIdentity"),
            fingerprint = json.getString("fingerprint"),
            level = loaded.level,
        )
    }
    private var content: VaultSlotContent = VaultSlotContent()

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
            val empty = VaultSchema.encode(VaultSlotContent())
            val file = if (decoyPassword.isNullOrEmpty()) {
                TextVaultBridge.createVault(newPassword, empty)
            } else {
                TextVaultBridge.createVaultDual(
                    newPassword,
                    empty,
                    decoyPassword,
                    VaultSchema.encode(VaultSlotContent(entries = decoyEntries())),
                )
            }
            store.writeNew(file)
            password = newPassword
            content = VaultSlotContent()
            val slot = JSONObject(
                TextVaultBridge.openVaultWithSlot(newPassword, store.read()!!),
            ).getInt("slot")
            val deviceInfo = loadDevice(slot)
            _state.update {
                it.copy(
                    exists = true, unlocked = true, entries = emptyList(),
                    deviceIdentity = deviceInfo,
                )
            }
        }
    }

    fun unlock(candidate: String) {
        if (_state.value.busy || candidate.isEmpty()) return
        runOperation {
            val file = store.read() ?: throw IllegalStateException("no vault")
            val opened = JSONObject(TextVaultBridge.openVaultWithSlot(candidate, file))
            val decoded = VaultSchema.decode(opened.getString("content"))
            // Public identity and fingerprints are derived, not stored.
            val identities = decoded.identities.map { identity ->
                val json = JSONObject(TextVaultBridge.publicIdentityFor(identity))
                identity.copy(
                    publicIdentity = json.getString("publicIdentity"),
                    fingerprint = json.getString("fingerprint"),
                )
            }
            val contacts = decoded.contacts.map { contact ->
                if (contact.fingerprint.isNotEmpty()) {
                    contact
                } else {
                    contact.copy(
                        fingerprint = TextVaultBridge.identityFingerprint(contact.publicIdentity),
                    )
                }
            }
            val enriched = decoded.copy(identities = identities, contacts = contacts)
            password = candidate
            content = enriched
            val deviceInfo = loadDevice(opened.getInt("slot"))
            _state.update {
                it.copy(
                    unlocked = true, entries = enriched.entries,
                    identities = enriched.identities, contacts = enriched.contacts,
                    deviceIdentity = deviceInfo,
                )
            }
        }
    }

    fun addEntry(name: String, secret: String) {
        if (name.isBlank() || secret.isEmpty()) return
        persist(content.copy(entries = content.entries +
            VaultEntry(name.trim(), secret, createdAtMs = System.currentTimeMillis())))
    }

    /** Generates a 32-byte CSPRNG file key entry (Base64 in the slot). */
    fun addFileKey(name: String) {
        if (name.isBlank()) return
        val key = ByteArray(32)
        java.security.SecureRandom().nextBytes(key)
        val encoded = android.util.Base64.encodeToString(key, android.util.Base64.NO_WRAP)
        key.fill(0)
        persist(content.copy(entries = content.entries + VaultEntry(
            name.trim(), encoded, VaultEntry.TYPE_FILE_KEY,
            createdAtMs = System.currentTimeMillis(),
        )))
    }

    fun deleteEntry(index: Int) {
        persist(content.copy(entries = content.entries.filterIndexed { i, _ -> i != index }))
    }

    private fun persist(updated: VaultSlotContent) {
        if (_state.value.busy || !_state.value.unlocked) return
        runOperation {
            // Clear full error before any write when a limit is hit.
            val encoded = VaultSchema.encode(updated)
            val file = store.read() ?: throw IllegalStateException("no vault")
            val saved = TextVaultBridge.saveVault(password, file, encoded)
            store.write(saved)
            content = updated
            _state.update {
                it.copy(
                    entries = updated.entries, identities = updated.identities,
                    contacts = updated.contacts,
                )
            }
        }
    }

    /** Generates a portable identity inside the open slot only. */
    fun addIdentity(name: String) {
        if (name.isBlank() || _state.value.busy || !_state.value.unlocked) return
        runOperation {
            val json = JSONObject(TextVaultBridge.generateIdentity(name.trim()))
            val identity = VaultIdentity(
                name = name.trim(),
                agreementPrivate = json.getString("agreementPrivate"),
                signingSeed = json.getString("signingSeed"),
                publicIdentity = json.getString("publicIdentity"),
                fingerprint = json.getString("fingerprint"),
                createdAtMs = System.currentTimeMillis(),
            )
            val updated = content.copy(identities = content.identities + identity)
            val encoded = VaultSchema.encode(updated)
            val file = store.read() ?: throw IllegalStateException("no vault")
            store.write(TextVaultBridge.saveVault(password, file, encoded))
            content = updated
            _state.update { it.copy(identities = updated.identities) }
        }
    }

    /**
     * Adds a contact to the open slot. The caller must already have
     * confirmed the fingerprint through another channel; the stored
     * fingerprint is recomputed from the public identity here.
     */
    fun addContact(name: String, publicIdentity: String) {
        if (name.isBlank() || _state.value.busy || !_state.value.unlocked) return
        runOperation {
            val fingerprint = TextVaultBridge.identityFingerprint(publicIdentity.trim())
            val contact = VaultContact(
                name.trim(), publicIdentity.trim(), fingerprint,
                System.currentTimeMillis(),
            )
            val updated = content.copy(contacts = content.contacts + contact)
            val encoded = VaultSchema.encode(updated)
            val file = store.read() ?: throw IllegalStateException("no vault")
            store.write(TextVaultBridge.saveVault(password, file, encoded))
            content = updated
            _state.update { it.copy(contacts = updated.contacts) }
        }
    }

    fun deleteIdentity(index: Int) {
        persist(content.copy(identities = content.identities.filterIndexed { i, _ -> i != index }))
    }

    fun deleteContact(index: Int) {
        persist(content.copy(contacts = content.contacts.filterIndexed { i, _ -> i != index }))
    }

    /**
     * Wraps one sensitive entry under an extra Argon2id password
     * (3DNT1). The slot then holds only the wrapped form.
     */
    fun wrapEntry(index: Int, itemPassword: String) {
        val entry = content.entries.getOrNull(index) ?: return
        if (entry.wrapped || itemPassword.isEmpty() || _state.value.busy) return
        runOperation {
            val sealed = TextVaultBridge.sealText(itemPassword, entry.secret)
            val updated = content.copy(entries = content.entries.mapIndexed { i, e ->
                if (i == index) e.copy(secret = sealed, wrapped = true) else e
            })
            val encoded = VaultSchema.encode(updated)
            val file = store.read() ?: throw IllegalStateException("no vault")
            store.write(TextVaultBridge.saveVault(password, file, encoded))
            content = updated
            _state.update { it.copy(entries = updated.entries) }
        }
    }

    /** Deletes the vault and every device-bound key; used on recreate. */
    fun deleteVault() {
        if (_state.value.busy) return
        runOperation {
            store.deleteVault()
            device = null
            content = VaultSlotContent()
            password = ""
            _state.update { VaultUiState(exists = false) }
        }
    }

    /**
     * Password backup export (3DNE1 mode 2). The backup password must
     * be at least 6 words; device-bound keys are never in the payload
     * (the UI shows that notice before export).
     */
    fun export(exportPassword: String) {
        if (_state.value.busy || !_state.value.unlocked) return
        if (exportPassword.trim().split(Regex("[-\\s]+")).count { it.isNotEmpty() } < 6) {
            _state.update { it.copy(showError = true) }
            return
        }
        runOperation {
            val payload = VaultSchema.encode(content)
            val text = TextVaultBridge.sealExportPassword(exportPassword, payload)
            _state.update { it.copy(exportText = text, exportFileName = "vault backup.txt") }
        }
    }

    /**
     * Signed export to a contact (3DNE1 mode 1), signed by the first
     * identity of the open slot. Device-bound keys are excluded.
     */
    fun exportToContact(contact: VaultContact, selectedIndices: Set<Int> = emptySet()) {
        // P0-1: never send the whole slot. Only explicitly selected
        // entries, never identities or contacts.
        if (selectedIndices.isEmpty()) { _state.update { it.copy(showError = true) }; return }
        val sender = content.identities.firstOrNull()
        if (_state.value.busy || !_state.value.unlocked || (sender == null && device == null)) {
            _state.update { it.copy(showError = true) }
            return
        }
        runOperation {
            val payload = contactExportPayload(content, selectedIndices)
            val text = if (sender != null) {
                TextVaultBridge.sealExportRecipient(sender, contact.publicIdentity, payload)
            } else {
                TextVaultBridge.sealExportFromDevice(device!!, contact.publicIdentity, payload)
            }
            _state.update { it.copy(exportText = text, exportFileName = exportFileNameFor(contact.name)) }
        }
    }

    /**
     * Opens an encrypted export and stages a preview of names, types
     * and fingerprints only. Accepts 3DNE1 (recipient mode tried
     * against the open slot identities, password mode under the
     * export password) and legacy 3DNT1/PCTX1 vault exports. Nothing
     * is saved until [confirmImport]; the other slot is never touched
     * and existing items are never replaced.
     */
    fun previewImport(exportText: String, exportPassword: String) {
        if (_state.value.busy || !_state.value.unlocked || exportText.isBlank()) return
        runOperation {
            val text = exportText.trim()
            var senderFingerprint = ""
            val payload = when {
                text.startsWith("3DNE1:") -> when (TextVaultBridge.exportMode(text)) {
                    1L, 3L -> {
                        var opened: String? = null
                        for (identity in content.identities) {
                            try {
                                val json = JSONObject(
                                    TextVaultBridge.openExportRecipient(identity, text),
                                )
                                senderFingerprint = json.getString("senderFingerprint")
                                opened = json.getString("payload")
                                break
                            } catch (e: Exception) {
                                // Try the next identity of the open slot.
                            }
                        }
                        if (opened == null && device != null) {
                            try {
                                val json = JSONObject(
                                    TextVaultBridge.openExportWithDevice(device!!, text),
                                )
                                senderFingerprint = json.getString("senderFingerprint")
                                opened = json.getString("payload")
                            } catch (e: Exception) {
                                // Not addressed to this device identity.
                            }
                        }
                        opened ?: throw IllegalStateException("no identity opens export")
                    }
                    else -> TextVaultBridge.openExportPassword(exportPassword, text)
                }
                else -> TextVaultBridge.openText(exportPassword, text)
            }
            val decoded = VaultSchema.decode(payload)
            if (senderFingerprint.isNotEmpty() &&
                (decoded.identities.isNotEmpty() || decoded.contacts.isNotEmpty())
            ) throw IllegalStateException("contact export must not carry identities")
            val entries = decoded.entries.filter { entry ->
                entry.name.isNotBlank() && entry.secret.isNotEmpty() &&
                    (entry.type == VaultEntry.TYPE_PASSWORD || entry.type == VaultEntry.TYPE_FILE_KEY)
            }
            val identities = decoded.identities.map { identity ->
                val json = JSONObject(TextVaultBridge.publicIdentityFor(identity))
                identity.copy(
                    publicIdentity = json.getString("publicIdentity"),
                    fingerprint = json.getString("fingerprint"),
                )
            }
            val contacts = decoded.contacts.map { contact ->
                contact.copy(
                    fingerprint = TextVaultBridge.identityFingerprint(contact.publicIdentity),
                )
            }
            if (entries.isEmpty() && identities.isEmpty() && contacts.isEmpty()) {
                throw IllegalStateException("empty import")
            }
            pendingImport = VaultSlotContent(entries, identities, contacts)
            val lines = entries.map { it.name + " \u00b7 " + it.type } +
                identities.map { it.name + " \u00b7 " + it.fingerprint } +
                contacts.map { it.name + " \u00b7 " + it.fingerprint }
            _state.update {
                it.copy(importPreview = lines, importSenderFingerprint = senderFingerprint)
            }
        }
    }

    fun confirmImport() {
        val pending = pendingImport ?: return
        pendingImport = null
        _state.update { it.copy(importPreview = null, importSenderFingerprint = "") }
        // Merge into the open slot only; exact duplicates and name
        // conflicts are skipped, never replaced without consent.
        val entryNames = content.entries.map { it.name }.toSet()
        val identityPrints = content.identities.map { it.fingerprint }.toSet()
        val contactPrints = content.contacts.map { it.fingerprint }.toSet()
        persist(
            content.copy(
                entries = content.entries + pending.entries.filter { it.name !in entryNames },
                identities = content.identities +
                    pending.identities.filter { it.fingerprint !in identityPrints },
                contacts = content.contacts +
                    pending.contacts.filter { it.fingerprint !in contactPrints },
            ),
        )
    }

    fun cancelImport() {
        pendingImport = null
        _state.update { it.copy(importPreview = null, importSenderFingerprint = "") }
    }

    fun clearExport() {
        _state.update { it.copy(exportText = "", exportFileName = "vault backup.txt") }
    }

    fun dismissError() {
        _state.update { it.copy(showError = false) }
    }

    fun lock() {
        generation++; operationJob?.cancel(); operationJob = null
        pendingImport = null
        device = null
        content = VaultSlotContent()
        TextVaultBridge.clearVaultKeyfile()
        password = ""
        _state.value = VaultUiState(exists = store.exists())
    }

    private fun runOperation(block: suspend () -> Unit) {
        touch()
        _state.update { it.copy(busy = true, showError = false) }
        val gen = generation
        operationJob = viewModelScope.launch {
            val started = System.currentTimeMillis()
            try {
                block()
                if (gen != generation) return@launch
                _state.update {
                    it.copy(busy = false, lastElapsedMs = System.currentTimeMillis() - started)
                }
            } catch (e: Exception) {
                if (gen != generation) return@launch
                _state.update { it.copy(busy = false, showError = true) }
            }
            touch()
        }
    }

    companion object {
        fun encodeEntries(entries: List<VaultEntry>): String =
            VaultSchema.encode(VaultSlotContent(entries = entries))

        fun contactExportPayload(content: VaultSlotContent, selected: Set<Int>): String =
            VaultSchema.encode(VaultSlotContent(entries =
                content.entries.filterIndexed { i, _ -> i in selected }))

        fun decodeEntries(text: String): List<VaultEntry> = VaultSchema.decode(text).entries

        // Plausible ordinary content for the decoy slot, so opening it
        // looks like a normal small vault rather than an empty shell.
        fun decoyEntries(): List<VaultEntry> = listOf(
            VaultEntry("Wi-Fi home", "home-network-2026"),
            VaultEntry("Email recovery", "blue-river-42"),
            VaultEntry("Shopping account", "market-list-7"),
        )
    }
}

/**
 * Suggested file name for a signed export: "<contact> backup.txt" so
 * it is clear whose file it is. The contact name is untrusted input:
 * path separators, control and bidi characters are replaced, length
 * is capped, and an empty result falls back to "vault backup.txt".
 */
internal fun exportFileNameFor(contactName: String): String {
    val cleaned = contactName
        .map { c ->
            if (c == '/' || c == '\\' || c.isISOControl() ||
                c in '\u202A'..'\u202E' || c in '\u2066'..'\u2069'
            ) '-' else c
        }
        .joinToString("")
        .trim()
        .trim('.')
        .take(80)
        .trim()
    return if (cleaned.isEmpty()) "vault backup.txt" else "$cleaned backup.txt"
}
