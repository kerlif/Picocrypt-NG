package io.github.picocrypt_ng.picocrypt_ng.ui.components

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.picocrypt_ng.picocrypt_ng.AppLock
import io.github.picocrypt_ng.picocrypt_ng.KeyfileInfo
import io.github.picocrypt_ng.picocrypt_ng.MainViewModel
import io.github.picocrypt_ng.picocrypt_ng.Pcv3FactorPolicyIntent
import io.github.picocrypt_ng.picocrypt_ng.R
import io.github.picocrypt_ng.picocrypt_ng.TextVaultBridge
import io.github.picocrypt_ng.picocrypt_ng.VaultContact
import io.github.picocrypt_ng.picocrypt_ng.VaultViewModel
import java.security.MessageDigest
import java.security.SecureRandom
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Streaming SHA-256 and size of a picked file; never loads it whole. */
private fun hashUri(context: Context, uri: Uri): Pair<ByteArray, Long> {
    val digest = MessageDigest.getInstance("SHA-256")
    var size = 0L
    context.contentResolver.openInputStream(uri)?.use { input ->
        val buffer = ByteArray(64 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            digest.update(buffer, 0, read)
            size += read
        }
    } ?: throw IllegalStateException("unreadable")
    return digest.digest() to size
}

private fun readTextUri(context: Context, uri: Uri): String {
    val bytes = context.contentResolver.openInputStream(uri)?.use { input ->
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            out.write(buffer, 0, read)
            if (out.size() > 64 * 1024) throw IllegalStateException("too large")
        }
        out.toByteArray()
    } ?: throw IllegalStateException("unreadable")
    return bytes.toString(Charsets.UTF_8).trim()
}

private fun displaySize(context: Context, uri: Uri): Long {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)
        ?.use { cursor ->
            if (cursor.moveToFirst() && !cursor.isNull(0)) return cursor.getLong(0)
        }
    return -1L
}

private fun displayName(context: Context, uri: Uri): String {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        ?.use { cursor ->
            if (cursor.moveToFirst()) {
                val name = cursor.getString(0)
                if (!name.isNullOrBlank()) return name
            }
        }
    return "file"
}

/**
 * File signature (3DNS1) and send-file-to-recipient card.
 *
 * Signing hashes the picked file streaming and signs hash+size with
 * the open slot's first portable identity, or its device identity
 * when there is none; the signature is saved as a separate file and
 * the filename is never signed. Verification reports trusted (the
 * fingerprint is a contact or an own identity), valid-but-unknown,
 * or invalid.
 *
 * Sending generates a fresh key for that file only, arms it in
 * memory as the keyfile (core keyfile only, no password, no temp
 * file), and after the user encrypts and saves the .pcv wraps the
 * key in signed 3DNE1 with the .pcv SHA-256. Receiving verifies the
 * sender signature and the hash match before arming the key, and
 * saves it in the vault only on the explicit save button.
 */
@Composable
fun FileExchangeCard(mainViewModel: MainViewModel) {
    val vaultViewModel: VaultViewModel = viewModel()
    val vaultState by vaultViewModel.state.collectAsState()
    val formData by mainViewModel.formState.collectAsState()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var busy by remember { mutableStateOf(false) }
    var resultText by remember { mutableStateOf("") }
    var showContacts by remember { mutableStateOf(false) }
    var pendingSaveText by remember { mutableStateOf("") }
    var pendingSaveName by remember { mutableStateOf("file") }
    var signUri by remember { mutableStateOf<Uri?>(null) }
    var signName by remember { mutableStateOf("") }
    var signSize by remember { mutableStateOf(-1L) }
    var verifyDataUri by remember { mutableStateOf<Uri?>(null) }
    var verifyDataName by remember { mutableStateOf("") }
    var verifyDataSize by remember { mutableStateOf(-1L) }
    var verifySigUri by remember { mutableStateOf<Uri?>(null) }
    var verifySigName by remember { mutableStateOf("") }
    var receiveWrappedUri by remember { mutableStateOf<Uri?>(null) }
    var receiveWrappedName by remember { mutableStateOf("") }
    var receivePcvUri by remember { mutableStateOf<Uri?>(null) }
    var receivePcvName by remember { mutableStateOf("") }
    var receivePcvSize by remember { mutableStateOf(-1L) }
    var pendingSendKey by remember { mutableStateOf<ByteArray?>(null) }
    var pendingSendContact by remember { mutableStateOf<VaultContact?>(null) }
    var receivedKeyBase64 by remember { mutableStateOf("") }
    var receivedSenderName by remember { mutableStateOf("") }
    var showReceiveChoice by remember { mutableStateOf(false) }

    val needVaultText = stringResource(R.string.file_exchange_need_vault)
    val errorText = stringResource(R.string.file_exchange_error)
    val verifyTrustedFmt = stringResource(R.string.file_verify_trusted)
    val verifyUnknownFmt = stringResource(R.string.file_verify_unknown)
    val verifyInvalidText = stringResource(R.string.file_verify_invalid)
    val sendReadyFmt = stringResource(R.string.file_send_ready)
    val sendWrappedText = stringResource(R.string.file_send_wrapped, ".pcv")
    val receiveTrustedFmt = stringResource(R.string.file_receive_trusted)
    val receiveUnknownFmt = stringResource(R.string.file_receive_unknown)
    val receiveMismatchText = stringResource(R.string.file_receive_mismatch, ".pcv")
    val receiveArmedText = stringResource(R.string.file_receive_armed, ".pcv")

    fun trustedName(fingerprint: String): String? {
        vaultState.contacts.firstOrNull { it.fingerprint == fingerprint }
            ?.let { return it.name }
        vaultState.identities.firstOrNull { it.fingerprint == fingerprint }
            ?.let { return it.name }
        if (vaultState.deviceIdentity?.fingerprint == fingerprint) {
            return vaultState.deviceIdentity?.fingerprint
        }
        return null
    }

    fun armKeyfile(key: ByteArray, label: String): Boolean {
        if (formData.keyfileFilenames.any { it.internalPath == VAULT_KEYFILE_SENTINEL }) {
            return false
        }
        val selection = formData.selectionGeneration
        val mutation = mainViewModel.beginKeyfileMutation(selection) ?: return false
        val armed = TextVaultBridge.setVaultKeyfile(key.copyOf())
        mainViewModel.finishKeyfileMutation(
            selection, mutation,
            added = if (armed) KeyfileInfo(VAULT_KEYFILE_SENTINEL, label) else null,
        )
        if (armed) {
            mainViewModel.updatePasswords(CharArray(0), CharArray(0))
            mainViewModel.setPcv3FactorPolicy(Pcv3FactorPolicyIntent.KEYFILES_ONLY)
        }
        return armed
    }

    val saveTextLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri ->
        if (uri != null && pendingSaveText.isNotEmpty()) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(pendingSaveText.toByteArray(Charsets.UTF_8))
                }
                if (pendingSaveName.endsWith(".3dne.txt")) {
                    pendingSendKey?.fill(0)
                    pendingSendKey = null
                    pendingSendContact = null
                    resultText = sendWrappedText
                }
            } catch (e: Exception) {
                resultText = errorText
            }
            pendingSaveText = ""
        }
    }

    fun launchSave(text: String, name: String) {
        pendingSaveText = text
        pendingSaveName = name
        AppLock.expectPicker()
        saveTextLauncher.launch(name)
    }

    // Pickers only record the choice and return to the card; execution
    // is a separate explicit button. Chaining a second picker from a
    // result callback lost the first choice on device (verify always
    // reported invalid for a correct pair).
    val signPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            signUri = uri
            signName = displayName(context, uri)
            signSize = displaySize(context, uri)
        }
    }

    fun executeSign() {
        val uri = signUri ?: return
        busy = true
        scope.launch {
            try {
                val (hash, size) = withContext(Dispatchers.IO) { hashUri(context, uri) }
                val identity = vaultState.identities.firstOrNull()
                val device = vaultViewModel.deviceKeys()
                val signature = when {
                    identity != null -> TextVaultBridge.signFileHash(identity, hash, size)
                    device != null -> TextVaultBridge.signFileHashFromDevice(device, hash, size)
                    else -> throw IllegalStateException("no identity")
                }
                launchSave(signature, "$signName.3dns.txt")
            } catch (e: Exception) {
                resultText = errorText
            } finally {
                busy = false
            }
        }
    }

    val verifySignaturePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            verifySigUri = uri
            verifySigName = displayName(context, uri)
        }
    }

    val verifyDataPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            verifyDataUri = uri
            verifyDataName = displayName(context, uri)
            verifyDataSize = displaySize(context, uri)
            verifySigUri = null
            verifySigName = ""
        }
    }

    fun executeVerify() {
        val dataUri = verifyDataUri ?: return
        val sigUri = verifySigUri ?: return
        busy = true
        scope.launch {
            try {
                val signature = withContext(Dispatchers.IO) { readTextUri(context, sigUri) }
                val (hash, size) = withContext(Dispatchers.IO) { hashUri(context, dataUri) }
                val json = JSONObject(TextVaultBridge.verifyFileHash(signature, hash, size))
                val fingerprint = json.getString("fingerprint")
                val trusted = trustedName(fingerprint)
                resultText = if (trusted != null) {
                    String.format(verifyTrustedFmt, trusted)
                } else {
                    String.format(verifyUnknownFmt, fingerprint)
                }
            } catch (e: Exception) {
                resultText = verifyInvalidText
            } finally {
                busy = false
            }
        }
    }

    val wrapPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        val key = pendingSendKey
        val contact = pendingSendContact
        if (uri != null && key != null && contact != null) {
            busy = true
            scope.launch {
                try {
                    val (hash, size) = withContext(Dispatchers.IO) { hashUri(context, uri) }
                    val identity = vaultState.identities.firstOrNull()
                    val device = vaultViewModel.deviceKeys()
                    val wrapped = when {
                        identity != null -> TextVaultBridge.sealFileKey(
                            identity, contact.publicIdentity, key.copyOf(), hash, size,
                        )
                        device != null -> TextVaultBridge.sealFileKeyFromDevice(
                            device, contact.publicIdentity, key.copyOf(), hash, size,
                        )
                        else -> throw IllegalStateException("no identity")
                    }
                    launchSave(wrapped, "${contact.name} file key.3dne.txt")
                } catch (e: Exception) {
                    resultText = errorText
                } finally {
                    busy = false
                }
            }
        }
    }

    val receivePcvPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            receivePcvUri = uri
            receivePcvName = displayName(context, uri)
            receivePcvSize = displaySize(context, uri)
        }
    }

    val receiveWrappedPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            receiveWrappedUri = uri
            receiveWrappedName = displayName(context, uri)
            receivePcvUri = null
            receivePcvName = ""
            receivePcvSize = -1L
        }
    }

    fun executeReceive() {
        val wrappedUri = receiveWrappedUri ?: return
        val pcvUri = receivePcvUri ?: return
        busy = true
        scope.launch {
            try {
                val wrappedText = withContext(Dispatchers.IO) { readTextUri(context, wrappedUri) }
                val (hash, size) = withContext(Dispatchers.IO) { hashUri(context, pcvUri) }
                var opened: JSONObject? = null
                for (identity in vaultState.identities) {
                    try {
                        opened = JSONObject(
                            TextVaultBridge.openFileKey(identity, wrappedText),
                        )
                        break
                    } catch (e: Exception) {
                        // Try the next identity of the open slot.
                    }
                }
                if (opened == null) {
                    val device = vaultViewModel.deviceKeys()
                    if (device != null) {
                        try {
                            opened = JSONObject(
                                TextVaultBridge.openFileKeyWithDevice(
                                    device, wrappedText,
                                ),
                            )
                        } catch (e: Exception) {
                            opened = null
                        }
                    }
                }
                val json = opened ?: throw IllegalStateException("not addressed here")
                val expectedHash = android.util.Base64.decode(
                    json.getString("sha256Base64"), android.util.Base64.NO_WRAP,
                )
                if (!expectedHash.contentEquals(hash) || json.getLong("size") != size) {
                    resultText = receiveMismatchText
                } else {
                    val fingerprint = json.getString("senderFingerprint")
                    val trusted = trustedName(fingerprint)
                    receivedKeyBase64 = json.getString("keyBase64")
                    receivedSenderName = trusted ?: fingerprint
                    resultText = if (trusted != null) {
                        String.format(receiveTrustedFmt, trusted, ".pcv")
                    } else {
                        String.format(receiveUnknownFmt, fingerprint, ".pcv")
                    }
                    showReceiveChoice = true
                }
            } catch (e: Exception) {
                resultText = receiveMismatchText
            } finally {
                busy = false
            }
        }
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = stringResource(R.string.file_exchange_section),
                style = MaterialTheme.typography.titleSmall,
            )
            Text(
                text = stringResource(R.string.file_exchange_hint),
                style = MaterialTheme.typography.bodySmall,
            )
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = {
                    if (!vaultState.unlocked ||
                        (vaultState.identities.isEmpty() && vaultState.deviceIdentity == null)
                    ) {
                        resultText = needVaultText
                    } else {
                        AppLock.expectPicker()
                        signPicker.launch(arrayOf("*/*"))
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            ) { Text(stringResource(R.string.file_sign)) }
            Button(
                onClick = {
                    AppLock.expectPicker()
                    verifyDataPicker.launch(arrayOf("*/*"))
                },
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            ) { Text(stringResource(R.string.file_verify)) }
            Button(
                onClick = {
                    if (!vaultState.unlocked || vaultState.contacts.isEmpty() ||
                        (vaultState.identities.isEmpty() && vaultState.deviceIdentity == null)
                    ) {
                        resultText = needVaultText
                    } else {
                        showContacts = true
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy && pendingSendKey == null,
            ) { Text(stringResource(R.string.file_send_prepare)) }
            if (pendingSendKey != null) {
                Button(
                    onClick = {
                        AppLock.expectPicker()
                        wrapPicker.launch(arrayOf("*/*"))
                    },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                ) { Text(stringResource(R.string.file_send_wrap, ".pcv")) }
            }
            Button(
                onClick = {
                    if (!vaultState.unlocked) {
                        resultText = needVaultText
                    } else {
                        AppLock.expectPicker()
                        receiveWrappedPicker.launch(arrayOf("*/*"))
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                enabled = !busy,
            ) { Text(stringResource(R.string.file_receive)) }
            if (pendingSendKey != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.file_send_steps, ".pcv"),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (signUri != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.file_chosen, signName, signSize),
                    style = MaterialTheme.typography.bodySmall,
                )
                Button(
                    onClick = { executeSign() },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                ) { Text(stringResource(R.string.file_sign_now)) }
            }
            if (verifyDataUri != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.file_chosen, verifyDataName, verifyDataSize),
                    style = MaterialTheme.typography.bodySmall,
                )
                if (verifySigUri == null) {
                    Button(
                        onClick = {
                            AppLock.expectPicker()
                            verifySignaturePicker.launch(arrayOf("*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    ) { Text(stringResource(R.string.file_pick_signature)) }
                } else {
                    Text(
                        text = stringResource(R.string.file_chosen, verifySigName, -1L),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Button(
                        onClick = { executeVerify() },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    ) { Text(stringResource(R.string.file_verify_now)) }
                }
            }
            if (receiveWrappedUri != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.file_chosen, receiveWrappedName, -1L),
                    style = MaterialTheme.typography.bodySmall,
                )
                if (receivePcvUri == null) {
                    Button(
                        onClick = {
                            AppLock.expectPicker()
                            receivePcvPicker.launch(arrayOf("*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    ) { Text(stringResource(R.string.file_pick_pcv, ".pcv")) }
                } else {
                    Text(
                        text = stringResource(R.string.file_chosen, receivePcvName, receivePcvSize),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Button(
                        onClick = { executeReceive() },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                    ) { Text(stringResource(R.string.file_receive_now)) }
                }
            }
        }
    }

    if (showContacts) {
        AlertDialog(
            onDismissRequest = { showContacts = false },
            title = { Text(stringResource(R.string.file_send_pick_contact)) },
            text = {
                Column {
                    vaultState.contacts.forEach { contact ->
                        TextButton(onClick = {
                            showContacts = false
                            val key = ByteArray(32)
                            SecureRandom().nextBytes(key)
                            if (armKeyfile(key, contact.name)) {
                                pendingSendKey = key
                                pendingSendContact = contact
                                resultText = String.format(sendReadyFmt, contact.name, ".pcv")
                            } else {
                                key.fill(0)
                                resultText = errorText
                            }
                        }) { Text(contact.name) }
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { showContacts = false }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }

    if (resultText.isNotEmpty()) {
        AlertDialog(
            onDismissRequest = {
                resultText = ""
                showReceiveChoice = false
                if (!showReceiveChoice) receivedKeyBase64 = ""
            },
            text = { Text(resultText) },
            confirmButton = {
                if (showReceiveChoice && receivedKeyBase64.isNotEmpty()) {
                    Column {
                        TextButton(onClick = {
                            val key = android.util.Base64.decode(
                                receivedKeyBase64, android.util.Base64.NO_WRAP,
                            )
                            val armed = armKeyfile(key, receivedSenderName)
                            key.fill(0)
                            receivedKeyBase64 = ""
                            showReceiveChoice = false
                            resultText = if (armed) receiveArmedText else errorText
                        }) { Text(stringResource(R.string.file_receive_arm)) }
                        TextButton(onClick = {
                            vaultViewModel.addReceivedFileKey(
                                receivedSenderName, receivedKeyBase64,
                            )
                            val key = android.util.Base64.decode(
                                receivedKeyBase64, android.util.Base64.NO_WRAP,
                            )
                            val armed = armKeyfile(key, receivedSenderName)
                            key.fill(0)
                            receivedKeyBase64 = ""
                            showReceiveChoice = false
                            resultText = if (armed) receiveArmedText else errorText
                        }) { Text(stringResource(R.string.file_receive_save_arm)) }
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    resultText = ""
                    showReceiveChoice = false
                    receivedKeyBase64 = ""
                }) { Text(stringResource(R.string.text_cancel)) }
            },
        )
    }
}
