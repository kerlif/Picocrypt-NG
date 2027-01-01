package io.github.picocrypt_ng.picocrypt_ng.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.picocrypt_ng.picocrypt_ng.R
import io.github.picocrypt_ng.picocrypt_ng.AppLock
import io.github.picocrypt_ng.picocrypt_ng.DeviceIdentity
import io.github.picocrypt_ng.picocrypt_ng.VaultViewModel
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberCoroutineScope
import io.github.picocrypt_ng.picocrypt_ng.TextVaultBridge
import io.github.picocrypt_ng.picocrypt_ng.VaultPassphrase
import org.json.JSONObject
import kotlinx.coroutines.delay

private const val IDLE_LOCK_MS = 2 * 60 * 1000L

/**
 * Vault tab. Creation sets both passwords at once (real, plus optional
 * decoy); there is no add-decoy button inside, because that would expose
 * the decoy and could overwrite the real slot. FLAG_SECURE is mandatory,
 * and the vault locks on background or after two idle minutes.
 */
@Composable
fun VaultScreen(viewModel: VaultViewModel = viewModel()) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var decoyPassword by remember { mutableStateOf("") }
    var entryName by remember { mutableStateOf("") }
    var entrySecret by remember { mutableStateOf("") }
    var showExport by remember { mutableStateOf(false) }
    var showImport by remember { mutableStateOf(false) }
    var importText by remember { mutableStateOf("") }
    var importPassword by remember { mutableStateOf("") }
    var exportPassword by remember { mutableStateOf("") }
    var generatedPassphrase by remember { mutableStateOf("") }
    var identityName by remember { mutableStateOf("") }
    var showAddContact by remember { mutableStateOf(false) }
    var contactName by remember { mutableStateOf("") }
    var contactPublic by remember { mutableStateOf("") }
    var contactFingerprint by remember { mutableStateOf("") }
    var contactSuggestedName by remember { mutableStateOf("") }

    val saveExportLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri ->
        if (uri != null && state.exportText.isNotEmpty()) {
            try {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(state.exportText.toByteArray(Charsets.UTF_8))
                }
                viewModel.clearExport()
            } catch (e: Exception) {
                // Generic vault error surfaces on next operation.
            }
        }
    }
    val importFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            try {
                val text = context.contentResolver.openInputStream(uri)?.use { input ->
                    input.readBytes().toString(Charsets.UTF_8)
                } ?: ""
                if (text.isNotBlank()) {
                    viewModel.previewImport(text, importPassword)
                    importPassword = ""
                    showImport = false
                }
            } catch (e: Exception) {
                // Generic vault error surfaces on next operation.
            }
        }
    }

    // FLAG_SECURE for this tab is owned centrally by MainActivity's
    // pager-level decision; this screen must not add or clear it.
    LaunchedEffect(Unit) { viewModel.refreshExists() }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            // A system picker (export save / import file) stops this
            // activity too; locking then would clear the export text
            // before it is written and reject the import preview on
            // return. The picker exemption is consumed on ON_START,
            // so real backgrounding afterwards still locks.
            if (event == Lifecycle.Event.ON_STOP && !AppLock.pickerInFlight()) {
                viewModel.lock()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(Unit) {
        while (true) {
            delay(10_000)
            if (System.currentTimeMillis() - viewModel.lastActivityMs > IDLE_LOCK_MS) {
                viewModel.lock()
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState())
            .imePadding(),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        if (state.busy) {
            CircularProgressIndicator()
        }

        when {
            !state.exists -> {
                Text(stringResource(R.string.vault_create_hint))
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.vault_password_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = confirmation,
                    onValueChange = { confirmation = it },
                    label = { Text(stringResource(R.string.vault_confirm_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = {
                        generatedPassphrase = VaultPassphrase.generate()
                        password = generatedPassphrase
                        confirmation = generatedPassphrase
                    },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.vault_generate_passphrase))
                }
                if (generatedPassphrase.isNotEmpty()) {
                    Text(generatedPassphrase)
                    Text(stringResource(R.string.vault_generated_hint))
                }
                if (password.isNotEmpty() && !VaultPassphrase.isAcceptable(password)) {
                    Text(stringResource(R.string.vault_password_too_short))
                }
                Text(stringResource(R.string.vault_decoy_description))
                OutlinedTextField(
                    value = decoyPassword,
                    onValueChange = { decoyPassword = it },
                    label = { Text(stringResource(R.string.vault_decoy_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        if (password == confirmation && password.isNotEmpty()) {
                            viewModel.create(password, decoyPassword.ifEmpty { null })
                            password = ""
                            confirmation = ""
                            decoyPassword = ""
                            generatedPassphrase = ""
                        }
                    },
                    enabled = !state.busy && VaultPassphrase.isAcceptable(password) && password == confirmation &&
                        (decoyPassword.isEmpty() || VaultPassphrase.isAcceptable(decoyPassword)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.vault_create))
                }
            }

            !state.unlocked -> {
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.vault_password_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        viewModel.unlock(password)
                        password = ""
                    },
                    enabled = !state.busy && password.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.vault_unlock))
                }
            }

            else -> {
                Text(stringResource(R.string.vault_export_hint))
                state.entries.forEachIndexed { index, entry ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(if (entry.isFileKey) entry.name + " · " + stringResource(R.string.vault_filekey_type) else entry.name)
                        TextButton(
                            onClick = { viewModel.deleteEntry(index) },
                            enabled = !state.busy,
                        ) {
                            Text(stringResource(R.string.vault_delete))
                        }
                    }
                }
                OutlinedTextField(
                    value = entryName,
                    onValueChange = { entryName = it },
                    label = { Text(stringResource(R.string.vault_entry_name)) },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = entrySecret,
                    onValueChange = { entrySecret = it },
                    label = { Text(stringResource(R.string.vault_entry_secret)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        viewModel.addEntry(entryName, entrySecret)
                        entryName = ""
                        entrySecret = ""
                    },
                    enabled = !state.busy && entryName.isNotBlank() && entrySecret.isNotEmpty(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.vault_add))
                }
                OutlinedButton(
                    onClick = {
                        viewModel.addFileKey(entryName)
                        entryName = ""
                    },
                    enabled = !state.busy && entryName.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.vault_filekey_generate))
                }
                state.deviceIdentity?.let { deviceInfo ->
                    var protectionLevel by remember { mutableStateOf<DeviceIdentity.Level?>(null) }
                    var protectionFailed by remember { mutableStateOf(false) }
                    var protectionBusy by remember { mutableStateOf(false) }
                    val scope = rememberCoroutineScope()
                    Text(stringResource(R.string.device_identity_section))
                    Text(stringResource(R.string.device_identity_hint))
                    Text(stringResource(R.string.identity_fingerprint) + ": " + deviceInfo.fingerprint)
                    Text(
                        stringResource(
                            when (deviceInfo.level) {
                                DeviceIdentity.Level.STRONGBOX -> R.string.protection_level_strongbox
                                DeviceIdentity.Level.TEE -> R.string.protection_level_tee
                                DeviceIdentity.Level.SOFTWARE -> R.string.protection_level_software
                                DeviceIdentity.Level.UNKNOWN -> R.string.protection_level_unknown
                            },
                        ),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedButton(
                            onClick = { copySensitive(context, deviceInfo.publicIdentity) },
                        ) { Text(stringResource(R.string.identity_copy_public)) }
                        OutlinedButton(
                            onClick = {
                                protectionBusy = true
                                scope.launch {
                                    try {
                                        protectionLevel = viewModel.deviceKeys()
                                            ?.protectionTest()
                                            ?: throw IllegalStateException("no device key")
                                    } catch (e: Exception) {
                                        protectionFailed = true
                                    }
                                    protectionBusy = false
                                }
                            },
                            enabled = !protectionBusy,
                        ) { Text(stringResource(R.string.spike_run)) }
                    }
                    protectionLevel?.let { level ->
                        AlertDialog(
                            onDismissRequest = { protectionLevel = null },
                            title = { Text(stringResource(R.string.protection_result_title)) },
                            text = {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(stringResource(R.string.protection_key_ok))
                                    Text(
                                        stringResource(
                                            when (level) {
                                                DeviceIdentity.Level.STRONGBOX -> R.string.protection_level_strongbox
                                                DeviceIdentity.Level.TEE -> R.string.protection_level_tee
                                                DeviceIdentity.Level.SOFTWARE -> R.string.protection_level_software
                                                DeviceIdentity.Level.UNKNOWN -> R.string.protection_level_unknown
                                            },
                                        ),
                                    )
                                    Text(
                                        stringResource(
                                            when (level) {
                                                DeviceIdentity.Level.STRONGBOX -> R.string.protection_advice_strongbox
                                                DeviceIdentity.Level.TEE -> R.string.protection_advice_tee
                                                DeviceIdentity.Level.SOFTWARE -> R.string.protection_advice_software
                                                DeviceIdentity.Level.UNKNOWN -> R.string.protection_advice_unknown
                                            },
                                        ),
                                    )
                                }
                            },
                            confirmButton = {
                                TextButton(onClick = { protectionLevel = null }) {
                                    Text(stringResource(R.string.text_ok))
                                }
                            },
                        )
                    }
                    if (protectionFailed) {
                        AlertDialog(
                            onDismissRequest = { protectionFailed = false },
                            title = { Text(stringResource(R.string.protection_result_title)) },
                            text = { Text(stringResource(R.string.spike_failed)) },
                            confirmButton = {
                                TextButton(onClick = { protectionFailed = false }) {
                                    Text(stringResource(R.string.text_ok))
                                }
                            },
                        )
                    }
                }
                Text(stringResource(R.string.identity_section))
                Text(stringResource(R.string.identity_hint))
                state.identities.forEachIndexed { index, identity ->
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(identity.name)
                            TextButton(
                                onClick = { viewModel.deleteIdentity(index) },
                                enabled = !state.busy,
                            ) { Text(stringResource(R.string.vault_delete)) }
                        }
                        Text(stringResource(R.string.identity_fingerprint) + ": " + identity.fingerprint)
                        OutlinedButton(
                            onClick = { copySensitive(context, identity.publicIdentity) },
                            enabled = identity.publicIdentity.isNotEmpty(),
                        ) { Text(stringResource(R.string.identity_copy_public)) }
                    }
                }
                OutlinedTextField(
                    value = identityName,
                    onValueChange = { identityName = it },
                    label = { Text(stringResource(R.string.identity_name)) },
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = {
                        viewModel.addIdentity(identityName)
                        identityName = ""
                    },
                    enabled = !state.busy && identityName.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.identity_create)) }

                Text(stringResource(R.string.contact_section))
                state.contacts.forEachIndexed { index, contact ->
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(contact.name)
                            TextButton(
                                onClick = { viewModel.deleteContact(index) },
                                enabled = !state.busy,
                            ) { Text(stringResource(R.string.vault_delete)) }
                        }
                        Text(stringResource(R.string.identity_fingerprint) + ": " + contact.fingerprint)
                    }
                }
                OutlinedButton(
                    onClick = { showAddContact = true },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(stringResource(R.string.contact_add)) }

                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedButton(
                        onClick = { showExport = true },
                        enabled = !state.busy,
                    ) {
                        Text(stringResource(R.string.vault_export))
                    }
                    OutlinedButton(
                        onClick = { showImport = true },
                        enabled = !state.busy,
                    ) {
                        Text(stringResource(R.string.vault_import))
                    }
                    OutlinedButton(onClick = { viewModel.lock() }) {
                        Text(stringResource(R.string.vault_lock))
                    }
                }
                if (state.exportText.isNotEmpty()) {
                    OutlinedTextField(
                        value = state.exportText,
                        onValueChange = {},
                        label = { Text(stringResource(R.string.vault_export_label)) },
                        readOnly = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedButton(
                            onClick = {
                                AppLock.expectPicker()
                                saveExportLauncher.launch(state.exportFileName)
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(stringResource(R.string.vault_export_save_file))
                        }
                        OutlinedButton(
                            onClick = {
                                copySensitive(context, state.exportText)
                                viewModel.clearExport()
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(stringResource(R.string.text_copy))
                        }
                    }
                }
            }
        }

        state.lastElapsedMs?.let { elapsed ->
            Text(stringResource(R.string.text_elapsed_ms, elapsed))
        }
    }


    if (showAddContact) {
        val scope = rememberCoroutineScope()
        AlertDialog(
            onDismissRequest = { showAddContact = false },
            title = { Text(stringResource(R.string.contact_add)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.contact_paste_hint))
                    OutlinedTextField(
                        value = contactPublic,
                        onValueChange = { contactPublic = it },
                        label = { Text(stringResource(R.string.identity_copy_public)) },
                    )
                    OutlinedTextField(
                        value = contactName,
                        onValueChange = { contactName = it },
                        label = { Text(stringResource(R.string.contact_name)) },
                        singleLine = true,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        scope.launch {
                            try {
                                val json = JSONObject(
                                    TextVaultBridge.identityInfo(contactPublic.trim()),
                                )
                                contactFingerprint = json.getString("fingerprint")
                                contactSuggestedName = json.optString("name")
                            } catch (e: Exception) {
                                contactFingerprint = ""
                            }
                        }
                        showAddContact = false
                    },
                    enabled = contactPublic.isNotBlank(),
                ) { Text(stringResource(R.string.text_ok)) }
            },
            dismissButton = {
                TextButton(onClick = { showAddContact = false }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }

    if (contactFingerprint.isNotEmpty()) {
        AlertDialog(
            onDismissRequest = { contactFingerprint = "" },
            title = { Text(stringResource(R.string.contact_confirm_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(contactFingerprint)
                    Text(stringResource(R.string.contact_confirm_hint))
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.addContact(
                        contactName.ifBlank { contactSuggestedName },
                        contactPublic,
                    )
                    contactName = ""
                    contactPublic = ""
                    contactFingerprint = ""
                    contactSuggestedName = ""
                }) { Text(stringResource(R.string.contact_confirm_add)) }
            },
            dismissButton = {
                TextButton(onClick = { contactFingerprint = "" }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }

    if (showExport) {
        AlertDialog(
            onDismissRequest = { showExport = false },
            title = { Text(stringResource(R.string.vault_export)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.vault_export_device_notice))
                    Text(stringResource(R.string.vault_export_words_hint))
                    state.contacts.forEach { contact ->
                        OutlinedButton(
                            onClick = {
                                viewModel.exportToContact(contact)
                                showExport = false
                            },
                            enabled = !state.busy && state.identities.isNotEmpty(),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                stringResource(R.string.vault_export_to_contact) +
                                    ": " + contact.name,
                            )
                        }
                    }
                OutlinedTextField(
                    value = exportPassword,
                    onValueChange = { exportPassword = it },
                    label = { Text(stringResource(R.string.vault_export_password)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.export(exportPassword)
                        exportPassword = ""
                        showExport = false
                    },
                    enabled = exportPassword.isNotEmpty(),
                ) {
                    Text(stringResource(R.string.text_ok))
                }
            },
            dismissButton = {
                TextButton(onClick = { showExport = false }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }


    if (showImport) {
        AlertDialog(
            onDismissRequest = { showImport = false },
            title = { Text(stringResource(R.string.vault_import)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.vault_import_hint))
                    OutlinedTextField(
                        value = importText,
                        onValueChange = { importText = it },
                        label = { Text(stringResource(R.string.vault_import_text)) },
                    )
                    OutlinedButton(
                        onClick = {
                            AppLock.expectPicker()
                            importFileLauncher.launch(arrayOf("text/plain", "*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.vault_import_from_file))
                    }
                    OutlinedTextField(
                        value = importPassword,
                        onValueChange = { importPassword = it },
                        label = { Text(stringResource(R.string.vault_export_password)) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.previewImport(importText, importPassword)
                        importText = ""
                        importPassword = ""
                        showImport = false
                    },
                    enabled = importText.isNotBlank(),
                ) {
                    Text(stringResource(R.string.text_ok))
                }
            },
            dismissButton = {
                TextButton(onClick = { showImport = false }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }

    state.importPreview?.let { preview ->
        AlertDialog(
            onDismissRequest = { viewModel.cancelImport() },
            title = { Text(stringResource(R.string.vault_import_preview_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.importSenderFingerprint.isNotEmpty()) {
                        Text(
                            stringResource(R.string.vault_import_sender) + ": " +
                                state.importSenderFingerprint,
                        )
                    }
                    preview.forEach { line -> Text(line) }
                }
            },
            confirmButton = {
                TextButton(onClick = { viewModel.confirmImport() }) {
                    Text(stringResource(R.string.vault_import_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { viewModel.cancelImport() }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }

    if (state.showError) {
        AlertDialog(
            onDismissRequest = { viewModel.dismissError() },
            title = { Text(stringResource(R.string.text_error_title)) },
            text = { Text(stringResource(R.string.vault_error_body)) },
            confirmButton = {
                TextButton(onClick = { viewModel.dismissError() }) {
                    Text(stringResource(R.string.text_ok))
                }
            },
        )
    }
}

private fun copySensitive(context: Context, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText("vault export", text)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
    }
    clipboard.setPrimaryClip(clip)
}
