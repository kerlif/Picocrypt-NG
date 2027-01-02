package io.github.picocrypt_ng.picocrypt_ng.ui.components

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import io.github.picocrypt_ng.picocrypt_ng.AppLock
import io.github.picocrypt_ng.picocrypt_ng.ClipboardClearer
import io.github.picocrypt_ng.picocrypt_ng.R
import io.github.picocrypt_ng.picocrypt_ng.DeviceIdentity
import io.github.picocrypt_ng.picocrypt_ng.VaultViewModel
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.runtime.rememberCoroutineScope
import io.github.picocrypt_ng.picocrypt_ng.TextVaultBridge
import io.github.picocrypt_ng.picocrypt_ng.VaultPassphrase
import org.json.JSONObject
import kotlinx.coroutines.delay

private const val IDLE_LOCK_MS = 2 * 60 * 1000L

// An export is small text; refuse oversized import files outright.
private const val MAX_IMPORT_FILE_BYTES = 4 * 1024 * 1024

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
    val identityCopyLabel = stringResource(R.string.identity_copy_public)
    val exportLabel = stringResource(R.string.vault_export_label)
    val generatedCopyLabel = stringResource(R.string.vault_copy_generated_passphrase)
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
    var generatedPassphraseCopied by remember { mutableStateOf(false) }
    var identityName by remember { mutableStateOf("") }
    var showAddContact by remember { mutableStateOf(false) }
    var contactName by remember { mutableStateOf("") }
    var contactPublic by remember { mutableStateOf("") }
    var contactFingerprint by remember { mutableStateOf("") }
    var contactSuggestedName by remember { mutableStateOf("") }
    var contactVerifying by remember { mutableStateOf(false) }
    var contactError by remember { mutableStateOf(false) }
    var exportFileError by remember { mutableStateOf(false) }
    var importFileError by remember { mutableStateOf(false) }
    val screenScope = rememberCoroutineScope()

    // Save the encrypted export to a user-chosen file (SAF). The text
    // is read from the ViewModel in the callback, not captured here:
    // it survives recreation while the picker is open, and an empty
    // value means the vault locked meanwhile, so nothing is written.
    val exportSaveLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain"),
    ) { uri: Uri? ->
        if (uri != null) {
            val text = viewModel.state.value.exportText
            if (text.isEmpty()) {
                exportFileError = true
            } else {
                screenScope.launch {
                    val saved = withContext(Dispatchers.IO) {
                        runCatching {
                            context.contentResolver.openOutputStream(uri, "wt")?.use {
                                it.write(text.toByteArray(Charsets.UTF_8))
                            } ?: throw IllegalStateException("no output stream")
                        }.isSuccess
                    }
                    if (saved) {
                        exportFileError = false
                        viewModel.clearExport()
                    } else {
                        exportFileError = true
                    }
                }
            }
        }
    }

    // Load an export file into the import field; the password and
    // preview/confirm flow below stay exactly as for pasted text.
    val importFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) {
            screenScope.launch {
                val text = withContext(Dispatchers.IO) {
                    runCatching { readBoundedText(context, uri) }.getOrNull()
                }
                if (text.isNullOrBlank()) {
                    importFileError = true
                } else {
                    importFileError = false
                    importText = text.trim()
                }
            }
        }
    }

    // FLAG_SECURE for this tab is owned centrally by MainActivity's
    // pager-level decision; this screen must not add or clear it.
    LaunchedEffect(Unit) { viewModel.refreshExists() }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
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
                    onValueChange = {
                        password = it
                        generatedPassphraseCopied = false
                    },
                    label = { Text(stringResource(R.string.vault_password_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = confirmation,
                    onValueChange = {
                        confirmation = it
                        generatedPassphraseCopied = false
                    },
                    label = { Text(stringResource(R.string.vault_confirm_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
                    singleLine = true,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    onClick = {
                        generatedPassphrase = VaultPassphrase.generate()
                        password = generatedPassphrase
                        confirmation = generatedPassphrase
                        generatedPassphraseCopied = false
                    },
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(stringResource(R.string.vault_generate_passphrase))
                }
                // Copy appears only for the system-generated words and
                // only while both fields still hold them exactly, so an
                // edited password can never copy a stale passphrase.
                if (generatedPassphrase.isNotEmpty() &&
                    password == generatedPassphrase &&
                    confirmation == generatedPassphrase
                ) {
                    Text(generatedPassphrase)
                    Text(stringResource(R.string.vault_generated_hint))
                    OutlinedButton(
                        onClick = {
                            ClipboardClearer.copySensitive(
                                context,
                                generatedCopyLabel,
                                generatedPassphrase,
                            )
                            generatedPassphraseCopied = true
                        },
                        enabled = !state.busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.vault_copy_generated_passphrase))
                    }
                    if (generatedPassphraseCopied) {
                        Text(stringResource(R.string.vault_generated_copied))
                    }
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
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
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
                            generatedPassphraseCopied = false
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
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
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
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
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
                            onClick = {
                                ClipboardClearer.copySensitive(
                                    context,
                                    identityCopyLabel,
                                    deviceInfo.publicIdentity,
                                )
                            },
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
                            onClick = {
                                ClipboardClearer.copySensitive(
                                    context,
                                    identityCopyLabel,
                                    identity.publicIdentity,
                                )
                            },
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
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        readOnly = true,
                        maxLines = 4,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 120.dp),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedButton(
                            onClick = {
                                ClipboardClearer.copySensitive(
                                    context,
                                    exportLabel,
                                    state.exportText,
                                )
                                viewModel.clearExport()
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(stringResource(R.string.text_copy))
                        }
                        OutlinedButton(
                            onClick = {
                                exportFileError = false
                                // Picker stops this activity; exempt it
                                // from the background lock (60 s window).
                                AppLock.expectPicker()
                                exportSaveLauncher.launch(state.exportFileName)
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(stringResource(R.string.vault_export_save_file))
                        }
                    }
                    if (exportFileError) {
                        Text(stringResource(R.string.error_operation_failed))
                    }
                }
            }
        }

        state.lastElapsedMs?.let { elapsed ->
            Text(stringResource(R.string.text_elapsed_ms, elapsed))
        }
    }


    if (showAddContact) {
        AlertDialog(
            onDismissRequest = { if (!contactVerifying) showAddContact = false },
            title = { Text(stringResource(R.string.contact_add)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(stringResource(R.string.contact_paste_hint))
                    OutlinedTextField(
                        value = contactPublic,
                        onValueChange = { contactPublic = it },
                        label = { Text(stringResource(R.string.identity_copy_public)) },
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        enabled = !contactVerifying,
                        maxLines = 4,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 120.dp),
                    )
                    OutlinedTextField(
                        value = contactName,
                        onValueChange = { contactName = it },
                        label = { Text(stringResource(R.string.contact_name)) },
                        enabled = !contactVerifying,
                        singleLine = true,
                    )
                    if (contactError) {
                        Text(stringResource(R.string.error_operation_failed))
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        contactVerifying = true
                        contactError = false
                        // Screen scope, not dialog scope: closing the
                        // dialog must not cancel verification, and the
                        // dialog stays open until the result returns.
                        screenScope.launch {
                            try {
                                val json = JSONObject(
                                    withContext(Dispatchers.IO) {
                                        TextVaultBridge.identityInfo(contactPublic.trim())
                                    },
                                )
                                contactFingerprint = json.getString("fingerprint")
                                contactSuggestedName = json.optString("name")
                                showAddContact = false
                            } catch (e: Exception) {
                                contactFingerprint = ""
                                contactError = true
                            } finally {
                                contactVerifying = false
                            }
                        }
                    },
                    enabled = contactPublic.isNotBlank() && !contactVerifying,
                ) { Text(stringResource(R.string.text_ok)) }
            },
            dismissButton = {
                TextButton(
                    onClick = { showAddContact = false },
                    enabled = !contactVerifying,
                ) {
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
                            enabled = false, // P0-1 disabled until entry selection UI exists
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
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                    ),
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
                    enabled = VaultPassphrase.isAcceptableExportPassword(exportPassword),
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
                    // Cap the paste field height with internal scrolling:
                    // a long export code must not push the password field
                    // off screen and hide why the import fails.
                    OutlinedTextField(
                        value = importText,
                        onValueChange = { importText = it },
                        label = { Text(stringResource(R.string.vault_import_text)) },
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                        maxLines = 4,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 120.dp),
                    )
                    OutlinedButton(
                        onClick = {
                            importFileError = false
                            AppLock.expectPicker()
                            importFileLauncher.launch(arrayOf("*/*"))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.vault_import_from_file))
                    }
                    if (importFileError) {
                        Text(stringResource(R.string.error_operation_failed))
                    }
                    OutlinedTextField(
                        value = importPassword,
                        onValueChange = { importPassword = it },
                        label = { Text(stringResource(R.string.vault_export_password)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false,
                        ),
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

/**
 * Reads a picked import file as UTF-8 text, refusing anything over
 * [MAX_IMPORT_FILE_BYTES] instead of loading it whole. Returns null
 * on any failure or oversize; the caller shows a generic error and
 * leaves the pasted-text path available.
 */
private fun readBoundedText(context: Context, uri: Uri): String? {
    val input = context.contentResolver.openInputStream(uri) ?: return null
    input.use {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = it.read(buffer)
            if (read < 0) break
            total += read
            if (total > MAX_IMPORT_FILE_BYTES) return null
            out.write(buffer, 0, read)
        }
        return out.toString(Charsets.UTF_8.name())
    }
}
