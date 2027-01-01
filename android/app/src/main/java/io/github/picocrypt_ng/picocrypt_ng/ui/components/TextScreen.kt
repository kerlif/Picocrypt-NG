package io.github.picocrypt_ng.picocrypt_ng.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.runtime.rememberCoroutineScope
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
import io.github.picocrypt_ng.picocrypt_ng.TextViewModel
import io.github.picocrypt_ng.picocrypt_ng.VaultViewModel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val IDLE_LOCK_MS = 2 * 60 * 1000L
private const val CLIPBOARD_CLEAR_MS = 60 * 1000L

/**
 * Text tab, layout B: input area above, separate output area below.
 * Copy and share act on the output only, so plaintext and ciphertext are
 * never mixed and the original is never overwritten.
 */
@Composable
fun TextScreen(
    viewModel: TextViewModel = viewModel(),
    vaultViewModel: VaultViewModel = viewModel(),
) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var confirmation by remember { mutableStateOf("") }
    val vaultState by vaultViewModel.state.collectAsState()
    var showVaultPicker by remember { mutableStateOf(false) }
    var showRecipientPicker by remember { mutableStateOf(false) }
    var showKeyPicker by remember { mutableStateOf(false) }

    // FLAG_SECURE for this tab is owned centrally by MainActivity's
    // pager-level decision; this screen must not add or clear it.

    // Lock when the app goes to background.
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) viewModel.lock()
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    // Lock after two idle minutes.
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
        OutlinedTextField(
            value = state.password,
            onValueChange = viewModel::onPasswordChange,
            label = { Text(stringResource(R.string.text_password_label)) },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            enabled = !state.busy,
            modifier = Modifier.fillMaxWidth(),
        )

        // Fills the password from an unlocked vault entry without showing
        // the secret or passing it through the clipboard.
        OutlinedButton(
            onClick = { showVaultPicker = true },
            enabled = !state.busy && vaultState.unlocked && vaultState.entries.isNotEmpty(),
        ) {
            Text(stringResource(R.string.text_from_vault))
        }

        OutlinedTextField(
            value = state.input,
            onValueChange = viewModel::onInputChange,
            label = { Text(stringResource(R.string.text_input_label)) },
            enabled = !state.busy,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 160.dp),
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Button(
                onClick = viewModel::encrypt,
                enabled = !state.busy && state.password.isNotEmpty() && state.input.isNotEmpty(),
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_encrypt)) }
            Button(
                onClick = {
                    when {
                        state.input.trim().startsWith("3DNR1:") ->
                            viewModel.decryptRecipient(
                                vaultState.identities, vaultState.contacts,
                                vaultViewModel.deviceKeys(),
                            )
                        state.input.trim().startsWith("3DNK1:") ->
                            viewModel.decryptSymmetric(vaultState.entries.filter { it.isFileKey })
                        else -> viewModel.decrypt()
                    }
                },
                enabled = !state.busy && state.input.isNotEmpty() &&
                    (state.password.isNotEmpty() || vaultState.unlocked),
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_decrypt)) }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedButton(
                onClick = { showRecipientPicker = true },
                enabled = !state.busy && state.input.isNotEmpty() && vaultState.unlocked &&
                    (vaultState.identities.isNotEmpty() || vaultState.deviceIdentity != null) &&
                        vaultState.contacts.isNotEmpty(),
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_to_recipient)) }
            OutlinedButton(
                onClick = { showKeyPicker = true },
                enabled = !state.busy && state.input.isNotEmpty() && vaultState.unlocked &&
                    vaultState.entries.any { it.isFileKey },
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_with_key)) }
        }
        if (vaultState.unlocked &&
            ((vaultState.identities.isEmpty() && vaultState.deviceIdentity == null) ||
                vaultState.contacts.isEmpty())
        ) {
            Text(stringResource(R.string.text_need_vault))
        }

        if (state.busy) {
            CircularProgressIndicator()
        }

        when (state.senderStatus) {
            1 -> Text(stringResource(R.string.text_sender_trusted, state.senderName))
            2 -> Text(stringResource(R.string.text_sender_untrusted))
        }

        OutlinedTextField(
            value = state.output,
            onValueChange = {},
            label = { Text(stringResource(R.string.text_output_label)) },
            readOnly = true,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 160.dp),
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(
                onClick = {
                    copySensitive(context, state.output)
                    scope.launch {
                        delay(CLIPBOARD_CLEAR_MS)
                        clearClipboardIfUnchanged(context, state.output)
                    }
                },
                enabled = !state.busy && state.output.isNotEmpty(),
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_copy)) }
            OutlinedButton(
                onClick = {
                    pasteText(context)?.let(viewModel::onInputChange)
                },
                enabled = !state.busy,
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_paste)) }
            OutlinedButton(
                onClick = { shareText(context, state.output) },
                enabled = !state.busy && state.output.isNotEmpty(),
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_share)) }
            OutlinedButton(
                onClick = viewModel::clear,
                enabled = !state.busy,
                modifier = Modifier.weight(1f),
            ) { Text(stringResource(R.string.text_clear)) }
        }

        state.lastElapsedMs?.let { elapsed ->
            Text(stringResource(R.string.text_elapsed_ms, elapsed))
        }
    }

    if (showVaultPicker) {
        AlertDialog(
            onDismissRequest = { showVaultPicker = false },
            title = { Text(stringResource(R.string.text_from_vault)) },
            text = {
                Column {
                    vaultState.entries.forEach { entry ->
                        TextButton(onClick = {
                            viewModel.onPasswordFromVault(entry.secret)
                            showVaultPicker = false
                        }) {
                            Text(entry.name)
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showVaultPicker = false }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }


    if (showRecipientPicker) {
        AlertDialog(
            onDismissRequest = { showRecipientPicker = false },
            title = { Text(stringResource(R.string.text_recipient_pick)) },
            text = {
                Column {
                    vaultState.contacts.forEach { contact ->
                        TextButton(onClick = {
                            val sender = vaultState.identities.firstOrNull()
                            if (sender != null) {
                                viewModel.encryptToRecipient(sender, contact)
                            } else {
                                vaultViewModel.deviceKeys()?.let { device ->
                                    viewModel.encryptToRecipientFromDevice(device, contact)
                                }
                            }
                            showRecipientPicker = false
                        }) { Text(contact.name) }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showRecipientPicker = false }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }

    if (showKeyPicker) {
        AlertDialog(
            onDismissRequest = { showKeyPicker = false },
            title = { Text(stringResource(R.string.text_key_pick)) },
            text = {
                Column {
                    vaultState.entries.filter { it.isFileKey }.forEach { entry ->
                        TextButton(onClick = {
                            viewModel.encryptSymmetric(entry)
                            showKeyPicker = false
                        }) { Text(entry.name) }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showKeyPicker = false }) {
                    Text(stringResource(R.string.text_cancel))
                }
            },
        )
    }

    if (state.needsPasswordConfirm) {
        AlertDialog(
            onDismissRequest = viewModel::dismissPasswordConfirm,
            title = { Text(stringResource(R.string.text_confirm_title)) },
            text = {
                OutlinedTextField(
                    value = confirmation,
                    onValueChange = { confirmation = it },
                    label = { Text(stringResource(R.string.text_password_label)) },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.confirmPasswordAndEncrypt(confirmation)
                    confirmation = ""
                }) { Text(stringResource(R.string.text_encrypt)) }
            },
            dismissButton = {
                TextButton(onClick = {
                    viewModel.dismissPasswordConfirm()
                    confirmation = ""
                }) { Text(stringResource(R.string.text_cancel)) }
            },
        )
    }

    if (state.showError) {
        AlertDialog(
            onDismissRequest = viewModel::dismissError,
            title = { Text(stringResource(R.string.text_error_title)) },
            text = { Text(stringResource(R.string.text_error_body)) },
            confirmButton = {
                TextButton(onClick = viewModel::dismissError) {
                    Text(stringResource(R.string.text_ok))
                }
            },
        )
    }
}

private fun copySensitive(context: Context, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(context.getString(R.string.text_clipboard_label), text)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
    }
    clipboard.setPrimaryClip(clip)
}

private fun clearClipboardIfUnchanged(context: Context, expected: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val current = clipboard.primaryClip
        ?.takeIf { it.itemCount > 0 }
        ?.getItemAt(0)?.text?.toString()
    if (current == expected) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}

private fun pasteText(context: Context): String? {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    return clipboard.primaryClip
        ?.takeIf { it.itemCount > 0 }
        ?.getItemAt(0)?.coerceToText(context)?.toString()
}

private fun shareText(context: Context, text: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, null))
}
