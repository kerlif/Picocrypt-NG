package io.github.picocrypt_ng.picocrypt_ng.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.picocrypt_ng.picocrypt_ng.DiagnosticLog
import io.github.picocrypt_ng.picocrypt_ng.R

/**
 * Experimental diagnostic log on the Files page: stage codes and exception
 * types for the file-copy path, so a copy failure can be traced on device.
 * Entries never contain secrets, file names, paths, or URIs.
 */
@Composable
fun DiagnosticLogCard(modifier: Modifier = Modifier) {
    val lines by DiagnosticLog.lines.collectAsState()
    val clipboard = LocalClipboardManager.current
    Card(modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = "Diagnostic log (experimental)",
                style = MaterialTheme.typography.titleSmall,
            )
            SelectionContainer {
                Text(
                    text = if (lines.isEmpty()) "—" else lines.joinToString("\n"),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                )
            }
            Row {
                TextButton(
                    onClick = { clipboard.setText(AnnotatedString(lines.joinToString("\n"))) },
                    enabled = lines.isNotEmpty(),
                ) {
                    Text(stringResource(R.string.text_copy))
                }
                TextButton(
                    onClick = { DiagnosticLog.clear() },
                    enabled = lines.isNotEmpty(),
                ) {
                    Text(stringResource(R.string.text_clear))
                }
            }
        }
    }
}
