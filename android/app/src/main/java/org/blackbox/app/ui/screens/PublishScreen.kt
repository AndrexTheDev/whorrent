package org.blackbox.app.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.blackbox.app.ui.BlackBoxViewModel
import org.blackbox.app.ui.LabelValue
import org.blackbox.app.ui.SectionCard

/**
 * The screen that publishes a content of this node.
 *
 * The screen is the surface of `Engine::publish`: the user picks a file,
 * gives it a title and the words that a blind search should find it by,
 * and the core announces the plan to the directory, hands the slot to the
 * shards of the index and serves the content from that moment on.
 *
 * The magnet link is the answer: it is the only thing that opens the
 * content for another client, so it is selectable and not shortened.  A
 * publication is **not** discoverable by default: a blind search finds the
 * title, but the secret of the content stays with whoever holds the link.
 * The switch says so, and the screen repeats it next to the switch.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PublishScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val served by viewModel.served.collectAsStateWithLifecycle()
    val publication by viewModel.publication.collectAsStateWithLifecycle()
    val writeError by viewModel.publishFailure.collectAsStateWithLifecycle()
    val readError by viewModel.servedFailure.collectAsStateWithLifecycle()
    val withdrawError by viewModel.withdrawFailure.collectAsStateWithLifecycle()

    var title by remember { mutableStateOf("") }
    var keywords by remember { mutableStateOf("") }
    var discoverable by remember { mutableStateOf(false) }
    var picked by remember { mutableStateOf<Pair<String, ByteArray>?>(null) }
    var readErrorOfFile by remember { mutableStateOf<String?>(null) }

    /**
     * Read the file that the user picked.
     *
     * The read happens on the IO dispatcher and the whole file is held in
     * the memory of the process: the core takes the bytes of a publication
     * as one buffer, and a file that does not fit into the memory of the
     * device cannot be published.
     */
    fun read(uri: Uri) {
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val name = queryDisplayName(context, uri) ?: "content"
                    val bytes = context.contentResolver.openInputStream(uri)?.use { stream ->
                        stream.readBytes()
                    } ?: error("the file could not be opened")
                    name to bytes
                }
            }
            result.fold(
                onSuccess = { value ->
                    picked = value
                    readErrorOfFile = null
                    if (title.isBlank()) {
                        title = value.first.substringBeforeLast('.')
                    }
                },
                onFailure = { error ->
                    picked = null
                    readErrorOfFile = error.message ?: "the file could not be read"
                }
            )
        }
    }

    val picker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            read(uri)
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Publish a content",
            subtitle = "The node announces the plan, indexes the words and serves the " +
                "chunks over its private route from that moment on."
        ) {
            val file = picked
            Text(
                text = if (file == null) {
                    "No file picked yet."
                } else {
                    "${file.first} - ${file.second.size} bytes"
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (readErrorOfFile != null) {
                Text(
                    text = readErrorOfFile!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            Button(onClick = { picker.launch(arrayOf("*/*")) }) {
                Text("Pick a file")
            }
            OutlinedTextField(
                value = title,
                onValueChange = { title = it },
                label = { Text("Title") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = keywords,
                onValueChange = { keywords = it },
                label = { Text("Words for the blind search") },
                supportingText = {
                    Text("Separated by commas or spaces. The words of the title are " +
                        "indexed as well.")
                },
                modifier = Modifier.fillMaxWidth()
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Discoverable",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = "On: the secret travels with the plan, so everybody who " +
                            "finds the title can download the content. Off: only a holder " +
                            "of the magnet link can.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Switch(
                    checked = discoverable,
                    onCheckedChange = { discoverable = it }
                )
            }
            Button(
                enabled = file != null && title.isNotBlank(),
                onClick = {
                    val chosen = picked ?: return@Button
                    viewModel.publish(
                        name = title.trim(),
                        bytes = chosen.second,
                        keywords = keywords,
                        discoverable = discoverable
                    )
                }
            ) {
                Text("Publish")
            }
            if (writeError != null) {
                Text(
                    text = writeError!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }

        val accepted = publication
        if (accepted != null) {
            SectionCard(
                title = "The link",
                subtitle = "This is the whole answer of the publication. Hand it to " +
                    "whoever should download the content - it opens the plan."
            ) {
                SelectionContainer {
                    Text(
                        text = accepted.magnetUri,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
                LabelValue("Content id", accepted.contentId, monospace = true)
                LabelValue("Size", "${accepted.size} bytes")
                LabelValue("Chunks", accepted.chunkCount.toString())
                LabelValue("Indexed words", accepted.keywords.joinToString(", "))
            }
        }

        SectionCard(
            title = "Served by this node",
            subtitle = "A published content is served by the node that published it. " +
                "There is no swarm: when this node goes offline, the content is not " +
                "reachable."
        ) {
            if (readError != null) {
                Text(
                    text = readError!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            if (served.isEmpty()) {
                Text(
                    text = if (readError != null) {
                        "The last read of the served contents did not answer."
                    } else {
                        "Nothing served yet."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            if (withdrawError != null) {
                Text(
                    text = withdrawError!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            served.forEach { content ->
                Column(modifier = Modifier.padding(vertical = 6.dp)) {
                    Text(text = content.name, style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = "${content.size} bytes - ${content.chunkCount} chunks - " +
                            if (content.discoverable) {
                                "discoverable"
                            } else {
                                "only with the magnet link"
                            },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    // The way back: the content id is the one the link
                    // carries, so a withdrawal names the publication that is
                    // on the screen.  A withdrawal of this directory is not
                    // a revocation - the text of the screen says what it
                    // does not do.
                    Button(
                        onClick = { viewModel.withdraw(content.contentId) },
                        modifier = Modifier.padding(top = 4.dp)
                    ) {
                        Text("Withdraw this publication")
                    }
                }
            }
        }

        SectionCard(
            title = "What publishing does not do",
            subtitle = "The limits are part of the screen, not a footnote."
        ) {
            Text(
                text = "A withdrawal takes the announcement out of this directory, " +
                    "releases the alias and stops the chunks of this node. It does not " +
                    "reach a client that already downloaded the bytes, and it does not " +
                    "revoke the magnet link: a client that resolves the link afterwards " +
                    "is told that the content was withdrawn.",
                style = MaterialTheme.typography.bodySmall
            )
            Text(
                text = "This node is the only seeder of the content. It hands the " +
                    "chunks out of its own memory, over a private route.",
                style = MaterialTheme.typography.bodySmall
            )
            Text(
                text = "A blind search that finds a content that is not discoverable " +
                    "does not download it: the search result carries no secret.",
                style = MaterialTheme.typography.bodySmall
            )
        }
    }
}

/** The name that the content resolver knows the document by. */
private fun queryDisplayName(context: android.content.Context, uri: Uri): String? {
    val projection = arrayOf(android.provider.OpenableColumns.DISPLAY_NAME)
    return runCatching {
        context.contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val column = cursor.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                if (column >= 0) cursor.getString(column) else null
            } else {
                null
            }
        }
    }.getOrNull()
}
