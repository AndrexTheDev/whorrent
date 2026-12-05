package org.blackbox.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.blackbox.app.ui.SectionCard
import org.blackbox.app.ui.BlackBoxViewModel

/** The blind search screen. */
@Composable
fun SearchScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier) {
    var query by remember { mutableStateOf("") }
    val hits by viewModel.hits.collectAsStateWithLifecycle()
    val status by viewModel.status.collectAsStateWithLifecycle()
    val running by viewModel.running.collectAsStateWithLifecycle()
    // The reason of the last search.  It belongs to the search and to
    // nothing else: a read of the transfers that failed says so on the
    // screen of the transfers and not here.
    val error by viewModel.searchFailure.collectAsStateWithLifecycle()
    val addError by viewModel.addFailure.collectAsStateWithLifecycle()
    // The reason why the engine is not running.  The reason of a refused
    // start is named on the screen of the settings as well, but the client
    // opens on the search: a search that cannot work has to say why it
    // cannot work, otherwise the user is left with a button that does
    // nothing and a reason that is hidden behind another screen.
    val startError by viewModel.startFailure.collectAsStateWithLifecycle()

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Blind search",
            subtitle = "Split PIR is designed to hide the keyword from each non-colluding shard. " +
                "The query travels through the overlay, but the last hop of the reply path reveals " +
                "your node identity and address to the answering shard. " +
                "The default overlay is simulated."
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Title or file name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Button(
                    onClick = { viewModel.search(query) },
                    enabled = query.isNotBlank()
                ) {
                    Icon(Icons.Filled.Search, contentDescription = null)
                    Text("  Search")
                }
                Text(
                    text = if (status == "idle") "ready" else status,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            // The engine that is not running is the reason of every search
            // that cannot work, so it comes before the reason of the
            // search itself.
            if (!running && startError != null) {
                Text(
                    text = "The engine is not running: ${startError.orEmpty()}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            if (error != null) {
                Text(
                    text = error.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            // A torrent that could not be added is a refusal of its own:
            // it is named here, on the screen of the button that started
            // it.
            if (addError != null) {
                Text(
                    text = addError.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }

        if (hits.isEmpty()) {
            SectionCard(
                title = "Results",
                // A search that failed did not answer: the screen must
                // not claim that the index found nothing.
                subtitle = if (error != null) {
                    "The last search did not answer, the reason is above."
                } else {
                    "No content matched the query yet."
                }
            ) {}
        } else {
            SectionCard(
                title = "Results",
                // The results that are on the screen are the ones of the
                // last search that answered.  A search that failed does
                // not answer, and the screen must not present the old
                // results as the answer of the index now.
                subtitle = if (error != null) {
                    "${hits.size} hit(s) of the last search that answered - " +
                        "the search that failed did not answer, the reason is above."
                } else {
                    // The reply path exposes the sender even when the
                    // request itself arrives from a relay.
                    "${hits.size} hit(s) - the reply path exposes your identity and address " +
                        "to the answering shard; query size and timing are also visible."
                }
            ) {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(hits) { hit ->
                        Card(
                            colors = CardDefaults.cardColors(
                                containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
                            )
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    text = "content ${hit.magnet.take(16)}...",
                                    style = MaterialTheme.typography.bodyLarge,
                                    fontFamily = FontFamily.Monospace
                                )
                                Text(
                                    text = "${formatBytes(hit.size)} - via ${hit.source}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Button(
                                    onClick = { viewModel.add(hit.magnetUri) },
                                    modifier = Modifier.padding(top = 8.dp)
                                ) {
                                    Icon(Icons.Filled.Add, contentDescription = null)
                                    Text("  Add to transfers")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/** Format a byte count for the UI. */
fun formatBytes(bytes: Long): String = when {
    bytes <= 0L -> "unknown size"
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format("%.1f KiB", bytes / 1024.0)
    bytes < 1024L * 1024L * 1024L -> String.format("%.1f MiB", bytes / (1024.0 * 1024.0))
    else -> String.format("%.2f GiB", bytes / (1024.0 * 1024.0 * 1024.0))
}
