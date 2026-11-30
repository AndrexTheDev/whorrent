package org.blackbox.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.blackbox.app.ui.SectionCard
import org.blackbox.app.ui.BlackBoxViewModel
import org.blackbox.core.TransferState

/** The transfers screen. */
@Composable
fun TransfersScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier) {
    val torrents by viewModel.torrents.collectAsStateWithLifecycle()
    // The reasons of the transfers, and nothing else: a search that
    // failed says so on the screen of the search and not here.
    val readError by viewModel.transferListFailure.collectAsStateWithLifecycle()
    val commandError by viewModel.transferCommandFailure.collectAsStateWithLifecycle()

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Transfers",
            subtitle = "Chunks are received over a compiled private route and stored XOR blinded."
        ) {
            if (torrents.isEmpty()) {
                Text(
                    // A read that failed did not answer: the screen must
                    // not claim that there is nothing on the disk.
                    text = if (readError != null) {
                        "The last read of the transfers did not answer, the reason is below."
                    } else {
                        "No transfers yet - start with a blind search."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            // A read that failed leaves the list of the last read on the
            // screen: the reason is shown here, so that the user does not
            // read the list as the state of the engine now.
            if (readError != null) {
                Text(
                    text = readError!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            // A cancellation that could not remove the blinded data leaves
            // the torrent in the list, the reason is shown here.
            if (commandError != null) {
                Text(
                    text = commandError!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }

        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(torrents) { torrent ->
                SectionCard(
                    title = torrent.name.ifBlank { "resolving metadata..." },
                    subtitle = "${formatBytes(torrent.size)} - ${torrent.completed}/${torrent.chunkCount} chunks"
                ) {
                    LinearProgressIndicator(
                        progress = { torrent.progress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp)
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        AssistChip(
                            onClick = {},
                            label = { Text(stateLabel(torrent.state)) }
                        )
                        // A transfer that failed can be tried again: the
                        // reason of the failure is shown and the transfer
                        // waits for the user to start it once more.
                        when (torrent.state) {
                            TransferState.PAUSED ->
                                Button(onClick = { viewModel.resume(torrent.id) }) { Text("Resume") }
                            TransferState.FAILED ->
                                Button(onClick = { viewModel.resume(torrent.id) }) { Text("Retry") }
                            else ->
                                OutlinedButton(onClick = { viewModel.pause(torrent.id) }) { Text("Pause") }
                        }
                        OutlinedButton(onClick = { viewModel.cancel(torrent.id) }) { Text("Remove") }
                    }
                    if (torrent.error != null) {
                        Text(
                            text = torrent.error,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }
    }
}

private fun stateLabel(state: TransferState): String = when (state) {
    TransferState.RESOLVING -> "resolving"
    TransferState.DOWNLOADING -> "downloading"
    TransferState.SEEDING -> "seeding"
    TransferState.PAUSED -> "paused"
    TransferState.FAILED -> "failed"
}
