package org.blackbox.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.blackbox.app.ui.BlackBoxViewModel
import org.blackbox.app.ui.SectionCard
import org.blackbox.core.StandardTorrentStatus

/**
 * The screen of the standard mode of BitTorrent.
 *
 * The standard mode is a **public** network.  The tracker of a swarm and
 * the peers of the swarm see the address of the client, and the content
 * of the swarm is public to everybody who knows its identifier.  The
 * warning of the core is therefore shown at the top of the screen and
 * not in a dialog that the user can dismiss and forget.
 *
 * The screen is separate from the screen of the private transfers: the
 * two networks are different, and the state of one of them must not be
 * read as the state of the other one.
 */
@Composable
fun StandardScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier) {
    val session by viewModel.standardSession.collectAsStateWithLifecycle()
    val torrents by viewModel.standardTorrents.collectAsStateWithLifecycle()
    val commandError by viewModel.standardFailure.collectAsStateWithLifecycle()

    var magnet by remember { mutableStateOf("") }
    val context = LocalContext.current

    // The document of a torrent is opened with the picker of the system:
    // the client does not ask for a permission that it does not need.
    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val bytes = runCatching {
            context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
        }.getOrNull()
        if (bytes != null && bytes.isNotEmpty()) {
            viewModel.addStandardFile(bytes)
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Standard BitTorrent",
            subtitle = "Public network - trackers and peers see your address."
        ) {
            // The warning of the core: the words are the ones of the core,
            // so that every version of the client says the same thing.
            Text(
                text = session?.warning ?: viewModel.standardWarning(),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
            if (commandError != null) {
                Text(
                    text = commandError!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (session == null) {
                    Button(onClick = { viewModel.startStandard() }) { Text("Start") }
                } else {
                    OutlinedButton(onClick = { viewModel.stopStandard() }) { Text("Stop") }
                }
                if (session != null) {
                    Text(
                        text = "client ${session!!.peerId.take(8)}",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        SectionCard(
            title = "Add a torrent",
            subtitle = "A magnet link or the bytes of a .torrent file."
        ) {
            OutlinedTextField(
                value = magnet,
                onValueChange = { magnet = it },
                label = { Text("magnet:?xt=urn:btih:...") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Button(
                    onClick = {
                        if (magnet.isNotBlank()) {
                            viewModel.addStandardMagnet(magnet.trim())
                            magnet = ""
                        }
                    },
                    enabled = session != null && magnet.isNotBlank()
                ) { Text("Add magnet") }
                OutlinedButton(
                    onClick = { picker.launch("application/x-bittorrent") },
                    enabled = session != null
                ) { Text("Open a .torrent") }
            }
        }

        SectionCard(
            title = "Transfers",
            subtitle = "Pieces are read from the peers of the swarm and checked against the plan."
        ) {
            if (torrents.isEmpty()) {
                Text(
                    text = "No torrents in the standard mode yet.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(torrents) { torrent ->
                StandardTorrentCard(torrent, viewModel)
            }
        }
    }
}

/** The card of one torrent of the standard mode. */
@Composable
private fun StandardTorrentCard(
    torrent: StandardTorrentStatus,
    viewModel: BlackBoxViewModel
) {
    SectionCard(
        title = torrent.name.ifBlank { "resolving metadata..." },
        // The progress is shown in bytes: the number of the pieces jumps
        // at the end of the content, because the last piece is smaller
        // than the others.
        subtitle = "${formatBytes(torrent.downloaded)} / ${formatBytes(torrent.totalLength)} - " +
            "${torrent.peers} peers - ${torrent.seeders} seeders - ${torrent.leechers} leechers"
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
            AssistChip(onClick = {}, label = { Text(torrent.state) })
            if (torrent.state == "paused" || torrent.state == "failed") {
                Button(onClick = { viewModel.resumeStandard(torrent.infoHash) }) { Text("Resume") }
            } else {
                OutlinedButton(onClick = { viewModel.pauseStandard(torrent.infoHash) }) { Text("Pause") }
            }
            OutlinedButton(onClick = { viewModel.removeStandard(torrent.infoHash) }) { Text("Remove") }
        }
        if (torrent.warning != null) {
            Text(
                text = torrent.warning,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.tertiary
            )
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
