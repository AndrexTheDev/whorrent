package org.blackbox.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.blackbox.app.PrivacyLevel
import org.blackbox.app.SettingsInput
import org.blackbox.app.ui.LabelValue
import org.blackbox.app.ui.SectionCard
import org.blackbox.app.ui.BlackBoxViewModel

/** The settings screen. */
@Composable
fun SettingsScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val running by viewModel.running.collectAsStateWithLifecycle()
    val failure by viewModel.startFailure.collectAsStateWithLifecycle()
    // The reason of the last erasure of the store.  It belongs to the
    // settings, where the button that starts it is.
    val wipeError by viewModel.wipeFailure.collectAsStateWithLifecycle()
    // The level of cover traffic that the core of this build recommends:
    // it is a number of the protocol version, so the screen reads it from
    // the engine instead of carrying a constant that a release makes stale.
    val diagnostics by viewModel.diagnostics.collectAsStateWithLifecycle()
    var directory by remember(settings) { mutableStateOf(settings.dataDirectory) }
    var jitter by remember(settings) { mutableStateOf(settings.jitterRate.toString()) }
    var shards by remember(settings) { mutableStateOf(settings.indexShards.toString()) }
    var cover by remember(settings) { mutableStateOf(settings.coverFrames.toString()) }
    // The reason why the numbers of the screen could not be used.
    var reading by remember { mutableStateOf<String?>(null) }
    // The erase of the store cannot be undone, the user confirms it.
    var confirmWipe by remember { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Privacy level",
            subtitle = "The level controls the number of hops, the frame padding and the latency shaping. " +
                "A change restarts the engine: the running transfers are stopped and their " +
                "blinded data stays on the disk until the store is erased."
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                PrivacyLevel.values().forEach { level ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        FilterChip(
                            selected = settings.privacy == level,
                            onClick = { viewModel.updatePrivacy(level) },
                            label = { Text(level.label) }
                        )
                        Text(
                            text = "  ${level.description}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        SectionCard(
            title = "Parameters",
            subtitle = "Every parameter is applied by a restart of the engine. " +
                "The running transfers are stopped by it."
        ) {
            OutlinedTextField(
                value = directory,
                onValueChange = { directory = it },
                label = { Text("Blinded store directory") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp)
            )
            OutlinedTextField(
                value = shards,
                onValueChange = { shards = it; reading = null },
                label = { Text("Index shards (at least two)") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp)
            )
            OutlinedTextField(
                value = jitter,
                onValueChange = { jitter = it; reading = null },
                label = { Text("Messages per second (mid latency)") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp)
            )
            // The count of the frames of a transfer still describes the
            // transfer without cover traffic.  Zero is what the app runs
            // with; a level wide enough for a whole round is what the
            // engine recommends, and the hint says what the trade is.
            OutlinedTextField(
                value = cover,
                onValueChange = { cover = it; reading = null },
                label = { Text("Cover frames per session (0 = off)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                text = "A session is filled up to this number of frames, so the frames of " +
                    "one round of a transfer do not describe how many chunks it moved. " +
                    "The core recommends ${diagnostics?.recommendedCoverFrames ?: 0}; " +
                    "every cover frame is a real packet over a real route, and it costs " +
                    "traffic and battery.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Button(
                onClick = {
                    // The numbers are read as they are written.  A value
                    // that the core cannot honour is named, and the engine
                    // is not restarted with a number that the user did not
                    // ask for.
                    when (val read = SettingsInput.read(shards, jitter, cover)) {
                        is SettingsInput.Reading.Valid -> {
                            reading = null
                            viewModel.restart(
                                settings.copy(
                                    dataDirectory = directory,
                                    indexShards = read.shards,
                                    jitterRate = read.jitterRate,
                                    coverFrames = read.coverFrames
                                )
                            )
                        }
                        is SettingsInput.Reading.Invalid -> reading = read.reason
                    }
                },
                modifier = Modifier.padding(top = 8.dp)
            ) {
                Text("Apply and restart")
            }
            // The reason of the reading, or the refusal of the core.
            if (reading != null || failure != null) {
                Text(
                    text = reading ?: failure!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(top = 8.dp)
                )
            }
        }

        SectionCard(
            title = "Local store",
            subtitle = "The blinded store lives on the disk and outlives the engine. " +
                "A restart leaves files behind that no cancellation can remove any more - " +
                "the erase button removes them."
        ) {
            OutlinedButton(
                onClick = { confirmWipe = true },
                modifier = Modifier.padding(top = 4.dp)
            ) {
                Text("Erase the blinded store")
            }
            // An erasure that was refused says so here: the button that
            // started it is on this screen.
            if (wipeError != null) {
                Text(
                    text = wipeError!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(top = 8.dp)
                )
            }
        }

        SectionCard(title = "About") {
            LabelValue("Native core", viewModel.nativeVersion())
            LabelValue("Engine", if (running) "running" else "stopped")
            LabelValue("Tor / VPN / proxy", "not used")
            LabelValue("Public BitTorrent network", "never contacted")
            Text(
                text = "BlackBox - anonymous torrents replaces external anonymity infrastructure " +
                    "with protocol level privacy: blind metadata search, private routing and " +
                    "blinded storage.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp)
            )
            // The client speaks one network, the private overlay of
            // BlackBox.  The screen says so, because a user that knows
            // the public network of BitTorrent has to know that the
            // tracker of a public swarm is never asked: the tracker
            // would see the address of the client.
            Text(
                text = "The client speaks one network: the private overlay of BlackBox.  The " +
                    "public network of BitTorrent is never contacted, so no tracker and no peer " +
                    "of a public swarm ever sees your address.  A magnet link of the public " +
                    "network is resolved inside the overlay.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp)
            )
        }
    }

    // The confirmation of the erase: the blinded data of the local store
    // cannot be brought back.
    if (confirmWipe) {
        AlertDialog(
            onDismissRequest = { confirmWipe = false },
            title = { Text("Erase the blinded store?") },
            text = {
                Text(
                    "Every blinded file of the local store is removed and the transfers are " +
                        "forgotten. The content has to be downloaded again."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmWipe = false
                        viewModel.wipeStore()
                    }
                ) {
                    Text("Erase")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmWipe = false }) {
                    Text("Cancel")
                }
            }
        )
    }
}
