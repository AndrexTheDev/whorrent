package org.blackbox.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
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
import org.blackbox.app.ui.LabelValue
import org.blackbox.app.ui.SectionCard
import org.blackbox.app.ui.BlackBoxViewModel

/** The settings screen. */
@Composable
fun SettingsScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val running by viewModel.running.collectAsStateWithLifecycle()
    var directory by remember(settings) { mutableStateOf(settings.dataDirectory) }
    var jitter by remember(settings) { mutableStateOf(settings.jitterRate.toString()) }
    var shards by remember(settings) { mutableStateOf(settings.indexShards.toString()) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Privacy level",
            subtitle = "The level controls the number of hops, the frame padding and the latency shaping."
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

        SectionCard(title = "Parameters") {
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
                onValueChange = { shards = it },
                label = { Text("Index shards (at least two)") },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(bottom = 8.dp)
            )
            OutlinedTextField(
                value = jitter,
                onValueChange = { jitter = it },
                label = { Text("Messages per second (mid latency)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Button(
                onClick = {
                    viewModel.restart(
                        settings.copy(
                            dataDirectory = directory,
                            // The split PIR needs two shards, the core
                            // refuses a number it cannot honour.
                            indexShards = shards.toIntOrNull()?.coerceIn(2, 8) ?: 2,
                            jitterRate = jitter.toDoubleOrNull() ?: 6.0
                        )
                    )
                },
                modifier = Modifier.padding(top = 8.dp)
            ) {
                Text("Apply and restart")
            }
        }

        SectionCard(title = "About") {
            LabelValue("Native core", viewModel.nativeVersion())
            LabelValue("Engine", if (running) "running" else "stopped")
            LabelValue("Tor / VPN / proxy", "not used")
            Text(
                text = "BlackBox - anonymous torrents replaces external anonymity infrastructure " +
                    "with protocol level privacy: blind metadata search, private routing and " +
                    "blinded storage.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 8.dp)
            )
        }
    }
}
