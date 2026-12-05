package org.blackbox.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.blackbox.app.ui.LabelValue
import org.blackbox.app.ui.SectionCard
import org.blackbox.app.ui.BlackBoxViewModel

/** The privacy screen: what the client does to stay untraceable. */
@Composable
fun PrivacyScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier, status: String) {
    val diagnostics by viewModel.diagnostics.collectAsStateWithLifecycle()
    val failure by viewModel.diagnosticsFailure.collectAsStateWithLifecycle()
    val value = diagnostics

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Transport",
            subtitle = "Safety route and private route are combined into a compiled route; " +
                "no relay knows the complete path."
        ) {
            LabelValue("Engine status", status)
            LabelValue("Privacy level", value?.privacy ?: "-")
            LabelValue("Hops per compiled route", (value?.hops ?: 0).toString())
            LabelValue("Padded frame size", if ((value?.frameSize ?: 0) > 0) "${value?.frameSize} B" else "off")
            LabelValue("Mid latency shaping", if (value?.midLatency == true) "active" else "off")
            LabelValue("Routing table", "${value?.routingTable ?: 0} nodes")
            // The numbers above are the ones of the last read: a read that
            // failed says so, otherwise the user reads stale numbers as
            // the state of the engine now.
            if (failure != null) {
                LabelValue("Read error", failure!!)
            }
        }

        SectionCard(
            title = "Discovery",
            // The blind query hides the keyword and nothing else: the
            // operator of a shard still sees the size of the query and
            // the time of it.  The query travels through the overlay, so
            // the shard is reached by a relay and not by the client.  The
            // catalogue of the overlay is never handed out, though a
            // client that walks every bucket can rebuild it for itself.
            subtitle = "Metadata lookups are information theoretically blind against every " +
                "single shard - the keyword stays hidden, and the query travels through the " +
                "overlay, so a shard is reached by a relay and not by you. " +
                "The catalogue of the overlay is never handed out, though a client that walks " +
                "every bucket can rebuild it for itself."
        ) {
            LabelValue("Mode", value?.discoveryMode ?: "-")
            LabelValue("Index shards", "${value?.indexShards ?: 0}")
            LabelValue("Indexed keywords", "${value?.indexedKeywords ?: 0}")
        }

        SectionCard(title = "Traffic counters") {
            LabelValue("Packets sent", "${value?.packetsSent ?: 0}")
            LabelValue("Packets relayed", "${value?.packetsRelayed ?: 0}")
            LabelValue("Packets delivered", "${value?.packetsDelivered ?: 0}")
            // A packet that could not be understood is dropped without an
            // answer, but it is counted: a packet that disappears without
            // a trace is a failure nobody can see.
            LabelValue("Packets dropped", "${value?.packetsDropped ?: 0}")
        }

        SectionCard(
            title = "Storage",
            subtitle = "Every byte on disk is XOR blinded - the audit finds no known hash and no readable text."
        ) {
            LabelValue("Blinded blocks", "${value?.storeBlocks ?: 0}")
            LabelValue("Shared mask blocks", "${value?.storePoolBlocks ?: 0}")
            LabelValue("Bytes on disk", formatBytes(value?.storeBytes ?: 0))
            // A store that cannot be read is not an empty store: the
            // reason is shown, so that the numbers above are not read as
            // "there is nothing on the disk".
            val storeError = value?.storeError
            if (storeError != null) {
                LabelValue("Read error", storeError)
            }
        }

        SectionCard(
            title = "Forensic audit",
            subtitle = value?.audit?.summary ?: "The audit has not run yet."
        ) {
            // The audit of a store that was not looked at yet is unknown,
            // not a failure: a result that was never computed must not be
            // shown as a leak.
            LabelValue(
                "Result",
                when {
                    value?.audit == null -> "not run yet"
                    value?.audit?.clean == true -> "clean"
                    else -> "not clean"
                }
            )
            LabelValue("Files scanned", "${value?.audit?.filesScanned ?: 0}")
            LabelValue("Plaintext leaks", "${value?.audit?.plaintextLeaks ?: 0}")
            LabelValue("Readable names", "${value?.audit?.nameLeaks ?: 0}")
            LabelValue("Lowest entropy", String.format("%.2f bit/byte", value?.audit?.minEntropy ?: 0.0))
        }

        Text(
            text = "No Tor, no VPN, no proxy: the privacy comes from the protocol itself.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = "The legacy keyed hash used for key derivation and chunk proofs is not " +
                "standard HMAC-SHA3-512. Its security has not been independently reviewed; " +
                "replacing it requires a versioned migration.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        // The promise of the overlay covers the index, the peers and the
        // relays.  The observers that are outside of it are named here,
        // because a screen that talks about the privacy has to say who
        // still sees what.
        Text(
            text = "The promise of the overlay covers the index, the peers and the relays. " +
                "Two observers are outside of it, and the client does not hide them: the " +
                "operator of the local network sees your address and the first hop, and the " +
                "relays of the reply box see that your answer is collected, when, and from " +
                "where. The peer that answers a request reads a rendezvous, not your identity.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        // The screen that talks about the privacy says what the client
        // does not do: the public network of BitTorrent is never
        // contacted, because a tracker and the peers of a public swarm
        // would see the address of the client.
        Text(
            text = "The client speaks one network: the private overlay of BlackBox.  The public " +
                "network of BitTorrent is never contacted, so no tracker and no peer of a " +
                "public swarm ever sees your address.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 8.dp)
        )
    }
}
