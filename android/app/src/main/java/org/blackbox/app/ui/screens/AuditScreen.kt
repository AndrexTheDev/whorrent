package org.blackbox.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Cancel
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import org.blackbox.app.ui.LabelValue
import org.blackbox.app.ui.SectionCard
import org.blackbox.app.ui.BlackBoxViewModel

/**
 * The adversarial audit screen.
 *
 * The eight scenarios are executed inside the deterministic simulator: they do
 * not touch the real network and always produce the same result.
 */
@Composable
fun AuditScreen(viewModel: BlackBoxViewModel, modifier: Modifier = Modifier) {
    val report by viewModel.selfTest.collectAsStateWithLifecycle()
    // The reason of the last self test.  It belongs to the audit and to
    // nothing else: a refusal of the engine says so on the screen of the
    // settings and not here.
    val failure by viewModel.selfTestFailure.collectAsStateWithLifecycle()

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SectionCard(
            title = "Adversarial self test",
            subtitle = "The system is verified inside a deterministic simulation before it " +
                "touches a real socket."
        ) {
            Button(onClick = { viewModel.runSelfTest() }) {
                Text("Run the self test")
            }
            if (report != null) {
                Text(
                    text = if (report?.passed == true) {
                        "All invariants hold."
                    } else {
                        "At least one invariant was violated."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(top = 8.dp)
                )
            }
            // A self test that did not answer has to say so: a screen that
            // shows nothing reads like a self test that was never run.
            if (failure != null) {
                Text(
                    text = failure!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                    modifier = Modifier.padding(top = 8.dp)
                )
            }
        }

        report?.scenarios?.forEach { scenario ->
            SectionCard(title = scenario.title, subtitle = scenario.summary) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = if (scenario.passed) Icons.Filled.CheckCircle else Icons.Filled.Cancel,
                        contentDescription = null,
                        tint = if (scenario.passed) Color(0xFF6FD3C7) else MaterialTheme.colorScheme.error
                    )
                    Text(
                        text = if (scenario.passed) "  invariant holds" else "  invariant violated",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
                scenario.metrics.forEach { (key, value) ->
                    LabelValue(key, value?.toString() ?: "-")
                }
            }
        }
    }
}
