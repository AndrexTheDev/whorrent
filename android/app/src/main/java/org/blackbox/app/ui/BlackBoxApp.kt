package org.blackbox.app.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import org.blackbox.app.Intro
import org.blackbox.app.IntroPreferences
import org.blackbox.app.ui.screens.AuditScreen
import org.blackbox.app.ui.screens.PrivacyScreen
import org.blackbox.app.ui.screens.SearchScreen
import org.blackbox.app.ui.screens.SettingsScreen
import org.blackbox.app.ui.screens.StandardScreen
import org.blackbox.app.ui.screens.TransfersScreen
import org.blackbox.app.ui.BlackBoxViewModel

private enum class Destination(val label: String, val icon: ImageVector) {
    SEARCH("Search", Icons.Filled.Search),
    TRANSFERS("Transfers", Icons.Filled.Download),
    STANDARD("Standard", Icons.Filled.Public),
    PRIVACY("Privacy", Icons.Filled.Security),
    AUDIT("Audit", Icons.Filled.VerifiedUser),
    SETTINGS("Settings", Icons.Filled.Settings)
}

/** Root composable of the client. */
@Composable
fun BlackBoxApp() {
    val context = LocalContext.current
    val viewModel: BlackBoxViewModel = viewModel(
        factory = BlackBoxViewModel.factory(context.applicationContext)
    )
    var destination by remember { mutableStateOf(Destination.SEARCH) }

    val status by viewModel.status.collectAsStateWithLifecycle()

    // The intro is the target of the start of the client: it shows the mark
    // of the project once, on the very first start of an installation.
    val preferences = remember(context) { IntroPreferences(context) }
    var introVisible by remember {
        mutableStateOf(Intro.shouldShow(preferences.wasShown()))
    }

    LaunchedEffect(Unit) {
        viewModel.ensureStarted()
    }

    if (introVisible) {
        // The core starts while the intro is on the screen, so that the
        // client is ready when the intro hands over.
        BrandIntro(
            onFinished = {
                preferences.markShown()
                introVisible = false
            }
        )
    } else {
        Scaffold(
            bottomBar = {
                NavigationBar {
                    Destination.values().forEach { entry ->
                        NavigationBarItem(
                            selected = destination == entry,
                            onClick = { destination = entry },
                            icon = { Icon(entry.icon, contentDescription = entry.label) },
                            label = { Text(entry.label) }
                        )
                    }
                }
            }
        ) { padding ->
            val modifier = Modifier.padding(padding)
            when (destination) {
                Destination.SEARCH -> SearchScreen(viewModel, modifier)
                Destination.TRANSFERS -> TransfersScreen(viewModel, modifier)
                Destination.STANDARD -> StandardScreen(viewModel, modifier)
                Destination.PRIVACY -> PrivacyScreen(viewModel, modifier, status)
                Destination.AUDIT -> AuditScreen(viewModel, modifier)
                Destination.SETTINGS -> SettingsScreen(viewModel, modifier)
            }
        }
    }
}
