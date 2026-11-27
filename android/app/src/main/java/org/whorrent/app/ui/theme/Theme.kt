package org.whorrent.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val WhorrentDark = darkColorScheme(
    primary = Color(0xFF6FD3C7),
    onPrimary = Color(0xFF00382F),
    primaryContainer = Color(0xFF005045),
    onPrimaryContainer = Color(0xFF8CF0E3),
    secondary = Color(0xFF9FB6C9),
    onSecondary = Color(0xFF0A2029),
    secondaryContainer = Color(0xFF243842),
    onSecondaryContainer = Color(0xFFCBD9E6),
    tertiary = Color(0xFFB4C97E),
    onTertiary = Color(0xFF1F3300),
    background = Color(0xFF0B1214),
    onBackground = Color(0xFFDEE3E5),
    surface = Color(0xFF0B1214),
    onSurface = Color(0xFFDEE3E5),
    surfaceVariant = Color(0xFF3F484B),
    onSurfaceVariant = Color(0xFFBFC8CB),
    outline = Color(0xFF899295),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005)
)

private val WhorrentLight = lightColorScheme(
    primary = Color(0xFF00695E),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF9DF2E3),
    onPrimaryContainer = Color(0xFF00201C),
    secondary = Color(0xFF4A616D),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFCDE7F3),
    onSecondaryContainer = Color(0xFF051F28),
    tertiary = Color(0xFF52643F),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFD5EABB),
    onTertiaryContainer = Color(0xFF101F00),
    background = Color(0xFFF5FAF9),
    onBackground = Color(0xFF171D1D),
    surface = Color(0xFFF5FAF9),
    onSurface = Color(0xFF171D1D),
    surfaceVariant = Color(0xFFDAE5E2),
    onSurfaceVariant = Color(0xFF3F4947),
    outline = Color(0xFF6F7977),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF)
)

/** The Whorrent theme.  The client is dark by default - it usually runs in
 *  the background and should not light up the room. */
@Composable
fun WhorrentTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) WhorrentDark else WhorrentLight,
        content = content
    )
}
