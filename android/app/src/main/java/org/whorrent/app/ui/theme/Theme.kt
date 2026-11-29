package org.whorrent.app.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// The palette of the brand, see tools/build_brand.py.  The lime of the
// arrow and the light gray of the shaded faces of the mark are the accent
// and the second colour of the client.
private val WhorrentDark = darkColorScheme(
    primary = Color(0xFF85FD0F),
    onPrimary = Color(0xFF1A2400),
    primaryContainer = Color(0xFF354A00),
    onPrimaryContainer = Color(0xFFC8FF6B),
    secondary = Color(0xFFCED5DF),
    onSecondary = Color(0xFF161C24),
    secondaryContainer = Color(0xFF333A44),
    onSecondaryContainer = Color(0xFFE4E8EE),
    tertiary = Color(0xFFA8B6C7),
    onTertiary = Color(0xFF101820),
    tertiaryContainer = Color(0xFF2A323C),
    onTertiaryContainer = Color(0xFFC4D1E0),
    background = Color(0xFF080B11),
    onBackground = Color(0xFFE4E8EE),
    surface = Color(0xFF080B11),
    onSurface = Color(0xFFE4E8EE),
    surfaceVariant = Color(0xFF262C35),
    onSurfaceVariant = Color(0xFFC3CAD3),
    outline = Color(0xFF8D95A0),
    outlineVariant = Color(0xFF3C434D),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005)
)

private val WhorrentLight = lightColorScheme(
    primary = Color(0xFF4A6300),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFC8FF6B),
    onPrimaryContainer = Color(0xFF172000),
    secondary = Color(0xFF4A5560),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFDDE3EA),
    onSecondaryContainer = Color(0xFF101820),
    tertiary = Color(0xFF57606A),
    onTertiary = Color(0xFFFFFFFF),
    tertiaryContainer = Color(0xFFDCE3EB),
    onTertiaryContainer = Color(0xFF151B21),
    background = Color(0xFFF7FAF0),
    onBackground = Color(0xFF191C1F),
    surface = Color(0xFFF7FAF0),
    onSurface = Color(0xFF191C1F),
    surfaceVariant = Color(0xFFDFE3DD),
    onSurfaceVariant = Color(0xFF43483E),
    outline = Color(0xFF747A6E),
    outlineVariant = Color(0xFFC3C8BE),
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
