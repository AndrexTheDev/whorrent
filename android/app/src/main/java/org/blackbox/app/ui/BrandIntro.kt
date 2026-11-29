package org.blackbox.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import com.airbnb.lottie.compose.LottieAnimation
import com.airbnb.lottie.compose.LottieCompositionSpec
import com.airbnb.lottie.compose.animateLottieCompositionAsState
import com.airbnb.lottie.compose.rememberLottieComposition
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import org.blackbox.app.Intro
import org.blackbox.app.R

/** The colour of the surface behind the mark, see tools/build_brand.py. */
private val BrandSurface = Color(0xFF080B11)

/**
 * The intro of the client.
 *
 * The intro shows the mark of the project while the native core starts.  It
 * hands over to the client when the animation is over, when the animation
 * cannot be loaded, when it takes longer than [Intro.TIMEOUT_MILLIS] or
 * when the screen is tapped.  The client therefore never waits for the
 * intro.
 */
@Composable
fun BrandIntro(onFinished: () -> Unit) {
    val compositionResult = rememberLottieComposition(
        LottieCompositionSpec.RawRes(R.raw.blackbox_logo_intro)
    )
    val composition by compositionResult
    val progress by animateLottieCompositionAsState(
        composition = composition,
        iterations = 1
    )
    val description = stringResource(R.string.brand_intro_description)

    LaunchedEffect(
        compositionResult.isComplete,
        compositionResult.isFailure,
        composition
    ) {
        when {
            composition != null -> {
                // The animation is on the screen: wait for its end, but
                // never longer than the timeout of the intro.
                withTimeoutOrNull(Intro.TIMEOUT_MILLIS) {
                    snapshotFlow { progress }.first { it >= 0.999f }
                }
                onFinished()
            }
            compositionResult.isFailure -> onFinished()
            else -> {
                // The animation is still on its way.  The intro waits for
                // it, but not longer than the timeout: an animation that
                // never arrives must not keep the client hostage.
                withTimeoutOrNull(Intro.TIMEOUT_MILLIS) {
                    snapshotFlow { compositionResult.isComplete || compositionResult.isFailure }
                        .first { it }
                }
                onFinished()
            }
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(BrandSurface)
            .clickable(onClick = onFinished)
            .semantics { contentDescription = description }
    ) {
        if (composition != null) {
            LottieAnimation(
                composition = composition,
                progress = { progress },
                modifier = Modifier.fillMaxSize(),
                contentScale = ContentScale.Fit
            )
        }
    }
}
