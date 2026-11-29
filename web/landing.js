// The landing site of Whorrent.
//
// The page shows the mark of the brand and plays the intro of the brand.
// The intro is the very same Lottie document that the Android client
// plays, so the two intros cannot drift apart.
//
// The intro never keeps the page hostage: it is hidden until the script
// starts it, it gives up after the same timeout as the application and it
// disappears when the animation cannot be loaded.

import { BRAND_PIECES, BRAND_VIEWBOX } from './brand/mark.js';
import { LottiePlayer } from './brand/lottie.js';

const SVG_NAMESPACE = 'http://www.w3.org/2000/svg';

// The same limit as the application: the intro never blocks the client.
const INTRO_TIMEOUT_MILLIS = 8000;

const ANIMATION_URL = './brand/whorrent-logo-intro.json';

/** Draws the mark of the brand into a container of the page. */
function renderMark(container) {
    const svg = document.createElementNS(SVG_NAMESPACE, 'svg');
    svg.setAttribute('viewBox', BRAND_VIEWBOX);
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    for (const piece of BRAND_PIECES) {
        const path = document.createElementNS(SVG_NAMESPACE, 'path');
        path.setAttribute('d', piece.path);
        path.setAttribute('fill', piece.colour);
        svg.appendChild(path);
    }
    container.replaceChildren(svg);
}

/** Whether the reader asked for less movement. */
function prefersReducedMotion() {
    return window.matchMedia
        && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/** Removes the intro of the page. */
function dismissIntro(intro) {
    intro.hidden = true;
}

/**
 * Plays the intro of the brand.
 *
 * The intro is only shown when it can really be played.  When the
 * animation cannot be loaded the page is simply shown, and when the
 * animation takes longer than the timeout the page is shown as well.
 */
async function playIntro(intro, mark) {
    if (prefersReducedMotion()) {
        return;
    }

    let animation = null;
    try {
        const response = await fetch(ANIMATION_URL, { cache: 'no-store' });
        if (!response.ok) {
            throw new Error(`the animation answered with ${response.status}`);
        }
        animation = await response.json();
    } catch (error) {
        // The page without the intro is better than a page that waits.
        console.warn('the intro of the brand is skipped:', error);
        return;
    }

    intro.hidden = false;

    let done = false;
    const finish = () => {
        if (done) {
            return;
        }
        done = true;
        clearTimeout(guard);
        dismissIntro(intro);
    };

    const guard = setTimeout(finish, INTRO_TIMEOUT_MILLIS);

    let player = null;
    try {
        player = new LottiePlayer(mark, animation, { onComplete: finish });
    } catch (error) {
        // An animation that cannot be drawn is no reason to keep the page
        // waiting.
        console.warn('the intro of the brand is skipped:', error);
        finish();
        return;
    }

    mark.addEventListener('click', finish, { once: true });
    player.play();
}

function main() {
    for (const container of document.querySelectorAll('[data-brand-mark]')) {
        renderMark(container);
    }

    const intro = document.getElementById('intro');
    const mark = document.getElementById('intro-mark');
    if (intro && mark) {
        playIntro(intro, mark);
    }
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', main);
} else {
    main();
}
