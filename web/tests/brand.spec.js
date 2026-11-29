// The artefacts of the brand.
//
// The brand of the project is built by tools/build_brand.py from the
// delivered animation.  These checks make sure that the artefacts that
// are deployed are the ones that the generator writes: the animation of
// the landing site, the animation of the Android client and the icon of
// the launcher may not drift apart.

const fs = require('fs');
const path = require('path');
const { test, expect } = require('@playwright/test');

const repository = path.resolve(__dirname, '..', '..');

/** The content of a file of the repository. */
function read(relative) {
    return fs.readFileSync(path.join(repository, relative), 'utf8');
}

/** The bytes of a file of the repository. */
function readBytes(relative) {
    return fs.readFileSync(path.join(repository, relative));
}

const SOURCE = 'assets/brand/source/logo-intro.json';
const ANIMATION = 'assets/brand/blackbox-logo-intro.json';

/** The names of the layers of the delivered animation. */
const LAYERS = [
    'Download arrow',
    'Top left front',
    'Top left side',
    'Top right side',
    'Top right front',
    'Left lower front',
    'Left lower side',
    'Right lower side',
    'Right lower front',
    'Bottom front',
    'Bottom side',
    'Notch left',
    'Notch right',
    'Dark rounded app tile',
    'Background',
];

test.describe('the brand of the project', () => {
    test('the animation of the landing site is the animation of the client', () => {
        const canonical = readBytes(ANIMATION);
        expect(readBytes('web/brand/blackbox-logo-intro.json')).toEqual(canonical);
        expect(readBytes('android/app/src/main/res/raw/blackbox_logo_intro.json')).toEqual(canonical);
    });

    test('the animation is the delivered animation', () => {
        const delivered = JSON.parse(read(SOURCE));
        const animation = JSON.parse(read(ANIMATION));

        expect(animation.fr).toBe(24);
        expect(animation.op - animation.ip).toBe(96);
        expect(animation.w).toBe(720);
        expect(animation.h).toBe(1280);

        // The layers of the delivered animation, in the very same order.
        expect(animation.layers.map((layer) => layer.nm))
            .toEqual(delivered.layers.map((layer) => layer.nm));
        expect(animation.layers.map((layer) => layer.nm)).toEqual(LAYERS);

        // The markers of the animation: the intro starts at the first frame
        // and the mark is resolved at the sixtieth.
        expect(animation.markers.map((marker) => marker.cm))
            .toEqual(['Intro start', 'Logo resolved']);
        expect(animation.markers[1].tm).toBe(60);
    });

    test('the animation carries the mark and the arrow', () => {
        const animation = JSON.parse(read(ANIMATION));

        // The layers of a Lottie document are drawn from the last one to
        // the first one, therefore the arrow has to be the frontmost one.
        expect(animation.layers[0].nm).toBe('Download arrow');

        // The colour of the arrow is the lime of the brand.
        const arrow = animation.layers[0];
        const fill = arrow.shapes.find((item) => item.ty === 'fl');
        expect(fill.c.k[0]).toBeCloseTo(0.341, 3);
        expect(fill.c.k[1]).toBeCloseTo(0.898, 3);
        expect(fill.c.k[2]).toBeCloseTo(0.11, 3);
    });

    test('every piece of the animation moves on its own', () => {
        const animation = JSON.parse(read(ANIMATION));

        // The tile and the background are still, they are the surface of
        // the mark and not a piece of it.
        for (const name of ['Dark rounded app tile', 'Background']) {
            const layer = animation.layers.find((item) => item.nm === name);
            expect(layer, `${name} is missing`).toBeTruthy();
            expect(layer.ks.p.a, `${name} moves`).toBe(0);
        }

        const pieces = animation.layers.filter(
            (layer) => !['Dark rounded app tile', 'Background'].includes(layer.nm)
        );
        expect(pieces.length).toBe(13);

        for (const layer of pieces) {
            expect(layer.ks.p.a, `${layer.nm} does not move`).toBe(1);
            expect(layer.ks.o.a, `${layer.nm} does not fade in`).toBe(1);
            expect(layer.ks.r.a, `${layer.nm} does not turn`).toBe(1);
            const times = layer.ks.p.k.map((keyframe) => keyframe.t);
            expect(times[0], `${layer.nm} starts too late`).toBeLessThan(animation.op);
            expect(
                times[times.length - 1],
                `${layer.nm} ends too late`
            ).toBeLessThanOrEqual(animation.op);
        }

        // The pieces come in one after the other: the box is built piece by
        // piece and the arrow drops into the opening at the end.
        const starts = pieces.map((layer) => layer.ks.p.k[0].t).sort((a, b) => a - b);
        expect(starts).toEqual([5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 32]);
    });

    test('the mark of the landing site and the mark of the client are the same', () => {
        const module = read('web/brand/mark.js');
        const svg = read('web/brand/blackbox-mark.svg');
        const foreground = read(
            'android/app/src/main/res/drawable/ic_launcher_foreground.xml'
        );

        // The colours of the brand, read from the delivered animation.
        for (const colour of ['#F5F7FA', '#D6DEE6', '#57E51C']) {
            expect(module, `the mark of the page misses ${colour}`).toContain(colour);
            expect(svg, `the mark of the page misses ${colour}`).toContain(colour);
            expect(foreground, `the icon of the client misses ${colour}`).toContain(colour);
        }

        // The pieces of the mark: the thirteen pieces of the box and the
        // arrow, the tile that carries them is the background.
        const pieces = (module.match(/colour: '/g) || []).length;
        expect(pieces).toBe(13);
        expect((svg.match(/<path /g) || []).length).toBe(13);
        expect((foreground.match(/<path/g) || []).length).toBe(13);

        // The pieces of the page and of the client are the same ones.
        for (const name of ['Download arrow', 'Top left front', 'Notch right']) {
            expect(module, `the mark of the page misses ${name}`).toContain(name);
        }
    });

    test('the mark of the page and of the client have the same geometry', () => {
        const svg = read('web/brand/blackbox-mark.svg');
        const foreground = read(
            'android/app/src/main/res/drawable/ic_launcher_foreground.xml'
        );

        // The path of the arrow of the page and of the icon of the client.
        const page = svg.match(/<path d="([^"]+)" fill="#57E51C"\/>/);
        const icon = foreground.match(
            /android:fillColor="#57E51C"\s*\n\s*android:pathData="([^"]+)"/
        );
        expect(page, 'the mark of the page has no arrow').toBeTruthy();
        expect(icon, 'the icon of the client has no arrow').toBeTruthy();

        // The arrow keeps its shape: the page and the icon draw the same
        // outline, only the scale of the icon is different.
        const numbers = (value) => (value.match(/-?\d+(\.\d+)?/g) || []).map(Number);
        const pagePoints = numbers(page[1]);
        const iconPoints = numbers(icon[1]);
        expect(pagePoints.length).toBe(iconPoints.length);
        expect(pagePoints.length).toBeGreaterThan(8);

        // The icon is a scaled and moved copy of the page: both draw the
        // same outline.  The copy is fitted with a straight line and the
        // rest of the points have to lie on it.
        const axes = (points) => [
            points.filter((_, index) => index % 2 === 0),
            points.filter((_, index) => index % 2 === 1),
        ];
        const [pageXs, pageYs] = axes(pagePoints);
        const [iconXs, iconYs] = axes(iconPoints);
        const residuals = [];
        for (const [from, to] of [[pageXs, iconXs], [pageYs, iconYs]]) {
            const count = from.length;
            const meanFrom = from.reduce((sum, value) => sum + value, 0) / count;
            const meanTo = to.reduce((sum, value) => sum + value, 0) / count;
            let covariance = 0;
            let variance = 0;
            for (let index = 0; index < count; index += 1) {
                covariance += (from[index] - meanFrom) * (to[index] - meanTo);
                variance += (from[index] - meanFrom) ** 2;
            }
            const scale = variance === 0 ? 1 : covariance / variance;
            const shift = meanTo - scale * meanFrom;
            for (let index = 0; index < count; index += 1) {
                residuals.push(Math.abs(to[index] - (scale * from[index] + shift)));
            }
        }
        expect(
            Math.max(...residuals),
            'the arrow of the icon has another shape'
        ).toBeLessThan(0.01);
    });

    test('the launcher knows the adaptive icon', () => {
        const manifest = read('android/app/src/main/AndroidManifest.xml');
        expect(manifest).toContain('android:icon="@mipmap/ic_launcher"');
        expect(manifest).toContain('android:roundIcon="@mipmap/ic_launcher_round"');

        const adaptive = read('android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml');
        expect(adaptive).toContain('<adaptive-icon');
        expect(adaptive).toContain('@drawable/ic_launcher_foreground');
        expect(adaptive).toContain('@drawable/ic_launcher_background');
        expect(adaptive).toContain('@drawable/ic_launcher_monochrome');
        expect(adaptive).toContain('<monochrome');

        // The monochrome layer carries the whole mark in one colour: the
        // pieces keep their place, only their colour is left out.
        const monochrome = read(
            'android/app/src/main/res/drawable/ic_launcher_monochrome.xml'
        );
        expect((monochrome.match(/<path/g) || []).length).toBe(13);
        expect(monochrome).not.toContain('#57E51C');

        // The icon of the launchers that do not know the adaptive icons.
        const legacy = read('android/app/src/main/res/mipmap-anydpi/ic_launcher.xml');
        expect(legacy).toContain('<vector');
        expect(read('android/app/src/main/res/mipmap-anydpi/ic_launcher_round.xml'))
            .toContain('<vector');
    });

    test('the client names the product the same way everywhere', () => {
        const strings = read('android/app/src/main/res/values/strings.xml');
        expect(strings).toContain('BlackBox - anonymous torrents');

        const landing = read('web/landing.html');
        expect(landing).toContain('BlackBox - anonymous torrents');

        const console_ = read('web/index.html');
        expect(console_).toContain('BlackBox - anonymous torrents');
    });
});
