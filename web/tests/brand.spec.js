// The artefacts of the brand.
//
// The brand of the project is built by tools/build_brand.py.  These checks
// make sure that the artefacts that are deployed are the ones that the
// generator writes: the animation of the landing site, the animation of
// the Android client and the icon of the launcher may not drift apart.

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

const ANIMATION = 'assets/brand/whorrent-logo-intro.json';

test.describe('the brand of the project', () => {
    test('the animation of the landing site is the animation of the client', () => {
        const canonical = readBytes(ANIMATION);
        expect(readBytes('web/brand/whorrent-logo-intro.json')).toEqual(canonical);
        expect(readBytes('android/app/src/main/res/raw/whorrent_logo_intro.json')).toEqual(canonical);
    });

    test('the animation carries the mark and the arrow', () => {
        const animation = JSON.parse(read(ANIMATION));
        expect(animation.fr).toBe(24);
        expect(animation.op - animation.ip).toBe(96);
        expect(animation.w).toBe(720);
        expect(animation.h).toBe(1280);

        const names = animation.layers.map((layer) => layer.nm);
        expect(names.length).toBe(10);
        expect(names).toContain('arrow');
        expect(names).toContain('front-bottom-right');

        // The layers of a Lottie document are drawn from the last one to
        // the first one, therefore the arrow has to be the frontmost one.
        expect(animation.layers[0].nm).toBe('arrow');

        // The colour of the arrow is the lime of the brand.
        const fill = animation.layers[0].shapes[0].it.find((item) => item.ty === 'fl');
        expect(fill.c.k).toEqual([0.5216, 0.9922, 0.0588, 1]);
    });

    test('every piece of the animation moves on its own', () => {
        const animation = JSON.parse(read(ANIMATION));
        for (const layer of animation.layers) {
            expect(layer.ks.p.a, `${layer.nm} does not move`).toBe(1);
            expect(layer.ks.p.k.length, `${layer.nm} has no keyframes`).toBe(2);
            expect(layer.ks.o.a, `${layer.nm} does not fade in`).toBe(1);
            const [from, to] = layer.ks.p.k;
            expect(from.t, `${layer.nm} starts too late`).toBeLessThan(animation.op);
            expect(to.t, `${layer.nm} ends too late`).toBeLessThanOrEqual(animation.op);
        }
    });

    test('the mark of the landing site and the mark of the client are the same', () => {
        const module = read('web/brand/mark.js');
        const svg = read('web/brand/whorrent-mark.svg');
        const foreground = read(
            'android/app/src/main/res/drawable/ic_launcher_foreground.xml'
        );

        // The colours of the brand.
        for (const colour of ['#FFFFFF', '#CED5DF', '#85FD0F']) {
            expect(module, `the mark of the page misses ${colour}`).toContain(colour);
            expect(svg, `the mark of the page misses ${colour}`).toContain(colour);
            expect(foreground, `the icon of the client misses ${colour}`).toContain(colour);
        }

        // The pieces of the mark.
        const pieces = (module.match(/colour: '/g) || []).length;
        expect(pieces).toBe(10);
        expect((svg.match(/<path /g) || []).length).toBe(10);
        expect((foreground.match(/<path/g) || []).length).toBe(10);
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

        // The monochrome layer carries the arrow, it is the part of the
        // mark that stays readable in one colour.
        const monochrome = read(
            'android/app/src/main/res/drawable/ic_launcher_monochrome.xml'
        );
        expect((monochrome.match(/<path/g) || []).length).toBe(1);

        // The icon of the launchers that do not know the adaptive icons.
        const legacy = read('android/app/src/main/res/mipmap-anydpi/ic_launcher.xml');
        expect(legacy).toContain('<vector');
        expect(read('android/app/src/main/res/mipmap-anydpi/ic_launcher_round.xml'))
            .toContain('<vector');
    });
});
