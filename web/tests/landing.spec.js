// The landing site of the project.
//
// The page shows the mark of the brand and plays the intro of the brand.
// The intro must never keep the page hostage: when the animation cannot be
// loaded the page is shown right away.

const { test, expect } = require('@playwright/test');

// The console errors of the last page, they are part of every failure
// message because a silent exception is the usual cause.
let pageFailures = [];

test.describe('the landing site', () => {
    test.beforeEach(async ({ page }) => {
        const failures = [];
        page.on('pageerror', (error) => failures.push(String(error)));
        page.on('console', (message) => {
            if (message.type() === 'error') failures.push(message.text());
        });
        pageFailures = failures;
        // The intro is skipped when the reader asked for less movement, the
        // tests want to see it.
        await page.emulateMedia({ reducedMotion: 'no-preference' });
    });

    test('the page shows the mark and the name of the project', async ({ page }) => {
        await page.goto('/');

        // The intro plays first and hands over to the page.
        await expect(page.locator('#intro')).toBeHidden({ timeout: 20000 });

        await expect(page.locator('h1')).toHaveText('BlackBox - anonymous torrents');
        await expect(page.locator('.brand__name')).toHaveText('BlackBox');
        // The mark of the header and the mark of the hero are drawn: the
        // thirteen pieces of the box and the arrow.
        await expect(page.locator('.brand__mark svg path')).toHaveCount(13);
        await expect(page.locator('.hero__mark svg path')).toHaveCount(13);

        expect(pageFailures, `console: ${pageFailures.join(' | ')}`).toEqual([]);
    });

    test('the intro plays the animation of the brand and goes away', async ({ page }) => {
        await page.goto('/');

        const intro = page.locator('#intro');
        await expect(intro).toBeVisible();

        // The animation is drawn: one group per piece of the mark, plus
        // the tile that carries it and the background of the animation.
        await expect(page.locator('#intro-mark svg g[data-layer]')).toHaveCount(15);

        // The first piece of the box turns into its place while the intro
        // is on the screen.  It starts turned by eight degrees and ends
        // straight, so the end of its movement proves that the animation
        // runs.
        const piece = page.locator('#intro-mark svg g[data-layer="Top left front"]');
        await expect(piece).toHaveCount(1);
        await expect
            .poll(async () => piece.getAttribute('transform'), { timeout: 15000 })
            .toContain('rotate(0)');

        // The arrow drops into the opening and becomes visible.  The
        // opacity of an SVG element is a number between zero and one.
        const arrow = page.locator('#intro-mark svg g[data-layer="Download arrow"]');
        await expect(arrow).toHaveCount(1);
        await expect
            .poll(async () => Number(await arrow.getAttribute('opacity')), { timeout: 15000 })
            .toBeGreaterThan(0.9);

        // The intro gives the page back on its own.
        await expect(intro).toBeHidden({ timeout: 20000 });
    });

    test('the intro is skipped when the reader asked for less movement', async ({ page }) => {
        await page.emulateMedia({ reducedMotion: 'reduce' });
        await page.goto('/');

        await expect(page.locator('#intro')).toBeHidden({ timeout: 20000 });
        await expect(page.locator('h1')).toHaveText('BlackBox - anonymous torrents');
    });

    test('the page works when the animation cannot be loaded', async ({ page }) => {
        await page.route('**/brand/blackbox-logo-intro.json', (route) =>
            route.fulfill({ status: 404, body: 'not found' })
        );

        await page.goto('/');

        // The intro never blocks the page.
        await expect(page.locator('#intro')).toBeHidden({ timeout: 20000 });
        await expect(page.locator('h1')).toHaveText('BlackBox - anonymous torrents');
        await expect(page.locator('.brand__mark svg path')).toHaveCount(13);
    });

    test('the page tells the visitor that the public network is never contacted', async ({ page }) => {
        await page.goto('/');
        await expect(page.locator('#intro')).toBeHidden({ timeout: 20000 });

        // The rendered text is read with its whitespace collapsed: the
        // width of the window decides where the lines of the page
        // break, and the words of the page do not depend on it.
        const text = async (selector) =>
            (await page.locator(selector).innerText()).replace(/\s+/g, ' ');

        // The site is the first thing that a visitor reads.  It has to
        // say that the client speaks one private network and that the
        // public network of BitTorrent is never contacted: a visitor
        // that does not know that believes in a privacy that the client
        // does not have.
        const network = await text('#network');
        expect(network).toContain('One network, and it is private');
        // The three paths that give the address of the client to a
        // stranger are named one by one, so that a visitor knows what
        // the client does not do.
        expect(network).toContain('never asks a tracker of the public network');
        expect(network).toContain('never joins the public distributed hash table');
        expect(network).toContain('never connects to a peer of a public swarm');
        expect(network).toContain('the address of a client to a stranger');

        // The limits are the most important part of the page, and they
        // carry the same truth.
        const limits = await text('#limits');
        expect(limits).toContain('public network of BitTorrent is never contacted');
        expect(limits).toContain('resolved inside the overlay instead');

        // The page does not offer a public mode any more: a mode that
        // gives the address of the client to a stranger is not part of
        // this project.
        const body = await text('body');
        expect(body).not.toContain('Standard mode');
        expect(body).not.toContain('standard mode');
        expect(body).not.toContain('The two modes');
    });

    test('the link to the QA console leads to the console', async ({ page }) => {
        await page.goto('/');
        await page.locator('.site-nav__console').click();

        await expect(page).toHaveURL(/\/index\.html$/);
        await expect(page).toHaveTitle('BlackBox - anonymous torrents QA console');
    });
});
