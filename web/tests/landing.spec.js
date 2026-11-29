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

        await expect(page.locator('h1')).toHaveText('Whorrent');
        await expect(page.locator('.brand__name')).toHaveText('Whorrent');
        // The mark of the header and the mark of the hero are drawn.
        await expect(page.locator('.brand__mark svg path')).toHaveCount(10);
        await expect(page.locator('.hero__mark svg path')).toHaveCount(10);

        expect(pageFailures, `console: ${pageFailures.join(' | ')}`).toEqual([]);
    });

    test('the intro plays the animation of the brand and goes away', async ({ page }) => {
        await page.goto('/');

        const intro = page.locator('#intro');
        await expect(intro).toBeVisible();

        // The animation is drawn: one group per piece of the mark.
        await expect(page.locator('#intro-mark svg g')).toHaveCount(10);

        // The arrow moves while the intro is on the screen.
        const arrow = page.locator('#intro-mark svg g').last();
        const before = await arrow.getAttribute('transform');
        await page.waitForTimeout(400);
        const after = await arrow.getAttribute('transform');
        expect(after, 'the animation does not move').not.toBe(before);

        // The intro gives the page back on its own.
        await expect(intro).toBeHidden({ timeout: 20000 });
    });

    test('the page works when the animation cannot be loaded', async ({ page }) => {
        await page.route('**/brand/whorrent-logo-intro.json', (route) =>
            route.fulfill({ status: 404, body: 'not found' })
        );

        await page.goto('/');

        // The intro never blocks the page.
        await expect(page.locator('#intro')).toBeHidden({ timeout: 20000 });
        await expect(page.locator('h1')).toHaveText('Whorrent');
        await expect(page.locator('.brand__mark svg path')).toHaveCount(10);
    });

    test('the link to the QA console leads to the console', async ({ page }) => {
        await page.goto('/');
        await page.locator('.site-nav__console').click();

        await expect(page).toHaveURL(/\/index\.html$/);
        await expect(page).toHaveTitle('Whorrent QA console');
    });
});
