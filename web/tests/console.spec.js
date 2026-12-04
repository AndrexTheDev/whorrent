// End to end validation of the BlackBox core inside Chromium.
//
// The test drives the browser QA console, which runs the very same Rust core
// as the Android client (only the binding differs: WebAssembly instead of
// JNI).  Every assertion therefore checks the behaviour of the real core.

const { test, expect } = require('@playwright/test');

// The console errors of the last page, they are part of every failure
// message because a silent exception in the engine is the usual cause.
let pageFailures = [];

// What the page says about the engine of the test: the state of the
// console, the reason of the last call that the core refused, and the
// transfers that the engine holds.  A test that only says "the transfer is
// not visible" leaves the reader with the question of why, and the answer
// is on the page.
async function engineState(page) {
    return page.evaluate(() => ({
        error: window.__blackboxError,
        engine: document.querySelector('#engine-state')?.textContent,
        addReason: window.__blackboxAddReason,
        settings: document.querySelector('#settings-notice')?.textContent,
        torrents: window.__blackboxTorrents,
        ticks: window.__blackboxTicks,
    }));
}

test.describe('BlackBox core in the browser', () => {
    test.beforeEach(async ({ page }) => {
        const failures = [];
        page.on('pageerror', (error) => failures.push(String(error)));
        pageFailures = failures;
        page.on('console', (message) => {
            if (message.type() === 'error') failures.push(message.text());
        });
        await page.goto('/index.html');
        try {
            await page.waitForFunction(
                () => window.__blackboxReady === true || window.__blackboxError !== undefined,
                null,
                { timeout: 45000 }
            );
        } catch (error) {
            const bootError = await page.evaluate(() => window.__blackboxError);
            throw new Error(
                `the console did not boot: ${error.message} | ` +
                `boot error: ${bootError} | ` +
                `console: ${failures.join(' | ')}`
            );
        }
        const bootError = await page.evaluate(() => window.__blackboxError);
        expect(bootError, `the console reported: ${failures.join(' | ')}`).toBeUndefined();
        expect(failures).toEqual([]);
    });

    test('the console says that the public network is never contacted', async ({ page }) => {
        // The rendered text is read with its whitespace collapsed: the
        // width of the window decides where the lines of the page
        // break, and the words of the page do not depend on it.
        const text = async (selector) =>
            (await page.locator(selector).innerText()).replace(/\s+/g, ' ');

        // The console drives the private overlay, and it has to say so:
        // the public network of BitTorrent is never contacted, because a
        // tracker and the peers of a public swarm would see the address
        // of the client.
        await page.locator('.tab[data-tab="privacy"]').click();
        const privacy = await text('#panel-privacy');
        expect(privacy).toContain('private overlay');
        expect(privacy).toContain('never contacted');
        expect(privacy).toContain('see your address');

        await page.locator('.tab[data-tab="settings"]').click();
        const about = await text('#settings-about');
        expect(about).toContain('private overlay');
        expect(about).toContain('never contacted');
        expect(about).toContain('sees your address');

        // The panel of the publications names its own limits, next to the
        // button that publishes: a withdrawal is a withdrawal of this
        // directory, the node that published the content is its only
        // seeder, and a search result carries no secret.
        await page.locator('.tab[data-tab="publish"]').click();
        const publish = await text('#panel-publish');
        expect(publish).toContain('withdrawal takes the announcement out');
        expect(publish).toContain('does not revoke the magnet link');
        expect(publish).toContain('only seeder');
        expect(publish).toContain('carries no secret');

        // The console offers no public mode: the privacy level that
        // offers the least privacy is called `fast`, and not `standard`,
        // because the word belonged to the public mode of BitTorrent.
        const body = await text('body');
        expect(body).not.toContain('standard mode');
        const levels = (await page.locator('#privacy-level option').allTextContents())
            .join(' ');
        expect(levels).toContain('fast');
        expect(levels).not.toContain('standard');
    });

    test('the engine starts and reports its privacy level', async ({ page }) => {
        await expect(page.locator('#engine-state')).toHaveText('ready');
        await expect(page.locator('#core-version')).toContainText('core ');

        await page.locator('.tab[data-tab="privacy"]').click();
        const transport = page.locator('#privacy-transport');
        await expect(transport).toContainText('Privacy level');
        await expect(transport).toContainText('balanced');
        await expect(transport).toContainText('Padded frame size');
        // The paranoid padding of the balanced profile is 10 KiB.
        await expect(transport).toContainText('10240 B');
        await expect(page.locator('#privacy-discovery')).toContainText('split_pir');
        // A packet that could not be understood is counted, so that it
        // does not disappear without a trace.
        await expect(page.locator('#privacy-counters')).toContainText('Packets dropped');
    });

    test('a blind search resolves a content without leaking the keyword', async ({ page }) => {
        await page.locator('#search-input').fill('blackbox');
        await page.locator('#search-button').click();

        const results = page.locator('#search-results .result');
        await expect(results).toHaveCount(1);
        await expect(results.first()).toContainText('split_pir');
        await expect(results.first()).toContainText('never saw the keyword');
    });

    test('a transfer runs over the private route and is blinded on disk', async ({ page }) => {
        await page.locator('#search-input').fill('blackbox');
        await page.locator('#search-button').click();
        await page.locator('#search-results button[data-action="download"]').click();

        await expect(page.locator('.tab[data-tab="transfers"]')).toHaveClass(/tab-active/);
        const transfer = page.locator('#transfer-list .result').first();
        await expect(
            transfer,
            `console: ${pageFailures.join(' | ')} | engine: ${JSON.stringify(
                await engineState(page)
            )}`
        ).toBeVisible();

        // The transfer worker runs in the browser, the console pumps the
        // overlay, so the chunks arrive within a few seconds.
        await expect(transfer).toContainText(/seeding|downloading|completed/, { timeout: 60000 });
        let lastState = '';
        try {
            await expect
                .poll(
                    async () => {
                        lastState = await transfer.locator('p').first().innerText();
                        return /seeding/.test(lastState);
                    },
                    { timeout: 90000, message: () => `state: ${lastState}` }
                )
                .toBe(true);
        } catch (error) {
            const snapshot = await page.evaluate(() => ({
                torrents: window.__blackboxTorrents,
                diagnostics: window.__blackboxDiagnostics,
            }));
            const inner = String(error.message).replace(/\s+/g, ' ');
            throw new Error(
                `the transfer did not finish: ${inner} | state: ${lastState} | ` +
                `torrents: ${JSON.stringify(snapshot.torrents)} | ` +
                `diagnostics: ${JSON.stringify(snapshot.diagnostics)} | ` +
                `console: ${pageFailures.join(' | ')}`
            );
        }

        await page.locator('.tab[data-tab="privacy"]').click();
        await expect(page.locator('#privacy-storage')).toContainText('Blinded blocks');
        const blocks = await page.locator('#privacy-storage dd').nth(0).innerText();
        expect(Number(blocks)).toBeGreaterThan(0);
        await expect(page.locator('#audit-store')).toContainText('clean');
    });

    test('the adversarial self test passes in the browser', async ({ page }) => {
        await page.locator('.tab[data-tab="audit"]').click();
        await page.locator('#audit-button').click();

        const scenarios = page.locator('#audit-results .scenario');
        // The self test of the core is the list, the console shows what the
        // core reports: the count is not a number of the page.
        await expect(scenarios, `console: ${pageFailures.join(' | ')}`).toHaveCount(12);
        for (let index = 0; index < 12; index += 1) {
            await expect(scenarios.nth(index)).toContainText('PASS');
        }
        await expect(scenarios.nth(0)).toContainText('Sybil and eclipse resistance');
        await expect(scenarios.nth(1)).toContainText('Disk forensics audit');
        await expect(scenarios.nth(2)).toContainText('Liveness ping leak');
        await expect(scenarios.nth(3)).toContainText('Padding and frame inspection');
        await expect(scenarios.nth(4)).toContainText('Descriptor substitution by a malicious provider');
        await expect(scenarios.nth(5)).toContainText('A publisher that floods the directory');
        await expect(scenarios.nth(6)).toContainText('A peer that knows the route but not the secret');
        await expect(scenarios.nth(7)).toContainText('A peer that asks for a huge reply path');
        await expect(scenarios.nth(8)).toContainText('A relay that is used to reach a host of the network');
        await expect(scenarios.nth(9)).toContainText('A peer that names a host of the attacker in the reply path');
        await expect(scenarios.nth(10)).toContainText('The count of the packets of a transfer');
        // Roadmap 1.1: the gap is measured, so it appears in the self test of
        // the console instead of only in the roadmap.  The scenario passes
        // while the receiver of a route is the exit of it.
        await expect(scenarios.nth(11)).toContainText(
            'The directory hands the sender the address of the receiver'
        );
    });

    test('the privacy level can be changed at runtime', async ({ page }) => {
        await page.locator('.tab[data-tab="settings"]').click();
        await page.locator('#privacy-level').selectOption('paranoid');
        await page.locator('#apply-settings').click();
        await expect(page.locator('#engine-state')).toHaveText('ready');
        // The user has to know that the restart stopped the transfers.
        await expect(page.locator('#settings-notice')).toContainText('restarted');

        await page.locator('.tab[data-tab="privacy"]').click();
        await expect(page.locator('#privacy-transport')).toContainText('paranoid');
    });

    test('the cover traffic of a session can be switched on', async ({ page }) => {
        // Item 2.4: the mechanism existed in the core and no surface reached
        // it, so the count of the frames of a transfer followed the transfer
        // on every client the project ships.  The panel says what the trade
        // is, the core says which level it recommends, and the level reaches
        // the engine that runs.
        await page.locator('.tab[data-tab="settings"]').click();
        await expect(page.locator('#panel-settings')).toContainText('cover traffic');
        // The recommendation is a number of the protocol; the console reads
        // it from the diagnostics of the engine.
        // The diagnostics are lifted from the panel by the boot of the
        // console; a page that boots with the console of the tab of the
        // settings waits for the first read here.
        await expect
            .poll(() =>
                page.evaluate(
                    () =>
                        window.__blackboxDiagnostics &&
                        window.__blackboxDiagnostics.recommended_cover_frames
                )
            )
            .toBeGreaterThan(1);
        const recommended = await page.evaluate(
            () => window.__blackboxDiagnostics.recommended_cover_frames
        );
        expect(recommended).toBeGreaterThan(1);
        await expect(page.locator('#cover-recommendation')).toContainText(
            `recommends ${recommended}`
        );

        await page.locator('#cover-frames').fill(String(recommended));
        await page.locator('#apply-settings').click();
        await expect(page.locator('#engine-state')).toHaveText('ready');

        // The engine that runs is the one with the setting: the diagnostics
        // name the level, and the console says that the count of the frames
        // no longer follows the transfer.
        await expect(page.locator('#settings-runtime')).toContainText(
            `${recommended} frames per session`
        );
        const level = await page.evaluate(() => window.__blackboxDiagnostics.cover_frames);
        expect(level).toBe(recommended);
    });

    test('a level of one cover frame is refused with its reason', async ({ page }) => {
        // The core refuses a level of one: every message would be a session
        // of its own.  The refusal reaches the console and the engine that
        // runs is the one that ran before.
        await page.locator('.tab[data-tab="settings"]').click();
        await page.locator('#cover-frames').fill('1');
        await page.locator('#apply-settings').click();
        await expect(page.locator('#engine-state')).toContainText('cover');
        await expect(page.locator('#settings-notice')).toContainText('not restarted');
    });

    test('a refused command of a transfer reaches the user', async ({ page }) => {
        // The engine answers every command with a document that says
        // whether it worked.  A command that was refused must not be
        // swallowed, otherwise the console would show a state that the
        // engine does not have.
        const refused = await page.evaluate(() =>
            window.__blackboxCommand('pause', 'a-transfer-that-does-not-exist')
        );
        expect(refused).toBe(false);
        await expect(page.locator('#engine-state')).toContainText('not found');
    });

    test('a refused self test shows its reason', async ({ page }) => {
        // The self test is the answer to the question whether the client
        // defends itself.  A refusal that is shown as "did not run yet"
        // hides the reason of the failure.
        await page.evaluate(() => {
            window.__blackboxRenderAudit(null, 'the self test could not be started');
        });

        const results = page.locator('#audit-results');
        await expect(results).toContainText('the self test could not be started');
        await expect(results).not.toContainText('did not run yet');
    });

    test('a refused read of the diagnostics shows its reason', async ({ page }) => {
        // The numbers of the privacy screen are the ones of the last read.
        // A read that failed has to say so, otherwise the user reads stale
        // numbers as the state of the engine now.
        await page.evaluate(() => {
            window.__blackboxRenderPrivacy(null, 'the engine did not answer');
        });

        const transport = page.locator('#privacy-transport');
        await expect(transport).toContainText('the engine did not answer');
    });

    test('a refused read of the transfers shows its reason', async ({ page }) => {
        // The list of the transfers is the one of the last read.  A read
        // that failed has to say so, otherwise the user reads a stale list
        // as the list of the transfers now.
        await page.evaluate(() => {
            window.__blackboxRenderTransfers([], 'the engine did not answer');
        });

        const transfers = page.locator('#transfer-list');
        await expect(transfers).toContainText('the engine did not answer');
        await expect(transfers).not.toContainText('No transfer yet');
    });

    test('a refused search shows its reason', async ({ page }) => {
        // The results that are on the screen are the ones of the last
        // search.  A search that failed has to say so, otherwise the user
        // reads an empty list as the answer of the index.
        await page.evaluate(() => {
            window.__blackboxRenderSearch([], 'the engine did not answer');
        });

        const results = page.locator('#search-results');
        await expect(results).toContainText('the engine did not answer');
        await expect(results).not.toContainText('No result');
    });

    test('a refused download names its reason next to the button', async ({ page }) => {
        // The reason of a refused download belongs to the download and to
        // nothing else: the search that answered is not the reason of the
        // refusal, and a refused search does not take its place.
        await page.locator('#search-input').fill('blackbox');
        await page.locator('#search-button').click();
        await expect(page.locator('#search-results .result')).toHaveCount(1);

        await page.evaluate(() => {
            window.__blackboxState.engine.addTorrent = () =>
                JSON.stringify({
                    ok: false,
                    code: 'refused',
                    message: 'the magnet was refused by the core',
                });
        });
        await page.locator('#search-results button[data-action="download"]').click();

        const results = page.locator('#search-results');
        await expect(results).toContainText('the magnet was refused by the core');
        // The results of the search that answered are still on the screen:
        // the refusal of the download does not empty them and does not
        // claim that the index found nothing.
        await expect(page.locator('#search-results .result')).toHaveCount(1);
    });

    test('a refused restart shows its reason', async ({ page }) => {
        // A start that the core refuses has to name the reason: the user
        // has to know what to change.  The console that ignored the
        // refusal would keep the old engine and say nothing about it.
        const outcome = await page.evaluate(async () => {
            const previous = window.__blackboxState.engine;
            window.__blackboxState.startEngine = () => {
                throw new Error('the configuration asks for 1 index shards');
            };
            document.getElementById('apply-settings').click();
            await new Promise((resolve) => setTimeout(resolve, 400));
            let working = 'the engine does not work';
            try {
                previous.listTorrents();
                working = 'the engine still works';
            } catch (error) {
                working = 'the engine was released';
            }
            return {
                state: document.getElementById('engine-state').textContent,
                notice: document.getElementById('settings-notice').textContent,
                working,
            };
        });

        expect(outcome.state).toContain('1 index shards');
        expect(outcome.notice).toContain('1 index shards');
        // The engine that ran before is still the one that runs: a
        // refused restart does not take the console down.
        expect(outcome.working).toBe('the engine still works');
        // The refusal did not escape as an exception of the page.
        expect(pageFailures.join(' | ')).toBe('');
    });

    test('a restart removes the results of the engine that was replaced', async ({ page }) => {
        // The magnet links of the last search name the provider of the
        // engine that answered it.  After a restart that engine is gone,
        // so the results of the search are results of an engine that does
        // not run any more: they have to leave the screen.
        await page.locator('#search-input').fill('blackbox');
        await page.locator('#search-button').click();
        await expect(page.locator('#search-results .result')).toHaveCount(1);

        await page.locator('.tab[data-tab="settings"]').click();
        await page.locator('#apply-settings').click();
        await expect(page.locator('#engine-state')).toHaveText('ready');

        await page.locator('.tab[data-tab="search"]').click();
        await expect(page.locator('#search-results .result')).toHaveCount(0);
        // The console does not claim that the index found nothing: it
        // says that there is no result to show.
        await expect(page.locator('#search-results')).toContainText('No result');
        expect(await page.evaluate(() => window.__blackboxHits)).toBeNull();
    });

    test('the engine that is replaced is released', async ({ page }) => {        // The engine of the console lives in the memory of the module of
        // the browser.  An engine that is replaced but not released stays
        // there for the whole life of the tab.
        const released = await page.evaluate(async () => {
            const previous = window.__blackboxState.engine;
            document.getElementById('apply-settings').click();
            await new Promise((resolve) => setTimeout(resolve, 750));
            try {
                // The released engine does not answer any more.
                previous.listTorrents();
                return 'the old engine still works';
            } catch (error) {
                return 'released';
            }
        });
        expect(released).toBe('released');
        // The console still works with the engine that replaced it.
        await expect(page.locator('#engine-state')).toHaveText('ready');
    });

    test('the blinded store can be erased', async ({ page }) => {
        // The store of the engine outlives the engine: the files that a
        // restart leaves behind cannot be removed with a cancellation.
        await page.locator('#search-input').fill('blackbox');
        await page.locator('#search-button').click();
        await page.locator('#search-results button[data-action="download"]').click();

        const transfer = page.locator('#transfer-list .result').first();
        await expect(
            transfer,
            `console: ${pageFailures.join(' | ')} | engine: ${JSON.stringify(
                await engineState(page)
            )}`
        ).toBeVisible();

        await page.locator('.tab[data-tab="settings"]').click();
        await page.locator('#wipe-button').click();
        await expect(page.locator('#engine-state')).toContainText('the blinded store is empty');

        // The transfers are gone with the store.
        await page.locator('.tab[data-tab="transfers"]').click();
        await expect(page.locator('#transfer-list .result')).toHaveCount(0);
    });

    test('the reason of a failure of a peer is shown as text', async ({ page }) => {
        // The reason of a failure is written by the peer that answered, it
        // must never be interpreted as markup by the page.
        const payload = '<img src=x onerror="window.__blackboxXss = true">';
        await page.evaluate((message) => {
            window.__blackboxXss = false;
            window.__blackboxRenderTransfers([
                {
                    id: 'transfer-1',
                    name: 'a content',
                    state: 'failed',
                    completed: 0,
                    chunk_count: 4,
                    error: message,
                },
            ]);
        }, payload);

        const transfer = page.locator('#transfer-list .result').first();
        await expect(transfer).toContainText(payload);
        // The markup was not parsed: there is no element and no script ran.
        expect(await page.locator('#transfer-list img').count()).toBe(0);
        await page.waitForTimeout(250);
        expect(await page.evaluate(() => window.__blackboxXss)).toBe(false);
    });

    test('a failed transfer offers a retry and a running one a pause', async ({ page }) => {
        // The console offers the same choice as the Android client: a
        // transfer that failed waits for the user, who can start it once
        // more, and a transfer that runs can be paused.
        await page.evaluate(() => {
            window.__blackboxRenderTransfers([
                {
                    id: 'transfer-failed',
                    name: 'a content that failed',
                    state: 'failed',
                    completed: 0,
                    chunk_count: 4,
                    error: 'the provider did not answer 3 times in a row',
                },
                {
                    id: 'transfer-paused',
                    name: 'a content that is paused',
                    state: 'paused',
                    completed: 1,
                    chunk_count: 4,
                },
                {
                    id: 'transfer-running',
                    name: 'a content that runs',
                    state: 'downloading',
                    completed: 2,
                    chunk_count: 4,
                },
            ]);
        });

        const failed = page.locator('#transfer-list .result').filter({ hasText: 'a content that failed' });
        await expect(failed.locator('button[data-action="resume"]')).toHaveText('Retry');
        await expect(failed.locator('button[data-action="pause"]')).toHaveCount(0);

        const paused = page.locator('#transfer-list .result').filter({ hasText: 'a content that is paused' });
        await expect(paused.locator('button[data-action="resume"]')).toHaveText('Resume');
        await expect(paused.locator('button[data-action="pause"]')).toHaveCount(0);

        const running = page.locator('#transfer-list .result').filter({ hasText: 'a content that runs' });
        await expect(running.locator('button[data-action="pause"]')).toHaveText('Pause');
        await expect(running.locator('button[data-action="resume"]')).toHaveCount(0);
    });

    test('a content is published and the node serves it', async ({ page }) => {
        // The publishing path of the core, driven through the same
        // WebAssembly binding that the browser uses: the node announces
        // the plan, indexes the words and serves the content, and the
        // answer of the call is the magnet link of the content.
        await page.locator('.tab[data-tab="publish"]').click();
        await page.locator('#publish-name').fill('a documentary of the console');
        await page.locator('#publish-payload').fill(
            'the bytes of a content that a node publishes, and that another ' +
            'client downloads over the private route of the publisher'
        );
        await page.locator('#publish-keywords').fill('documentary, console');
        await page.locator('#publish-button').click();

        await expect(page.locator('#publish-notice')).toContainText('published');
        const outcome = page.locator('#publish-outcome');
        await expect(outcome).toContainText('Magnet link');
        const link = await page.locator('#publish-outcome dd').first().innerText();
        // The link is the answer of the publication: it names the content
        // and it opens the plan, so it is the whole link and not a part of
        // it.
        expect(link).toContain('magnet:?xt=');

        // The node serves what it published, and the panel shows it.
        await expect(page.locator('#served-list')).toContainText(
            'a documentary of the console'
        );
        await expect(page.locator('#served-list')).toContainText('only with the magnet link');

        // The words of the publication reach the index: a blind search
        // finds the content by the word that the user gave it.
        const hits = await page.evaluate((word) => {
            const payload = JSON.parse(window.__blackboxState.engine.search(word));
            return payload.value || [];
        }, 'documentary');
        expect(hits.length).toBeGreaterThan(0);
        expect(hits[0].magnet_uri).toContain('magnet:?xt=');
    });

    test('a publication is withdrawn and stops being served', async ({ page }) => {
        // The way back, driven through the same binding: the node stops
        // serving the bytes, the title leaves the index, and the panel says
        // that the publication was taken back.  A withdrawal of this
        // directory is not a revocation, and the panel says so.
        await page.locator('.tab[data-tab="publish"]').click();
        await page.locator('#publish-name').fill('a publication that is taken back');
        await page.locator('#publish-payload').fill(
            'the bytes of a content that its publisher withdraws from the index'
        );
        await page.locator('#publish-keywords').fill('taken-back-console');
        await page.locator('#publish-button').click();
        await expect(page.locator('#served-list')).toContainText(
            'a publication that is taken back'
        );

        await page
            .locator('#served-list .result')
            .filter({ hasText: 'a publication that is taken back' })
            .locator('button')
            .click();

        // The answer of the core reached the user, the publication left the
        // list, and the word of its title finds nothing any more.
        await expect(page.locator('#publish-notice')).toContainText('withdrawn');
        await expect(page.locator('#served-list')).not.toContainText(
            'a publication that is taken back'
        );
        const hits = await page.evaluate(() => {
            const payload = JSON.parse(window.__blackboxState.engine.search('taken-back-console'));
            return payload.value || [];
        });
        expect(hits.length).toBe(0);
    });

    test('a publication without a payload is refused with a reason', async ({ page }) => {
        // The reason of a refused publication belongs to the publication:
        // an empty payload is named, and the panel does not claim that a
        // content was published.
        await page.locator('.tab[data-tab="publish"]').click();
        await page.locator('#publish-name').fill('a content without bytes');
        await page.locator('#publish-button').click();
        await expect(page.locator('#publish-notice')).toContainText('payload');
        // Nothing was published, so the panel of the link stays empty.
        await expect(page.locator('#publish-outcome dd')).toHaveCount(0);
    });
});
