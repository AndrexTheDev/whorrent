// Browser QA console of the BlackBox core.
//
// The console drives exactly the same Rust core that the Android client uses,
// but through the WebAssembly binding instead of JNI.  It mirrors the five
// screens of the Android application so that the behaviour of the core can be
// validated with Chromium.

import init, { BlackBoxEngine } from './pkg/blackbox_wasm.js';

const state = {
    engine: null,
    config: null,
    privacy: 'balanced',
    // The diagnostics of the last read.  They stay on the screen when a
    // later read fails, and the reason of the failure is shown next to
    // them: the numbers are the ones of the last read, not the ones of
    // the engine now.
    diagnostics: null,
    // The transfers of the last read, for the same reason.
    torrents: null,
    // The results of the last search, for the same reason.
    hits: null,
    // The reason of the last search that did not answer.  It belongs to
    // the search and to nothing else: a refused download does not
    // replace it, and a download that is refused does not put a reason
    // on the screen of the search.
    searchReason: null,
    // The reason of the last download that was refused, for the same
    // reason.
    addReason: null,
    // The contents that the node serves, and the reason of the last
    // publication that the core refused.  The two belong to the panel of
    // the publications and to nothing else.
    served: null,
    publishReason: null,
    // The start of the engine is a function of the state, and not a call
    // that is written where it is used: the test suite has to be able to
    // make a start fail, because a refused start has to show its reason
    // and the core does not refuse the settings of the console.
    startEngine: (config) => BlackBoxEngine.start(JSON.stringify(config)),
};

const $ = (id) => document.getElementById(id);

function setEngineState(text, kind) {
    const node = $('engine-state');
    node.textContent = text;
    node.className = `pill pill-${kind}`;
}

function facts(target, entries) {
    const list = $(target);
    list.innerHTML = '';
    for (const [label, value] of entries) {
        const dt = document.createElement('dt');
        dt.textContent = label;
        const dd = document.createElement('dd');
        dd.textContent = value === null || value === undefined ? '-' : String(value);
        list.appendChild(dt);
        list.appendChild(dd);
    }
}

function formatBytes(value) {
    if (!value) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB'];
    let size = value;
    let unit = 0;
    while (size >= 1024 && unit < units.length - 1) {
        size /= 1024;
        unit += 1;
    }
    return `${size.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function parse(payload) {
    try {
        return JSON.parse(payload);
    } catch (error) {
        // Every refusal of the core carries a code, and a payload that is
        // not a document at all is a refusal of the bridge itself.
        return { ok: false, code: 'parse', message: String(error) };
    }
}

function describeError(payload) {
    return payload && payload.message ? payload.message : 'unknown error';
}

// ---------------------------------------------------------------- search ---

function renderSearch(hits, reason, addReason = null) {
    const box = $('search-results');
    box.replaceChildren();
    if (reason) {
        // The results that are on the screen are the ones of the last
        // search: the reason of the failed search is shown next to them.
        const line = document.createElement('p');
        line.className = 'empty error';
        line.textContent = reason;
        box.appendChild(line);
    }
    if (addReason) {
        // The reason of a refused download belongs to the download and to
        // nothing else: it is named next to the button that started it,
        // and a search that failed does not take its place.
        const line = document.createElement('p');
        line.className = 'empty error';
        line.textContent = addReason;
        box.appendChild(line);
    }
    if (!hits || hits.length === 0) {
        if (!reason) {
            box.innerHTML = '<p class="empty">No result. Try "ubuntu", "debian" or "blackbox".</p>';
        }
        return;
    }
    for (const hit of hits) {
        const card = document.createElement('div');
        card.className = 'result';
        card.dataset.magnet = hit.magnet_uri;

        const title = document.createElement('h3');
        title.textContent = hit.magnet_uri ? hit.magnet_uri.slice(0, 46) + '…' : hit.magnet;
        card.appendChild(title);

        // The answer of the index is not trusted: it is put into the page as
        // text and never as markup.
        const meta = document.createElement('p');
        const badge = document.createElement('span');
        badge.className = 'badge';
        badge.textContent = hit.source;
        meta.appendChild(badge);
        meta.appendChild(
            document.createTextNode(
                `${formatBytes(hit.size)} - index answer, the shards never saw the keyword, and the query travelled through the overlay`
            )
        );
        card.appendChild(meta);

        const actions = document.createElement('div');
        actions.className = 'actions';
        const button = document.createElement('button');
        button.className = 'primary';
        button.textContent = 'Download';
        button.dataset.action = 'download';
        button.dataset.magnet = hit.magnet_uri;
        actions.appendChild(button);
        card.appendChild(actions);

        box.appendChild(card);
    }
}

async function runSearch() {
    const query = $('search-input').value.trim();
    if (!query) return;
    const payload = parse(state.engine.search(query));
    if (!payload.ok) {
        // The search failed: the results that are on the screen are the
        // ones of the last search, and the reason is shown next to them.
        state.searchReason = describeError(payload);
        renderSearch(state.hits, state.searchReason, state.addReason);
        setEngineState(describeError(payload), 'error');
        return;
    }
    state.hits = payload.value;
    window.__blackboxHits = payload.value;
    // The search worked: an old reason must not stay on the screen.  The
    // reason of a refused download belongs to the download and stays.
    state.searchReason = null;
    renderSearch(state.hits, null, state.addReason);
    setEngineState('ready', 'ok');
}

// ------------------------------------------------------------- transfers ---

function renderTransfers(torrents, reason) {
    const box = $('transfer-list');
    box.replaceChildren();
    if (reason) {
        // The list that is on the screen is the one of the last read: the
        // reason of the failed read is shown, so that the user does not
        // read it as the list of the transfers now.
        const line = document.createElement('p');
        line.className = 'empty error';
        line.textContent = reason;
        box.appendChild(line);
    }
    if (!torrents || torrents.length === 0) {
        if (!reason) {
            box.innerHTML = '<p class="empty">No transfer yet. Start one from the search screen.</p>';
        }
        return;
    }
    for (const torrent of torrents) {
        const card = document.createElement('div');
        card.className = 'result';
        card.dataset.torrent = torrent.id;

        const title = document.createElement('h3');
        title.textContent = torrent.name || torrent.id;
        card.appendChild(title);

        // The reason of a failure is written by a peer: it is put into the
        // page as text and never as markup.
        const state = document.createElement('p');
        const failed = torrent.state === 'failed';
        const badge = document.createElement('span');
        badge.className = failed ? 'badge badge-warn' : 'badge';
        badge.textContent = torrent.state;
        state.appendChild(badge);
        state.appendChild(
            document.createTextNode(`${torrent.completed}/${torrent.chunk_count} chunks`)
        );
        if (torrent.error) {
            state.appendChild(document.createTextNode(` - ${torrent.error}`));
        }
        card.appendChild(state);

        const progress = document.createElement('div');
        progress.className = 'progress';
        const bar = document.createElement('span');
        const ratio = torrent.chunk_count ? torrent.completed / torrent.chunk_count : 0;
        bar.style.width = `${Math.round(ratio * 100)}%`;
        progress.appendChild(bar);
        card.appendChild(progress);

        const actions = document.createElement('div');
        actions.className = 'actions';
        // A transfer that failed can be tried again, a paused one is
        // resumed and a running one is paused.  The console offers the
        // same choice as the Android client: a failed transfer waits for
        // the user, it is not paused and it is not left running.
        const choice =
            torrent.state === 'failed'
                ? ['resume', 'Retry']
                : torrent.state === 'paused'
                  ? ['resume', 'Resume']
                  : ['pause', 'Pause'];
        for (const [action, label] of [choice, ['cancel', 'Cancel']]) {
            const button = document.createElement('button');
            button.textContent = label;
            button.dataset.action = action;
            button.dataset.torrent = torrent.id;
            actions.appendChild(button);
        }
        card.appendChild(actions);
        box.appendChild(card);
    }
}

async function refreshTransfers() {
    const payload = parse(state.engine.listTorrents());
    if (payload.ok) {
        state.torrents = payload.value;
        window.__blackboxTorrents = payload.value;
        renderTransfers(state.torrents, null);
        return;
    }
    // The read failed: the list that is on the screen is the one of the
    // last read, and the reason is shown next to it.
    renderTransfers(state.torrents, describeError(payload));
}

// --------------------------------------------------------------- privacy ---

function renderPrivacy(diagnostics, reason) {
    if (!diagnostics) {
        // Nothing was ever read: only the reason is shown.
        facts('privacy-transport', reason ? [['Read error', reason]] : []);
        return;
    }
    const transport = [
        ['Engine status', 'running'],
        ['Privacy level', diagnostics.privacy],
        ['Hops per compiled route', diagnostics.hops],
        ['Padded frame size', diagnostics.frame_size > 0 ? `${diagnostics.frame_size} B` : 'off'],
        ['Mid latency shaping', diagnostics.mid_latency ? 'active' : 'off'],
        ['Routing table', `${diagnostics.routing_table} nodes`],
    ];
    // The numbers above are the ones of the last read: a read that failed
    // says so, so that they are not read as the state of the engine now.
    if (reason) {
        transport.unshift(['Read error', reason]);
    }
    facts('privacy-transport', transport);
    facts('privacy-discovery', [
        ['Mode', diagnostics.discovery_mode],
        ['Index shards', diagnostics.index_shards],
        ['Indexed keywords', diagnostics.indexed_keywords],
    ]);
    facts('privacy-counters', [
        ['Packets sent', diagnostics.packets_sent],
        ['Packets relayed', diagnostics.packets_relayed],
        ['Packets delivered', diagnostics.packets_delivered],
        // A packet that could not be understood is dropped without an
        // answer, but it is counted: a packet that disappears without a
        // trace is a failure nobody can see.
        ['Packets dropped', diagnostics.packets_dropped],
    ]);
    const store = diagnostics.store || {};
    const storageFacts = [
        ['Blinded blocks', store.blocks],
        ['Shared mask blocks', store.pool_blocks],
        ['Bytes on disk', formatBytes(store.total_bytes)],
    ];
    // A store that cannot be read is not an empty store: the reason is
    // shown, so that the numbers above are not read as "there is nothing
    // on the disk".
    if (diagnostics.store_error) {
        storageFacts.push(['Read error', diagnostics.store_error]);
    }
    facts('privacy-storage', storageFacts);
    const audit = diagnostics.audit || {};
    facts('audit-store', [
        ['Result', audit.clean ? 'clean' : 'not clean'],
        ['Files scanned', audit.files_scanned],
        ['Plaintext leaks', audit.plaintext_leaks],
        ['Readable names', audit.name_leaks],
        ['Lowest entropy', audit.min_entropy !== undefined ? `${audit.min_entropy.toFixed(2)} bit/byte` : '-'],
    ]);
    facts('settings-runtime', [
        ['Privacy level', diagnostics.privacy],
        ['Frame size', `${diagnostics.frame_size} B`],
        ['Jitter', diagnostics.mid_latency ? 'active' : 'off'],
        // Zero is not "off but quiet": the count of the frames of a
        // transfer follows the transfer, and the panel says so.
        [
            'Cover traffic',
            diagnostics.cover_frames > 0
                ? `${diagnostics.cover_frames} frames per session`
                : 'off - the count of the frames follows the transfer',
        ],
        ['Index shards', diagnostics.index_shards],
        ['Routing table', `${diagnostics.routing_table} nodes`],
    ]);
    // The level that the core recommends is a number of the protocol, so
    // the console reads it from the engine and not from a constant.
    const recommendation = $('cover-recommendation');
    if (recommendation && diagnostics.recommended_cover_frames > 0) {
        recommendation.textContent =
            `The core recommends ${diagnostics.recommended_cover_frames} frames per session: ` +
            'a session of that width covers a whole round of a transfer.';
    }
}

// ----------------------------------------------------------------- audit ---

function renderAudit(report, reason) {
    const box = $('audit-results');
    box.replaceChildren();
    if (!report || !report.scenarios) {
        // A self test that was refused has a reason, and the reason is
        // shown instead of a silent "did not run yet".
        const line = document.createElement('p');
        line.className = reason ? 'empty error' : 'empty';
        line.textContent = reason || 'The self test did not run yet.';
        box.appendChild(line);
        return;
    }
    for (const scenario of report.scenarios) {
        const card = document.createElement('div');
        card.className = 'scenario';
        card.dataset.scenario = scenario.id;

        const title = document.createElement('h3');
        const badge = document.createElement('span');
        badge.className = scenario.passed ? 'badge' : 'badge badge-warn';
        badge.textContent = scenario.passed ? 'PASS' : 'FAIL';
        title.appendChild(badge);
        title.appendChild(document.createTextNode(scenario.title));
        card.appendChild(title);

        const summary = document.createElement('p');
        summary.textContent = scenario.summary;
        card.appendChild(summary);

        box.appendChild(card);
    }
}

// -------------------------------------------------------------- settings ---

// The configuration of the engine, with a seed that the browser drew for
// this run.  The seed drives the blind queries and the reply paths: a
// fixed seed would let an operator link the queries of two runs to each
// other.  A browser that cannot give one stops the console instead of
// running with a seed that everybody knows.
function engineConfig() {
    const config = JSON.parse(BlackBoxEngine.defaultConfig());
    if (config.ok === false) {
        throw new Error(config.message || 'the browser could not draw a random seed');
    }
    return config;
}

/**
 * Release an engine that is not used any more.
 *
 * The engine of the console lives in the memory of the module of the
 * browser.  An engine that is replaced but not released stays there for
 * the whole life of the tab, and a console that is restarted a few times
 * grows without a bound.
 *
 * @param {object} engine the engine that is not used any more.
 */
function releaseEngine(engine) {
    if (!engine) return;
    if (typeof engine.shutdown === 'function') engine.shutdown();
    if (typeof engine.free === 'function') engine.free();
}

async function applySettings() {
    state.privacy = $('privacy-level').value;
    const notice = $('settings-notice');
    let engine;
    try {
        const config = engineConfig();
        config.privacy = state.privacy;
        config.background_threads = false;
        // The cover traffic of this client.  The field is read as it is
        // written: a number that the core refuses is refused by the core,
        // with its reason, and the engine that runs stays the one that ran.
        const cover = Number.parseInt($('cover-frames').value.trim(), 10);
        config.cover_frames = Number.isNaN(cover) ? 0 : cover;
        // The new engine is built first: a start that fails leaves the
        // console with the engine that runs, and the reason of the failure
        // is shown.
        engine = state.startEngine(config);
    } catch (error) {
        // The core refused the configuration.  The reason is shown, and the
        // engine that runs stays the one that ran before: the user has to
        // know that the console still works and what to change.
        const reason = String(error);
        setEngineState(reason, 'error');
        if (notice) {
            notice.textContent = `The engine was not restarted: ${reason}`;
        }
        return;
    }
    const previous = state.engine;
    state.engine = engine;
    releaseEngine(previous);
    // The engine that is replaced knows nothing about the transfers of its
    // predecessor.  The screen must not show them any more and the user
    // has to know that the transfers were stopped.
    //
    // The results of the last search belong to the engine that is
    // replaced as well: the magnet links of the old engine name the
    // provider of the old overlay, and a download that is started from
    // them would ask a provider that is not there any more.  They are
    // removed from the screen instead of being left behind as the answer
    // of the engine that runs now.
    //
    // The transfers and the diagnostics of the old engine are removed as
    // well: a read of the new engine that fails must not show the
    // numbers of the old one as if they were the state now.
    state.hits = null;
    state.torrents = null;
    state.diagnostics = null;
    // The reasons belong to the engine that produced them: they must not
    // stay on the screen of the new one.
    state.searchReason = null;
    state.addReason = null;
    window.__blackboxHits = null;
    window.__blackboxTorrents = null;
    window.__blackboxDiagnostics = null;
    renderSearch(null, null);
    renderTransfers(null, null);
    renderPrivacy(null, null);
    if (notice) {
        notice.textContent =
            'The engine was restarted. The transfers were stopped and their blinded data ' +
            'stays on the disk until the store is erased.';
    }
    setEngineState('ready', 'ok');
    await refreshAll();
}

async function refreshDiagnostics() {
    const payload = parse(state.engine.diagnostics());
    if (payload.ok) {
        state.diagnostics = payload.value;
        window.__blackboxDiagnostics = payload.value;
        renderPrivacy(state.diagnostics, null);
        return;
    }
    // The read failed: the numbers that are on the screen are the ones of
    // the last read, and the reason is shown next to them.
    renderPrivacy(state.diagnostics, describeError(payload));
}

async function refreshAll() {
    await refreshDiagnostics();
    await refreshTransfers();
    // The served contents belong to the publications, but the refresh is
    // shared: a content that was published is served from that moment on,
    // and the panel has to be able to show it without a reload.
    await refreshServed();
}

// ------------------------------------------------------- transfer commands ---

/**
 * Run a command of a transfer.
 *
 * The engine answers every command with a document that says whether it
 * worked.  A command that was refused has to reach the user, otherwise the
 * console would show a state that the engine does not have.
 *
 * @returns {boolean} true when the command was carried out.
 */
function runTransferCommand(action, id) {
    let payload;
    if (action === 'pause') payload = parse(state.engine.pause(id));
    if (action === 'resume') payload = parse(state.engine.resume(id));
    // A cancellation that could not remove the blinded data keeps the
    // torrent in the list, the reason is shown to the user.
    if (action === 'cancel') payload = parse(state.engine.cancel(id));
    if (!payload || !payload.ok) {
        setEngineState(describeError(payload), 'error');
        refreshTransfers();
        return false;
    }
    setEngineState('ready', 'ok');
    refreshTransfers();
    return true;
}

// --------------------------------------------------------------- publish ---

/**
 * The payload of the console as hexadecimal text.
 *
 * The binding takes the payload as hexadecimal text, exactly like the JNI
 * bridge of the Android client takes it: both front ends share one data
 * model.
 */
function payloadHex(text) {
    const bytes = new TextEncoder().encode(text);
    let hex = '';
    for (const byte of bytes) {
        hex += byte.toString(16).padStart(2, '0');
    }
    return hex;
}

/** The JSON array of the words that the user typed. */
function keywordArray(raw) {
    return JSON.stringify(
        raw
            .split(/[, \t\n]+/)
            .map((word) => word.trim())
            .filter((word) => word.length > 0)
            .filter((word, index, words) => words.indexOf(word) === index)
    );
}

function renderServed(served, reason) {
    const box = $('served-list');
    box.innerHTML = '';
    if (reason) {
        const note = document.createElement('p');
        note.className = 'hint';
        note.textContent = `The last read of the served contents did not answer: ${reason}`;
        box.appendChild(note);
    }
    if (!served || served.length === 0) {
        const note = document.createElement('p');
        note.className = 'hint';
        note.textContent = reason
            ? 'The list below is the one of the last read.'
            : 'Nothing served yet.';
        box.appendChild(note);
        return;
    }
    for (const content of served) {
        const card = document.createElement('article');
        card.className = 'result';
        const title = document.createElement('h3');
        title.textContent = content.name;
        card.appendChild(title);
        const facts = document.createElement('p');
        facts.className = 'hint';
        facts.textContent =
            `${content.size} bytes - ${content.chunk_count} chunks - ` +
            (content.discoverable ? 'discoverable' : 'only with the magnet link');
        card.appendChild(facts);
        // The way back.  The content id is the one that the publication
        // answered with, so this button names the publication on the card.
        const withdraw = document.createElement('button');
        withdraw.type = 'button';
        withdraw.textContent = 'Withdraw this publication';
        withdraw.addEventListener('click', () => runWithdraw(content.content_id));
        card.appendChild(withdraw);
        box.appendChild(card);
    }
}

/**
 * Take a publication back.
 *
 * The answer says whether a publication was withdrawn; `withdrawn: false` is
 * not a failure - the content was gone already, and the publication is gone
 * either way.  A withdrawal of this directory is not a revocation, and the
 * panel says what it does not do.
 */
function runWithdraw(contentId) {
    const payload = parse(state.engine.withdraw(contentId));
    if (!payload.ok) {
        setEngineState(describeError(payload), 'error');
        return;
    }
    // The state pill names the answer of the core: `ready` is what a
    // successful command leaves there, and the sentence of the withdrawal
    // goes to the panel of the publications, where the user acts.
    setEngineState('ready', 'ok');
    const notice = $('publish-notice');
    if (notice) {
        notice.textContent = payload.value.withdrawn
            ? 'The publication was withdrawn from this directory.'
            : 'The publication was gone already.';
    }
    // The content is not served any more and its title left the index.
    refreshServed();
    refreshTransfers();
}

async function refreshServed() {
    const payload = parse(state.engine.served());
    if (payload.ok) {
        state.served = payload.value;
        state.publishReason = null;
        renderServed(state.served, null);
        return;
    }
    // The list on the screen is the one of the last read, and the reason
    // of the failed read is shown next to it.
    renderServed(state.served, describeError(payload));
}

function runPublish() {
    const name = $('publish-name').value.trim();
    const text = $('publish-payload').value;
    if (name.length === 0 || text.length === 0) {
        state.publishReason = 'a title and a payload are needed';
        setEngineState(state.publishReason, 'error');
        $('publish-notice').textContent = state.publishReason;
        return;
    }
    const payload = parse(
        state.engine.publish(
            name,
            payloadHex(text),
            keywordArray($('publish-keywords').value),
            $('publish-discoverable').checked
        )
    );
    if (!payload.ok) {
        // The reason of a refused publication belongs to the publication
        // and to nothing else.
        state.publishReason = describeError(payload);
        $('publish-notice').textContent = state.publishReason;
        setEngineState(state.publishReason, 'error');
        return;
    }
    state.publishReason = null;
    const publication = payload.value;
    $('publish-notice').textContent =
        'published - the link opens the content for another client';
    facts('publish-outcome', [
        ['Magnet link', publication.magnet_uri],
        ['Content id', publication.content_id],
        ['Size', `${publication.size} bytes`],
        ['Chunks', publication.chunk_count],
        ['Indexed words', publication.keywords.join(', ')],
    ]);
    setEngineState('published', 'ok');
    refreshServed();
}

// ------------------------------------------------------------------ boot ---

function connectTabs() {
    const tabs = document.querySelectorAll('.tab');
    tabs.forEach((tab) => {
        tab.addEventListener('click', () => {
            tabs.forEach((item) => item.classList.remove('tab-active'));
            tab.classList.add('tab-active');
            document.querySelectorAll('.panel').forEach((panel) => panel.classList.remove('panel-active'));
            $(`panel-${tab.dataset.tab}`).classList.add('panel-active');
            if (
                tab.dataset.tab === 'privacy' ||
                tab.dataset.tab === 'settings' ||
                tab.dataset.tab === 'publish'
            ) {
                refreshAll();
            }
        });
    });
}

function connectActions() {
    $('search-button').addEventListener('click', runSearch);
    $('publish-button').addEventListener('click', runPublish);
    $('search-input').addEventListener('keydown', (event) => {
        if (event.key === 'Enter') runSearch();
    });

    $('audit-button').addEventListener('click', () => {
        const payload = parse(BlackBoxEngine.selfTest());
        if (!payload.ok) {
            // The self test is the answer to the question whether the
            // client defends itself: a refusal that is shown as "did not
            // run yet" hides the reason.
            renderAudit(null, describeError(payload));
            return;
        }
        renderAudit(payload.value);
    });

    $('apply-settings').addEventListener('click', () => {
        applySettings().catch((error) => setEngineState(String(error), 'error'));
    });

    document.addEventListener('click', (event) => {
        const target = event.target;
        if (!(target instanceof HTMLElement)) return;
        const action = target.dataset.action;
        if (!action) return;
        if (action === 'download') {
            const payload = parse(state.engine.addTorrent(target.dataset.magnet));
            if (!payload.ok) {
                // The reason of a refused download is named next to the
                // button that started it: the search that answered is not
                // the reason of the refusal.
                state.addReason = describeError(payload);
                window.__blackboxAddReason = state.addReason;
                renderSearch(state.hits, state.searchReason, state.addReason);
                setEngineState(describeError(payload), 'error');
                return;
            }
            // The download worked: an old reason must not stay on the
            // screen.
            state.addReason = null;
            renderSearch(state.hits, state.searchReason, null);
            document.querySelector('.tab[data-tab="transfers"]').click();
            refreshTransfers();
        } else if (action === 'pause' || action === 'resume' || action === 'cancel') {
            runTransferCommand(action, target.dataset.torrent);
        } else if (action === 'wipe') {
            // The store of the engine outlives the engine: the erase button
            // removes the files that a restart left behind.
            const payload = parse(state.engine.wipe());
            if (!payload.ok) {
                setEngineState(describeError(payload), 'error');
                return;
            }
            const forgotten = payload.value && payload.value.forgotten ? payload.value.forgotten : 0;
            setEngineState(`the blinded store is empty, ${forgotten} transfer(s) forgotten`, 'ok');
            refreshAll();
        }
    });
}

async function boot() {
    try {
        await init();
        const config = engineConfig();
        config.background_threads = false;
        state.config = config;
        state.engine = state.startEngine(config);
        $('core-version').textContent = `core ${BlackBoxEngine.version()}`;
        // The console drives the private overlay, and it says so: the
        // public network of BitTorrent is never contacted, because a
        // tracker and the peers of a public swarm would see the address
        // of the client.
        $('settings-about').textContent =
            'This console drives the private overlay of BlackBox - anonymous torrents: content is ' +
            'exchanged over private routed channels and the metadata index is queried with ' +
            'information theoretically blind queries. The public network of BitTorrent is never ' +
            'contacted, so no tracker and no peer of a public swarm sees your address. Absolute ' +
            'anonymity, low overhead and low latency cannot be guaranteed at the same time.';
        connectTabs();
        connectActions();
        // The rendering of a transfer is exposed for the test suite: the
        // reason of a failure is written by a peer and has to reach the
        // page as text.
        window.__blackboxRenderTransfers = renderTransfers;
        // The command of a transfer is exposed as well: a command that the
        // engine refused has to reach the user.
        window.__blackboxCommand = runTransferCommand;
        // The rendering of the self test is exposed too: a self test that
        // the core refused has to show its reason.
        window.__blackboxRenderAudit = renderAudit;
        // The rendering of the diagnostics is exposed as well: a read that
        // the core refused has to show its reason.
        window.__blackboxRenderPrivacy = renderPrivacy;
        // The rendering of the search results is exposed as well: a search
        // that the core refused has to show its reason.
        window.__blackboxRenderSearch = renderSearch;
        // The results of the last search are exposed for the test suite:
        // a restart removes them, because they belong to the engine that
        // was replaced.
        window.__blackboxHits = state.hits;
        // The state of the console is exposed for the test suite: the
        // engine that is replaced has to be released, and the test has to
        // be able to look at the engine that was replaced.
        window.__blackboxState = state;
        // The panel of the publications is exposed for the test suite: a
        // publication that the core refused has to show its reason, and
        // the served list is what the node answers.
        window.__blackboxRefreshServed = refreshServed;
        // The browser has no threads, the console pumps the overlay so that
        // the transfer worker of the engine makes progress.
        window.__blackboxTicks = 0;
        window.__blackboxError = undefined;
        // The reason of the last add that the core refused is exposed as
        // well: a download that never reaches the list of the transfers is
        // a refused call, and the test has to be able to quote it.
        window.__blackboxAddReason = null;
        setInterval(() => {
            try {
                state.engine.tickMany(1);
                window.__blackboxTicks += 1;
                // The transfer worker of the engine runs inside the browser,
                // the list is refreshed regularly so that the progress of a
                // transfer becomes visible.
                if (window.__blackboxTicks % 25 === 0) {
                    refreshTransfers();
                    refreshDiagnostics();
                }
            } catch (error) {
                window.__blackboxError = String(error);
                setEngineState(String(error), 'error');
            }
        }, 20);
        setEngineState('ready', 'ok');
        await refreshAll();
        window.__blackboxReady = true;
    } catch (error) {
        setEngineState(String(error), 'error');
        window.__blackboxError = String(error);
    }
}

boot();
