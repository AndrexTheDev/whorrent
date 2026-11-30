// A dependency free static server for the site of BlackBox.
//
// The site has two pages: the landing page is the root of the server and
// the QA console lives in index.html.  Both are module based web
// applications, therefore they have to be served over HTTP (a `file://` URL
// would be blocked by the browser).

const http = require('http');
const fs = require('fs');
const path = require('path');

// The site lives in this directory (landing.html, index.html, brand, pkg).
const root = path.resolve(__dirname);
const port = Number(process.env.PORT || 8099);

const types = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.wasm': 'application/wasm',
    '.png': 'image/png',
    '.svg': 'image/svg+xml',
};

// The files of the site.  Everything else is not served: the directory of
// the console holds the dependencies of the test suite, the tests and the
// reports of the runs, and a server that hands them out publishes the
// working directory of the person who started it.
const SITE_FILES = new Set([
    'index.html',
    'landing.html',
    'landing.css',
    'landing.js',
    'main.js',
    'styles.css',
]);

// The directories of the site: the brand of the project and the
// WebAssembly bundle of the core.
const SITE_DIRECTORIES = ['brand', 'pkg'];

/**
 * Whether a path inside the directory of the site is part of the site.
 *
 * @param {string} relative the path relative to the directory of the site.
 * @returns {boolean} true when the file belongs to the site.
 */
function isPartOfTheSite(relative) {
    const parts = relative.split(path.sep);
    if (parts.length === 1) {
        return SITE_FILES.has(parts[0]);
    }
    if (parts.length === 2) {
        return SITE_DIRECTORIES.includes(parts[0]);
    }
    // A directory of the site holds files, not directories of its own.
    return false;
}

/**
 * Resolve the path of a request inside the directory of the console.
 *
 * The result says what the server has to answer: a file of the site, a
 * refusal because the path leaves the directory, or a "not found" because
 * the path stays inside the directory but is not part of the site.
 */
function resolveFile(pathname) {
    let decoded;
    try {
        decoded = decodeURIComponent(pathname);
    } catch (error) {
        // A malformed escape sequence must not take the server down.
        return { status: 403 };
    }
    // A null byte would truncate the path inside the system calls.
    if (decoded.includes('\0')) {
        return { status: 403 };
    }
    const file = path.resolve(root, `.${'/'}${decoded}`);
    // The file has to stay inside the directory of the console.  A prefix
    // comparison would also accept a sibling directory whose name starts
    // with the same characters (`web` and `web-secret`), so the relation is
    // computed instead.
    const relative = path.relative(root, file);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
        return { status: 403 };
    }
    if (!isPartOfTheSite(relative)) {
        return { status: 404 };
    }
    return { status: 200, file };
}

const server = http.createServer((request, response) => {
    let url;
    try {
        url = new URL(request.url, 'http://localhost');
    } catch (error) {
        response.writeHead(400, { 'Content-Type': 'text/plain' });
        response.end('bad request');
        return;
    }
    let resolved;
    if (url.pathname === '/' || url.pathname === '') {
        // The root of the server is the landing page of the project, the
        // QA console stays reachable under its own name.
        resolved = { status: 200, file: path.join(root, 'landing.html') };
    } else {
        resolved = resolveFile(url.pathname);
    }
    if (resolved.status !== 200) {
        response.writeHead(resolved.status, { 'Content-Type': 'text/plain' });
        response.end(resolved.status === 403 ? 'forbidden' : 'not found');
        return;
    }
    const file = resolved.file;
    fs.readFile(file, (error, data) => {
        if (error) {
            response.writeHead(404, { 'Content-Type': 'text/plain' });
            response.end('not found');
            return;
        }
        response.writeHead(200, {
            'Content-Type': types[path.extname(file)] || 'application/octet-stream',
            'Cache-Control': 'no-store',
        });
        response.end(data);
    });
});

server.listen(port, '127.0.0.1', () => {
    console.log(`the BlackBox site is served on http://127.0.0.1:${port}`);
    console.log(`the QA console is served on http://127.0.0.1:${port}/index.html`);
});
