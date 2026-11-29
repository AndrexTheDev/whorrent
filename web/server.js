// A dependency free static server for the site of Whorrent.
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

/**
 * Resolve the path of a request inside the directory of the console.
 *
 * The result is `null` when the request must not be answered with a file:
 * a path that leaves the directory, or a path that cannot be decoded.
 */
function resolveFile(pathname) {
    let decoded;
    try {
        decoded = decodeURIComponent(pathname);
    } catch (error) {
        // A malformed escape sequence must not take the server down.
        return null;
    }
    // A null byte would truncate the path inside the system calls.
    if (decoded.includes('\0')) {
        return null;
    }
    const file = path.resolve(root, `.${'/'}${decoded}`);
    // The file has to stay inside the directory of the console.  A prefix
    // comparison would also accept a sibling directory whose name starts
    // with the same characters (`web` and `web-secret`), so the relation is
    // computed instead.
    const relative = path.relative(root, file);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
        return null;
    }
    return file;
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
    let file;
    if (url.pathname === '/' || url.pathname === '') {
        // The root of the server is the landing page of the project, the
        // QA console stays reachable under its own name.
        file = path.join(root, 'landing.html');
    } else {
        file = resolveFile(url.pathname);
    }
    if (file === null) {
        response.writeHead(403, { 'Content-Type': 'text/plain' });
        response.end('forbidden');
        return;
    }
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
    console.log(`the Whorrent site is served on http://127.0.0.1:${port}`);
    console.log(`the QA console is served on http://127.0.0.1:${port}/index.html`);
});
