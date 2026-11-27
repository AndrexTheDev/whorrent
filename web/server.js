// A dependency free static server for the browser QA console.
//
// The console is a module based web application, therefore it has to be
// served over HTTP (a `file://` URL would be blocked by the browser).

const http = require('http');
const fs = require('fs');
const path = require('path');

// The console lives in this directory (index.html, main.js, styles.css, pkg).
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

const server = http.createServer((request, response) => {
    const url = new URL(request.url, 'http://localhost');
    let file = path.join(root, decodeURIComponent(url.pathname));
    if (url.pathname === '/' || url.pathname === '') {
        file = path.join(root, 'index.html');
    }
    if (!file.startsWith(root)) {
        response.writeHead(403);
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
    console.log(`the Whorrent QA console is served on http://127.0.0.1:${port}`);
});
