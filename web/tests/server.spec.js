// The static server of the console must not hand out files that live
// outside of its directory, and it must survive a malformed request.
//
// The server is the piece that every browser test depends on: a crash
// here takes the whole console down, and a path that escapes the
// directory would publish the sources of the repository.

const { test, expect } = require('@playwright/test');
const fs = require('fs');
const http = require('http');
const path = require('path');

const port = Number(process.env.PORT || 8099);

/**
 * Send a request with the path exactly as it is written.
 *
 * The client of the test suite normalises the path before it is sent, and
 * a path that is normalised can no longer escape the directory of the
 * console.  The raw path is therefore put into the request by hand.
 */
function rawGet(rawPath) {
    return new Promise((resolve, reject) => {
        const request = http.get(
            { host: '127.0.0.1', port, path: rawPath },
            (response) => {
                const chunks = [];
                response.on('data', (chunk) => chunks.push(chunk));
                response.on('end', () =>
                    resolve({
                        status: response.statusCode,
                        body: Buffer.concat(chunks).toString('utf8'),
                    })
                );
            }
        );
        request.on('error', reject);
    });
}

test.describe('the console server', () => {
    test('it serves the console', async () => {
        const response = await rawGet('/index.html');
        expect(response.status).toBe(200);
        expect(response.body).toContain('BlackBox');
    });

    test('it serves the landing page at the root of the site', async () => {
        const response = await rawGet('/');
        expect(response.status).toBe(200);
        expect(response.body).toContain('landing.css');
        expect(response.body).toContain('BlackBox');
    });

    test('it refuses to serve a file outside of its directory', async () => {
        // A sibling directory whose name starts with the same characters as
        // the directory of the console: a comparison of the prefixes would
        // accept it.
        const repository = path.resolve(__dirname, '..', '..');
        const sibling = fs.mkdtempSync(path.join(repository, 'web-secret-'));
        const secret = path.join(sibling, 'secret.txt');
        fs.writeFileSync(secret, 'the secret of the repository');
        try {
            // The separators are encoded, so that the path is not
            // normalised away before it reaches the server.
            const escaped = `/..%2f${path.basename(sibling)}%2fsecret.txt`;
            const response = await rawGet(escaped);
            expect(response.status).toBe(403);
            expect(response.body).not.toContain('the secret of the repository');
        } finally {
            fs.rmSync(sibling, { recursive: true, force: true });
        }
    });

    test('it refuses a malformed escape sequence and stays alive', async () => {
        const response = await rawGet('/%zz');
        expect(response.status).toBe(403);
        // The server must still answer, a malformed request may not take it
        // down.
        const alive = await rawGet('/index.html');
        expect(alive.status).toBe(200);
    });

    test('it refuses a path that leaves the directory', async () => {
        const response = await rawGet('/..%2f..%2fpackage.json');
        expect(response.status).toBe(403);
    });

    test('it refuses a path with a null byte', async () => {
        const response = await rawGet('/main.js%00.png');
        expect(response.status).toBe(403);
    });

    test('it does not serve the files that are not part of the site', async () => {
        // The directory of the console holds the dependencies of the test
        // suite, the tests themselves and the reports of the runs: a
        // server that hands them out publishes the working directory of the
        // person who started it.
        for (const file of [
            '/package.json',
            '/playwright.config.js',
            '/server.js',
            '/tests/server.spec.js',
            '/node_modules/playwright/package.json',
        ]) {
            const response = await rawGet(file);
            expect(response.status, `the server served ${file}`).toBe(404);
        }
        // The files of the site are still served.
        for (const file of ['/index.html', '/styles.css', '/main.js', '/landing.css']) {
            const response = await rawGet(file);
            expect(response.status, `the server refused ${file}`).toBe(200);
        }
    });
});
