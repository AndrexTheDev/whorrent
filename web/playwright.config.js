const { defineConfig } = require('@playwright/test');

const port = Number(process.env.PORT || 8099);

module.exports = defineConfig({
    testDir: './tests',
    timeout: 180000,
    expect: { timeout: 30000 },
    fullyParallel: false,
    workers: 1,
    reporter: [['list'], ['html', { outputFolder: 'playwright-report', open: 'never' }]],
    use: {
        baseURL: `http://127.0.0.1:${port}`,
        headless: true,
        screenshot: 'only-on-failure',
        viewport: { width: 1180, height: 860 },
    },
    webServer: {
        command: 'node server.js',
        url: `http://127.0.0.1:${port}/index.html`,
        // The pipeline starts the server itself so that its log is kept.
        reuseExistingServer: true,
        timeout: 30000,
    },
});
