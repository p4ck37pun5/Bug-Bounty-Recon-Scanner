import { Actor, log } from 'apify';
import { PlaywrightCrawler, RequestQueue, Dataset, ProxyConfiguration } from 'crawlee';
import { spawn } from 'child_process';

const DEFAULT_ADMIN_PATHS = [
    '/admin', '/admin/login', '/administrator', '/wp-admin', '/wp-login.php',
    '/login', '/signin', '/auth', '/dashboard', '/panel', '/cpanel',
    '/controlpanel', '/manage', '/backend', '/.env',
    '/config', '/config.json', '/backup', '/backup.sql',
    '/robots.txt', '/sitemap.xml', '/.git/HEAD', '/db.sql',
];

const REQUIRED_HEADERS = {
    'strict-transport-security': { minAge: 31536000 },
    'content-security-policy': { required: true },
    'x-frame-options': { values: ['DENY', 'SAMEORIGIN'] },
    'x-content-type-options': { value: 'nosniff' },
    'referrer-policy': { required: true },
    'permissions-policy': { required: false },
};

Actor.main(async () => {
    const input = await Actor.getInput() || {};
    const dataset = await Dataset.open();

    const {
        startUrls = [],
        adminPaths = DEFAULT_ADMIN_PATHS,
        maxDepth = 2,
        maxRequests = 500,
        checkXSS = true,
        proxyConfiguration: proxyInput = {},
    } = input;

    // Normalize & validate startUrls: expect [{ url: "https://example.com" }, ...]
    const validStartUrls = (Array.isArray(startUrls) ? startUrls : [])
        .filter((item) => item && typeof item.url === 'string' && item.url.trim().length > 0)
        .map((item) => normalizeBaseUrl(item.url));

    if (!validStartUrls.length) {
        log.error('No valid startUrls provided. Expected format: [{"url": "https://example.com"}].');
        return;
    }

    log.info(`Starting Bug Bounty Recon Scanner for ${validStartUrls.length} domains`);

    // Build ProxyConfiguration instance (or null) from UI-like input
    let proxyConfiguration = null;
    try {
        // If you’re not logged in / want local only, this will just be null when useApifyProxy is false
        if (proxyInput && proxyInput.useApifyProxy) {
            proxyConfiguration = await Actor.createProxyConfiguration({
                useApifyProxy: true,
                groups: proxyInput.apifyProxyGroups,
                countryCode: proxyInput.apifyProxyCountry,
            });
        } else {
            // No proxy for local tests
            proxyConfiguration = null;
        }
    } catch (e) {
        log.warning(`Failed to create proxy configuration, continuing without proxy: ${e.message}`);
        proxyConfiguration = null;
    }

    const requestQueue = await RequestQueue.open();

    // Seed queue with page + admin paths per domain
    for (const base of validStartUrls) {
        await requestQueue.addRequest({
            url: base,
            userData: { depth: 0, type: 'page', baseUrl: base },
        });

        for (const path of adminPaths) {
            try {
                const adminUrl = new URL(path, base).toString();
                await requestQueue.addRequest({
                    url: adminUrl,
                    userData: { type: 'admin', baseUrl: base },
                });
            } catch {
                // Ignore malformed paths
            }
        }
    }

    const crawler = new PlaywrightCrawler({
        requestQueue,
        maxRequestsPerCrawl: maxRequests,
        maxConcurrency: 3,
        maxRequestsPerMinute: 60,
        // Only pass proxyConfiguration if it is a real ProxyConfiguration instance
        ...(proxyConfiguration ? { proxyConfiguration } : {}),
        headless: true,
        requestHandlerTimeoutSecs: 40,

        async requestHandler({ request, page, response }) {
            const { type, depth = 0, baseUrl } = request.userData;
            const url = request.url;

            if (!response) {
                log.warning(`No response for ${url}`);
                return;
            }

            const status = response.status();
            const isHttps = url.startsWith('https://');

            // Collect headers in lowercase
            const rawHeaders = await response.allHeaders();
            const headers = {};
            for (const [k, v] of Object.entries(rawHeaders)) {
                headers[k.toLowerCase()] = v;
            }

            const headerFindings = analyzeHeaders(headers);
            const pageFindings = await analyzePage(page, type, status, url, isHttps, checkXSS);

            const riskScore = calculateRisk(
                headerFindings,
                pageFindings.isAdminOpen,
                !isHttps,
                pageFindings.isSensitive,
            );
            const riskTags = generateRiskTags(headerFindings, pageFindings, isHttps);

            const result = {
                url,
                status,
                type,
                isHttps,
                baseUrl,
                riskScore,
                riskTags,
                headerFindings,
                pageFindings,
                timestamp: new Date().toISOString(),
            };

            await dataset.pushData(result);
            log.info(`Scanned ${url} | risk=${riskScore} | tags=${riskTags.join(', ')}`);

            // Follow internal links for general pages
            if (type === 'page' && depth < maxDepth) {
                await followLinks(page, url, baseUrl, requestQueue, depth + 1);
            }
        },
    });

    await crawler.run();

    await runPythonAnalyzer();
    log.info('Bug Bounty Recon Scanner finished.');
});

function normalizeBaseUrl(url) {
    const trimmed = url.trim();
    if (!/^https?:\/\//i.test(trimmed)) return `https://${trimmed}`;
    return trimmed;
}

function analyzeHeaders(headers) {
    const findings = {};
    for (const [name, rules] of Object.entries(REQUIRED_HEADERS)) {
        const headerVal = headers[name];
        if (!headerVal) {
            findings[name] = { status: 'missing', score: 0 };
            continue;
        }

        let status = 'present';
        let score = 5;

        if (rules.minAge && !headerVal.includes(`max-age=${rules.minAge}`)) {
            status = 'weak';
            score = 2;
        } else if (rules.value && !headerVal.toLowerCase().includes(rules.value.toLowerCase())) {
            status = 'weak';
            score = 2;
        } else if (
            rules.values &&
            !rules.values.some((v) => headerVal.toUpperCase().includes(v.toUpperCase()))
        ) {
            status = 'weak';
            score = 2;
        }

        findings[name] = { status, score, value: headerVal };
    }
    return findings;
}

async function analyzePage(page, type, status, url, isHttps, checkXSS) {
    const findings = {
        isAdminOpen: false,
        adminType: null,
        isSensitive: false,
        hasForms: false,
        xssPossible: false,
    };

    const title = (await page.title()) || '';
    const bodyText = (await page.textContent('body')) || '';

    if (type === 'admin') {
        const adminIndicators = [
            /admin|dashboard|panel|control|wp-admin/i,
            /sign in|log in|authentication|password/i,
        ];
        const hasAdminWords = adminIndicators.some((r) => r.test(bodyText));
        const hasForbidden = /forbidden|access denied|unauthorized|403/i.test(bodyText);

        if (status === 200 && hasAdminWords && !hasForbidden) {
            findings.isAdminOpen = true;
            findings.adminType = title.toLowerCase().includes('login') ? 'login_page' : 'admin_content';
        }
    }

    if (
        /(\.env|db_pass|database|connection string|aws_secret|api[_-]?key|private key)/i.test(bodyText)
    ) {
        findings.isSensitive = true;
    }

    const forms = await page.$$('form');
    findings.hasForms = forms.length > 0;

    if (checkXSS && forms.length > 0) {
        try {
            const probe = `<script>alert('xss')</script>`;
            await page.evaluate((payload) => {
                const inputs = document.querySelectorAll('input[type="text"], textarea');
                inputs.forEach((i) => {
                    i.value = payload;
                });
            }, probe);
            findings.xssPossible = true;
        } catch {
            findings.xssPossible = false;
        }
    }

    return findings;
}

function calculateRisk(headerFindings, isAdminOpen, noHttps, isSensitive) {
    let score = 0;
    for (const v of Object.values(headerFindings)) {
        score += v.score || 0;
    }
    if (isAdminOpen) score += 30;
    if (noHttps) score += 20;
    if (isSensitive) score += 30;
    return Math.min(score, 100);
}

function generateRiskTags(headerFindings, findings, isHttps) {
    const tags = [];

    if (!isHttps) tags.push('no_https');
    if (findings.isAdminOpen) tags.push('exposed_admin');
    if (findings.isSensitive) tags.push('sensitive_leak');
    if (findings.xssPossible) tags.push('xss_possible');

    const missing = Object.values(headerFindings).filter((h) => h.status === 'missing');
    if (missing.length >= 2) tags.push('missing_headers');

    return tags;
}

async function followLinks(page, currentUrl, baseUrl, requestQueue, depth) {
    const links = await page.$$eval('a[href]', (as) =>
        as
            .map((a) => a.getAttribute('href'))
            .filter((href) => typeof href === 'string' && href.trim().length > 0)
            .slice(0, 20),
    );

    const baseOrigin = new URL(baseUrl).origin;
    for (const href of links) {
        try {
            const abs = new URL(href, currentUrl);
            if (abs.origin === baseOrigin) {
                await requestQueue.addRequest({
                    url: abs.href,
                    userData: { depth, type: 'page', baseUrl },
                });
            }
        } catch {
            // Ignore bad URLs
        }
    }
}

function runPythonAnalyzer() {
    return new Promise((resolve) => {
        const proc = spawn('python', ['src/analyzer.py'], {
            stdio: 'inherit',
        });
        proc.on('close', () => resolve());
        proc.on('error', () => resolve());
    });
}
