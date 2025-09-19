const express = require('express');
const proxy = require('express-http-proxy');
const dnsPacket = require('dns-packet');
const micromatch = require('micromatch');
const app = express();

// Configurable environment variables
const port = process.env.DOH_WEB_PORT || 3000;
const dns_server = process.env.DOH_DNS_SERVER || "https://dns.quad9.net/dns-query";

// Define your whitelist with wildcard support
const whitelist = [
    'example.com',
    '*.openai.com',
    'ubuntu.com',
    '*.cloudflare.com'
];

// Helper to decode DNS name from DoH request
function extractDomainFromDoH(req, callback) {
    let chunks = [];

    req.on('data', chunk => {
        chunks.push(chunk);
    });

    req.on('end', () => {
        const body = Buffer.concat(chunks);
        try {
            const decoded = dnsPacket.decode(body);
            const questions = decoded.questions;
            if (!questions || questions.length === 0) {
                return callback(null);
            }

            const domain = questions[0].name;
            return callback(domain);
        } catch (err) {
            console.error("[ERROR] Failed to decode DNS packet:", err.message);
            return callback(null);
        }
    });
}

// Whitelist check with wildcard support
function isWhitelisted(domain) {
    return whitelist.some(rule => micromatch.isMatch(domain, rule));
}

// DoH route with whitelist enforcement
app.post('/dns-query', (req, res, next) => {
    extractDomainFromDoH(req, (domain) => {
        if (!domain) {
            return res.status(400).send('Invalid DNS request');
        }

        if (!isWhitelisted(domain)) {
            console.log(`[BLOCKED] Domain not allowed: ${domain}`);
            return res.status(403).send(`Blocked by whitelist: ${domain}`);
        }

        // If allowed, forward request to real DoH server
        console.log(`[ALLOWED] Forwarding: ${domain}`);
        next(); // Continue to proxy middleware
    });
});

// Proxy the request after whitelist check
app.use(
    "/dns-query",
    proxy(dns_server, {
        parseReqBody: false,
        proxyReqPathResolver: req => '/dns-query',
        proxyReqOptDecorator: (proxyReqOpts, srcReq) => {
            proxyReqOpts.headers['Content-Type'] = 'application/dns-message';
            return proxyReqOpts;
        }
    })
);

app.listen(port, () => {
    console.log(`[INFO] DoHList is running at http://127.0.0.1:${port}/dns-query`);
    console.log(`[INFO] Forwarding DoH requests to: ${dns_server}`);
    console.log(`[INFO] Whitelisted domains:`);
    whitelist.forEach(d => console.log(`  - ${d}`));
});
