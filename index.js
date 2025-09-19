require('dotenv').config(); // Load .env

const express = require('express');
const proxy = require('express-http-proxy');
const dnsPacket = require('dns-packet');
const micromatch = require('micromatch');

const app = express();

const port = process.env.DOH_WEB_PORT || 3000;
const dns_server = process.env.DOH_DNS_SERVER || "https://dns.quad9.net/dns-query";

// Load whitelist from .env and parse it into an array
let whitelist = (process.env.WHITELIST || '')
    .split(',')
    .map(d => d.trim().toLowerCase().replace(/\.$/, ''))
    .filter(Boolean);

// Expand whitelist: each entry allows itself + all subdomains
whitelist = whitelist.flatMap(d => [d, `*.${d}`]);

if (whitelist.length === 0) {
    console.warn('[WARN] WHITELIST is empty — all domains will be blocked');
}

// Use raw body for DNS messages
app.use('/dns-query', express.raw({ type: 'application/dns-message' }));

// Combined middleware for whitelist check and proxy forwarding
app.post(
    '/dns-query',
    (req, res, next) => {
        try {
            const decoded = dnsPacket.decode(req.body);
            let domain = decoded.questions?.[0]?.name;

            if (!domain) {
                return res.status(400).send('Invalid DNS query');
            }

            // Normalize domain (remove trailing dot, lowercase)
            domain = domain.replace(/\.$/, '').toLowerCase();

            // Match against whitelist using micromatch
            const allowed = micromatch.isMatch(domain, whitelist);

            if (allowed) {
                console.log(`[ALLOWED] ${domain}`);
                next(); // Forward the request to the proxy
            } else {
                console.log(`[BLOCKED] ${domain}`);
                return res.status(403).send(`Blocked domain: ${domain}`);
            }

        } catch (err) {
            console.error('[ERROR] DNS packet parse failed:', err.message);
            return res.status(400).send('Malformed DNS request');
        }
    },
    proxy(dns_server, {
        parseReqBody: false,
        proxyReqPathResolver: () => '/dns-query',
        proxyReqBodyDecorator: (bodyContent) => bodyContent,
        proxyReqOptDecorator: (proxyReqOpts) => {
            proxyReqOpts.headers['Content-Type'] = 'application/dns-message';
            return proxyReqOpts;
        }
    })
);

app.listen(port, () => {
    console.log(`[INFO] DoH whitelist proxy running at http://127.0.0.1:${port}/dns-query`);
    console.log(`[INFO] Forwarding to: ${dns_server}`);
    console.log(`[INFO] Whitelist (expanded):`);
    whitelist.forEach(d => console.log(`  - ${d}`));
});
