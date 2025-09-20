#!/usr/bin/env node
/**
 * dohlist - DNS-over-HTTPS server with glob-style whitelisting
 */

import express from "express";
import bodyParser from "body-parser";
import dnsPacket from "dns-packet";
import dgram from "dgram";
import micromatch from "micromatch";
import dotenv from "dotenv";

dotenv.config();

const app = express();
const udpSocket = dgram.createSocket("udp4");

const PORT = process.env.PORT || 3000;
const UPSTREAM_DNS = process.env.UPSTREAM_DNS || "1.1.1.1"; // Cloudflare DNS
const WHITELIST = (process.env.WHITELIST || "*.example.com,example.org")
  .split(",")
  .map((s) => s.trim());

// Middleware for DNS wire format in POST
app.use(bodyParser.raw({ type: "application/dns-message" }));

/**
 * Check if a domain is whitelisted
 * @param {string} name - Domain name (e.g., "sub.example.com.")
 * @returns {boolean}
 */
function isWhitelisted(name) {
  // strip trailing dot
  const domain = name.endsWith(".") ? name.slice(0, -1) : name;

  const allowed = WHITELIST.some((pattern) => {
    if (!pattern) return false;

    // normalize pattern
    const pat = pattern.trim();

    // direct micromatch check
    if (micromatch.isMatch(domain, pat)) return true;

    // special case: "*.example.com" should also allow "example.com"
    if (pat.startsWith("*.")) {
      const base = pat.slice(2); // remove "*."
      if (domain === base) return true;
    }

    return false;
  });

  if (allowed) {
    console.log(`[ALLOWED] ${domain}`);
  } else {
    console.log(`[BLOCKED] ${domain}`);
  }

  return allowed;
}

/**
 * Forward DNS query to upstream resolver
 * @param {Buffer} query
 * @returns {Promise<Buffer>}
 */
function resolveUpstream(query) {
  return new Promise((resolve, reject) => {
    udpSocket.send(query, 53, UPSTREAM_DNS, (err) => {
      if (err) return reject(err);
    });

    udpSocket.once("message", (msg) => {
      resolve(msg);
    });
  });
}

/**
 * Handle DNS query logic (shared between GET & POST)
 */
async function handleDnsQuery(queryBuf, res) {
  try {
    const query = dnsPacket.decode(queryBuf);
    const qName = query.questions?.[0]?.name;

    if (!qName) {
      return res.status(400).send("Invalid DNS query");
    }

    if (!isWhitelisted(qName)) {
      // Respond with REFUSED
      const refused = dnsPacket.encode({
        id: query.id,
        type: "response",
        flags: dnsPacket.RECURSION_DESIRED,
        questions: query.questions,
        answers: [],
        rcodes: "REFUSED",
      });
      res.set("Content-Type", "application/dns-message");
      return res.send(refused);
    }

    const response = await resolveUpstream(queryBuf);
    res.set("Content-Type", "application/dns-message");
    res.send(response);
  } catch (err) {
    console.error("Error handling DNS query:", err);
    res.status(500).send("Internal Server Error");
  }
}

// POST /dns-query (RFC 8484)
app.post("/dns-query", (req, res) => {
  handleDnsQuery(req.body, res);
});

// GET /dns-query?dns=<base64url> (RFC 8484)
app.get("/dns-query", (req, res) => {
  try {
    const dnsParam = req.query.dns;
    if (!dnsParam) return res.status(400).send("Missing dns query param");

    // base64url decode
    const buf = Buffer.from(dnsParam, "base64url");
    handleDnsQuery(buf, res);
  } catch (err) {
    console.error("Error parsing GET dns param:", err);
    res.status(400).send("Invalid dns param");
  }
});

app.listen(PORT, () => {
  console.log(`dohlist running on port ${PORT}`);
  console.log(`Upstream DNS: ${UPSTREAM_DNS}`);
  console.log(`Whitelist: ${WHITELIST.join(", ")}`);
});
