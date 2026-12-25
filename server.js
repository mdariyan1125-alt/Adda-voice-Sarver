'use strict';
const express = require('express');
const { RtcTokenBuilder, RtcRole } = require('agora-token');
const APP_ID = process.env.AGORA_APP_ID || '';
const CERT = process.env.AGORA_APP_CERTIFICATE || '';
const TTL = Math.min(Math.max(parseInt(process.env.TOKEN_TTL_SECONDS || '3600', 10) || 3600, 300), 86400);
const app = express();
app.use(express.json({ limit: '8kb' }));
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter(t => now - t < 60000);
  arr.push(now); hits.set(ip, arr);
  if (hits.size > 5000) hits.clear();
  return arr.length > 60;
}
let jwks = null, jwksAt = 0;
async function verifyFirebase(req) {
  if (process.env.REQUIRE_FIREBASE_AUTH !== '1') return true;
  const projectId = process.env.FIREBASE_PROJECT_ID || 'rasel-adda';
  const auth = req.headers.authorization || '';
  const idToken = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!idToken) return false;
  try {
    const { jwtVerify, createRemoteJWKSet } = require('jose');
    if (!jwks || Date.now() - jwksAt > 3600000) {
      jwks = createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'));
      jwksAt = Date.now();
    }
    await jwtVerify(idToken, jwks, { issuer: 'https://securetoken.google.com/' + projectId, audience: projectId });
    return true;
  } catch (e) { return false; }
}
async function handleToken(req, res) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown').split(',')[0].trim();
  if (rateLimited(ip)) return res.status(429).json({ error: 'too many requests' });
  if (!CERT) return res.status(500).json({ error: 'AGORA_APP_CERTIFICATE missing on server' });
  if (!(await verifyFirebase(req))) return res.status(401).json({ error: 'unauthorized' });
  const body = (req.body && typeof req.body === 'object') ? req.body : {};
  const q = req.query || {};
  const channel = body.channel || q.channel;
  const uid = parseInt(body.uid !== undefined ? body.uid : q.uid, 10);
  const roleName = String(body.role || q.role || 'publisher').toLowerCase();
  if (typeof channel !== 'string' || !/^adda-[A-Za-z0-9_-]{1,59}$/.test(channel)) return res.status(400).json({ error: 'channel must look like adda-<room>' });
  if (!Number.isInteger(uid) || uid < 1 || uid > 2147483646) return res.status(400).json({ error: 'uid must be an integer 1..2147483646' });
  const role = roleName === 'subscriber' ? RtcRole.SUBSCRIBER : RtcRole.PUBLISHER;
  const token = RtcTokenBuilder.buildTokenWithUid(APP_ID, CERT, channel, uid, role, TTL, TTL);
  res.setHeader('Cache-Control', 'no-store');
  return res.json({ appId: APP_ID, channel, uid, role: roleName === 'subscriber' ? 'subscriber' : 'publisher', token, expiresInSeconds: TTL });
}
app.get('/health', (req, res) => res.json({ ok: true, service: 'adda-star-token' }));
app.get('/api/health', (req, res) => res.json({ ok: true, service: 'adda-star-token' }));
app.post('/api/token', handleToken);
app.get('/api/token', handleToken);
const port = process.env.PORT || 3000;
app.listen(port, () => console.log('adda-star token server on :' + port));
