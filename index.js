require('dotenv').config();
const express = require('express');
const { Client, LocalAuth } = require('whatsapp-web.js');
const qrcode = require('qrcode-terminal');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
app.use(express.json({
  limit: '1mb',
  verify: (req, res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));
app.use(cors({ origin: process.env.ALLOWED_ORIGIN || true }));

// WA Client
const client = new Client({
  authStrategy: new LocalAuth({ clientId: 'default' }), // simpan sesi di ./sessions
  puppeteer: { headless: true, args: ['--no-sandbox'] },
});

let ready = false;

client.on('qr', (qr) => {
  console.log('Scan QR untuk login:');
  qrcode.generate(qr, { small: true });
});

client.on('ready', () => {
  ready = true;
  console.log('WhatsApp client READY');
});

client.on('authenticated', () => console.log('Authenticated.'));
client.on('auth_failure', (m) => console.error('Auth failure:', m));
client.on('disconnected', () => {
  ready = false;
  console.warn('WhatsApp disconnected, reinitializing...');
  client.initialize();
});

client.initialize();

// HMAC verifikasi
function verifySignature(rawBody, headerSig) {
  const secret = process.env.HMAC_SECRET || '';
  const calc = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  // Hindari throw bila header kosong
  if (!headerSig) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(headerSig));
  } catch {
    return false;
  }
}

// Normalisasi nomor ke format internasional (ID default +62)
function normalizePhone(phone) {
  let p = (phone || '').replace(/\D/g, '');
  if (p.startsWith('0')) p = '62' + p.slice(1);
  return p + '@c.us';
}

// Health check
app.get('/health', (_, res) => {
  res.json({ ok: true, ready });
});

// Endpoint kirim pesan teks sederhana
app.post('/send', (req, res) => {
  const raw = req.rawBody || '';                     // <— RAW body asli
  const sig = req.header('X-Agile-Signature') || '';

  // (opsional) debug 8 char pertama
  // console.log('sig hdr', sig.slice(0,8), ' calc', crypto.createHmac('sha256', process.env.HMAC_SECRET||'').update(raw).digest('hex').slice(0,8));

  if (!verifySignature(raw, sig)) {
    return res.status(401).json({ success: false, message: 'Invalid signature' });
  }
  if (!ready) {
    return res.status(503).json({ success: false, message: 'WhatsApp not ready' });
  }

  const { to, text } = req.body || {};
  if (!to || !text) {
    return res.status(422).json({ success: false, message: 'to & text are required' });
  }

  const jid = normalizePhone(to);
  client.sendMessage(jid, text)
    .then((r) => res.json({ success: true, id: r.id.id }))
    .catch((e) => {
      console.error('WA send error:', e.message);
      res.status(500).json({ success: false, message: e.message });
    });
});

const port = process.env.PORT || 4001;
app.listen(port, () => console.log(`WA sender listening on :${port}`));