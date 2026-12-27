// Run with: node --test is-this-ai/tests/label.test.mjs
// Builds small signed files from scratch, so no real pictures are needed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
const core = html.match(/<script id="core">([\s\S]*?)<\/script>/)[1];
const { LabelReader: { read }, Pattern, BigPattern } = new Function(`${core}; return { LabelReader, Pattern, BigPattern };`)();

const cat = (...p) => Buffer.concat(p.map((x) => (typeof x === 'string' ? Buffer.from(x) : Buffer.from(x))));
const sha = (b) => createHash('sha256').update(b).digest();
const be = (n, size = 4) => { const b = Buffer.alloc(size); b.writeUIntBE(n, 0, size); return b; };

// CBOR
const head = (mt, n) => (n < 24 ? Buffer.of((mt << 5) | n) : n < 256 ? Buffer.of((mt << 5) | 24, n) : n < 65536 ? cat([(mt << 5) | 25], be(n, 2)) : cat([(mt << 5) | 26], be(n)));
function enc(v) {
  if (v === null) return Buffer.of(0xf6);
  if (typeof v === 'number') return v < 0 ? head(1, -1 - v) : head(0, v);
  if (typeof v === 'string') return cat(head(3, Buffer.byteLength(v)), v);
  if (v instanceof Uint8Array) return cat(head(2, v.length), v);
  if (Array.isArray(v)) return cat(head(4, v.length), ...v.map(enc));
  const e = v instanceof Map ? [...v] : Object.entries(v);
  return cat(head(5, e.length), ...e.flatMap(([k, x]) => [enc(k), enc(x)]));
}
// JUMBF
const box = (type, ...body) => { const b = cat(...body); return cat(be(b.length + 8), type, b); };
const jumb = (label, ...kids) => box('jumb', box('jumd', Buffer.alloc(16, 1), [3], label, [0]), ...kids);
const cborBox = (v) => box('cbor', v instanceof Uint8Array ? v : enc(v));
// DER certificates
const der = (tag, ...body) => { const b = cat(...body), n = b.length; return cat([tag], n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255], b); };
const oid = (h) => der(6, Buffer.from(h, 'hex'));
const name = (org) => der(0x30, der(0x31, der(0x30, oid('55040a'), der(0x0c, org))));
const es256 = der(0x30, oid('2a8648ce3d040302'));
const spki = (k) => k.publicKey.export({ type: 'spki', format: 'der' });
function cert({ subject, issuer, key, by, ca }) {
  const basic = der(0x30, oid('551d13'), der(4, der(0x30, ca ? der(1, [0xff]) : Buffer.alloc(0))));
  const time = der(0x30, der(0x17, '250101000000Z'), der(0x17, '350101000000Z'));
  const tbs = der(0x30, der(0xa0, der(2, [2])), der(2, [5]), es256, name(issuer), time, name(subject), spki(key), der(0xa3, der(0x30, basic)));
  return der(0x30, tbs, es256, der(3, [0], sign('sha256', tbs, by.privateKey)));
}
const pair = () => generateKeyPairSync('ec', { namedCurve: 'P-256' });
const root = pair(), mid = pair(), leaf = pair(), rogue = pair();
const TRUST = [[name('Test Root').toString('base64'), spki(root).toString('base64')]];
const midCert = cert({ subject: 'Test Mid', issuer: 'Test Root', key: mid, by: root, ca: true });
const goodChain = [cert({ subject: 'Good Tools', issuer: 'Test Mid', key: leaf, by: mid }), midCert];

const AI = 'http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia';
const PART = 'http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia';
function label({ source = AI, chain = goodChain, key = leaf, hash, exclusions, text = 'Applied imperceptible watermark.' }) {
  const actions = jumb('c2pa.actions.v2', cborBox({ actions: [{ action: 'c2pa.created', digitalSourceType: source }, { action: 'c2pa.edited', description: text }] }));
  const data = jumb('c2pa.hash.data', cborBox({ exclusions: exclusions.map(([start, length]) => ({ start: new Fixed(start), length: new Fixed(length) })), alg: 'sha256', hash }));
  const ref = (l, b) => ({ url: `self#jumbf=c2pa.assertions/${l}`, hash: sha(b.subarray(8)) });
  const claim = enc({ alg: 'sha256', claim_generator_info: { name: 'Test tool' }, created_assertions: [ref('c2pa.actions.v2', actions), ref('c2pa.hash.data', data)] });
  const prot = enc(new Map([[1, -7], [33, chain]]));
  const sig = sign('sha256', enc(['Signature1', prot, Buffer.alloc(0), claim]), { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  return jumb('c2pa', jumb('urn:c2pa:test', jumb('c2pa.assertions', actions, data), jumb('c2pa.claim.v2', cborBox(claim)), jumb('c2pa.signature', cborBox(cat([0xd2], enc([prot, new Map(), null, sig]))))));
}
// Fixed-width numbers keep the label the same length whatever the offsets are.
class Fixed { constructor(n) { this.n = n; } }
const plain = enc;
enc = function (v) { return v instanceof Fixed ? cat([0x1a], be(v.n)) : plain(v); };

const jpgHead = Buffer.of(0xff, 0xd8, 0xff, 0xe0, 0, 4, 1, 1), jpgBody = cat([0xff, 0xda, 0, 4, 1, 1], Buffer.alloc(400, 7), [0xff, 0xd9]);
function jpg(opts = {}, pieces = 1) {
  const wrap = (lab) => {
    const first = lab.subarray(0, 8), rest = lab.subarray(8), size = Math.ceil(rest.length / pieces), out = [];
    for (let k = 0; k < pieces; k++) { const p = cat('JP', [0, 1], be(k + 1), first, rest.subarray(k * size, (k + 1) * size)); out.push(cat([0xff, 0xeb], be(p.length + 2, 2), p)); }
    return cat(...out);
  };
  const hash = sha(cat(jpgHead, jpgBody)), len = wrap(label({ hash, exclusions: [[0, 0]], ...opts })).length;
  return cat(jpgHead, wrap(label({ hash, exclusions: [[jpgHead.length, len]], ...opts })), jpgBody);
}
const go = (b) => read(new Uint8Array(b), TRUST);

test('reads an intact, trusted AI label', async () => {
  const r = await go(jpg());
  assert.equal(r.verdict, 'ai'); assert.equal(r.signer, 'Good Tools'); assert.equal(r.mark, true);
});
test('reads a label split across several pieces', async () => assert.equal((await go(jpg({}, 4))).verdict, 'ai'));
test('tells partly-AI pictures and pictures without AI apart', async () => {
  assert.equal((await go(jpg({ source: PART }))).verdict, 'part');
  assert.equal((await go(jpg({ source: 'http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture' }))).verdict, 'noai');
});
test('notices a single changed byte in the picture', async () => {
  const b = jpg(); b[b.length - 50] ^= 1;
  assert.equal((await go(b)).verdict, 'changed');
});
test('notices edited label text', async () => {
  const b = jpg(); b.write('Removed', b.indexOf('Applied'));
  assert.equal((await go(b)).verdict, 'changed');
});
test('notices a label signed with the wrong key', async () => assert.equal((await go(jpg({ key: rogue }))).verdict, 'changed'));
test('does not trust someone who only claims to be a known company', async () => {
  const fake = [cert({ subject: 'Known Company', issuer: 'Known Company', key: rogue, by: rogue })];
  const r = await go(jpg({ chain: fake, key: rogue }));
  assert.equal(r.verdict, 'unconfirmed'); assert.equal(r.trusted, false);
});
test('does not trust a copied issuer name or a certificate signed by a non-issuer', async () => {
  const copied = [cert({ subject: 'Known Company', issuer: 'Test Root', key: rogue, by: rogue })];
  assert.equal((await go(jpg({ chain: copied, key: rogue }))).verdict, 'unconfirmed');
  const viaLeaf = [cert({ subject: 'Known Company', issuer: 'Good Tools', key: rogue, by: leaf }), ...goodChain];
  assert.equal((await go(jpg({ chain: viaLeaf, key: rogue }))).verdict, 'unconfirmed');
});
test('refuses a fingerprint that skips part of the picture', async () => {
  const b = jpg({ exclusions: [[jpgHead.length, 5000]] });
  assert.equal((await go(b)).verdict, 'changed');
});
test('reads PNG and WebP labels', async () => {
  const chunk = (t, d) => cat(be(d.length), t, d, [0, 0, 0, 0]);
  const sig = Buffer.from('89504e470d0a1a0a', 'hex'), rest = cat(chunk('IDAT', Buffer.alloc(90, 3)), chunk('IEND', Buffer.alloc(0)));
  const mk = (ex) => chunk('caBX', label({ hash: sha(cat(sig, rest)), exclusions: [ex] }));
  assert.equal((await go(cat(sig, mk([8, mk([0, 0]).length]), rest))).verdict, 'ai');
  const riff = (t, d) => { const n = Buffer.alloc(4); n.writeUInt32LE(d.length); return cat(t, n, d, d.length & 1 ? [0] : []); };
  const h = cat('RIFF', [0, 0, 0, 0], 'WEBP', riff('VP8 ', Buffer.alloc(64, 5))), mw = (ex) => riff('C2PA', label({ hash: sha(h), exclusions: [ex] }));
  assert.equal((await go(cat(h, mw([h.length, mw([0, 0]).length])))).verdict, 'ai');
});
test('handles pictures with no label, unsigned notes and broken files', async () => {
  assert.equal((await go(cat(jpgHead, jpgBody))).verdict, 'none');
  const png = Buffer.from('89504e470d0a1a0a', 'hex'), t = Buffer.from('parameters\0a cat, steps: 20');
  assert.equal((await go(cat(png, be(t.length), 'tEXt', t, [0, 0, 0, 0]))).verdict, 'note');
  assert.equal((await go(Buffer.from('hello world, not a picture'))).verdict, 'unsupported');
  assert.equal((await go(Buffer.alloc(0))).verdict, 'unsupported');
  const b = jpg();
  for (let cut = 30; cut < b.length; cut += 97) assert.notEqual((await go(b.subarray(0, cut))).verdict, 'ai');
});
test('changing any byte never changes what a confirmed label says', async () => {
  // Some format codes around the label are not signed. Changing them is harmless; changing anything else must be noticed.
  const b = jpg(), good = await go(b), facts = (r) => JSON.stringify([r.signer, r.trusted, r.ai, r.mark, r.actions]);
  for (let at = 0; at < b.length; at++) {
    const c = Buffer.from(b); c[at] ^= 1 << (at % 8);
    const r = await go(c);
    if (r.verdict !== 'ai') continue;
    assert.equal(facts(r), facts(good), `byte ${at}`);
    assert.ok(at < b.length - jpgBody.length, `picture byte ${at} changed unnoticed`);
  }
});

test('finds a faint repeating tile, and stays quiet when there is none', () => {
  let seed = 7; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
  const w = 640, h = 480, secret = Array.from({ length: 256 }, () => (rnd() < 0.5 ? -1 : 1));
  const make = (amount) => { const px = new Uint8ClampedArray(w * h * 4); for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) { const v = 120 + 60 * Math.sin(x / 90) + (rnd() - 0.5) * 12 + amount * secret[(y % 16) * 16 + (x % 16)]; px.fill(v, (y * w + x) * 4, (y * w + x) * 4 + 4); } return Pattern.tile(Pattern.detail(px, w, h), w, h); };
  const hit = make(1), none = make(0);
  const dot = (a, b) => a.reduce((s, v, i) => s + v * b[i], 0), like = dot(hit.data, secret) / Math.sqrt(dot(hit.data, hit.data) * 256);
  assert.ok(hit.strength > 5, `strength ${hit.strength}`); assert.ok(like > 0.8, `similarity ${like}`); assert.ok(none.strength < 1.4, `strength without tile ${none.strength}`);
});

test('only calls a tile known when it matches, wherever the picture was cropped', () => {
  const page = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const raw = [...page.matchAll(/any: 0\.\d+, tile: '([^']+)'/g)].map((m) => new Int8Array(Buffer.from(m[1], 'base64')));
  assert.equal(raw.length, 2);
  let seed = 3; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648) - 0.5;
  for (const r of raw) {
    assert.equal(r.length, 256);
    const at = (dy, dx) => Float32Array.from(r, (_, i) => r[(((i >> 4) + dy) & 15) * 16 + ((i + dx) & 15)]);
    assert.ok(Pattern.known({ P: 16, spread: .12, data: at(0, 0) })); assert.ok(Pattern.known({ P: 16, spread: .12, data: at(5, 11) }));
    assert.equal(Pattern.known({ P: 16, spread: .03, data: at(0, 0) }), false); // right shape, but too faint to count
  }
  for (let k = 0; k < 200; k++) assert.equal(Pattern.known({ P: 16, spread: .12, data: Float32Array.from({ length: 256 }, rnd) }), false);
  assert.equal(Pattern.known(null), false); assert.equal(Pattern.known({ P: 16, data: new Float32Array(256) }), false);
});

test('notices AI settings written in a file, but ignores the same words in picture data', async () => {
  const seg = (m, text) => { const d = Buffer.from(text); return Buffer.concat([Buffer.from([0xff, m, (d.length + 2) >> 8, (d.length + 2) & 255]), d]); };
  const file = (...x) => Buffer.concat([Buffer.from([0xff, 0xd8]), ...x, Buffer.from([0xff, 0xda, 0, 2]), Buffer.from('1234 Negative prompt: x 5678'), Buffer.from([0xff, 0xd9])]);
  const yes = await go(file(seg(0xe1, 'Exif  Negative prompt: blurry Steps: 20, Sampler: Euler'))), no = await go(file(seg(0xe1, 'Exif  Canon EOS')));
  assert.equal(yes.verdict, 'note'); assert.match(yes.note, /AI picture settings/); assert.equal(no.verdict, 'none');
});

test('maps the pattern only where it really is', () => {
  let seed = 11; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648) - 0.5;
  const w = 512, h = 512, want = Float32Array.from({ length: 256 }, () => Math.sign(rnd())), d = new Float32Array(w * h);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) d[y * w + x] = rnd() * 4 + (x < 256 ? want[(y & 15) * 16 + (x & 15)] : 0);
  const { nx, ny, z } = Pattern.where(d, w, h, want); assert.deepEqual([nx, ny], [32, 32]);
  for (let y = 0; y < ny; y++) { for (let x = 0; x < 12; x++) assert.ok(z[y * nx + x] > 5); for (let x = 20; x < 32; x++) assert.ok(z[y * nx + x] < 5); }
});

test('finds the large pattern at normal and double size, and not in noise or an empty picture', () => {
  let seed = 5; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648) - 0.5;
  const make = (n, zoom, amount, noise) => { const px = new Uint8ClampedArray(n * n * 4).fill(255), { P, rgb } = REFTILE; for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) for (let c = 0; c < 3; c++) px[(y * n + x) * 4 + c] = Math.round(128 + rnd() * noise + amount * rgb[c][(Math.floor(((y / zoom / (1024 / 14)) % 1) * P)) * P + Math.floor(((x / zoom / (1024 / 14)) % 1) * P)]); return px; };
  const REFTILE = BigPattern.compare(new Uint8ClampedArray(1024 * 1024 * 4).fill(128), 1024, 1024).ref;
  assert.ok(BigPattern.compare(make(1024, 1, 1, 2), 1024, 1024).hit); assert.ok(BigPattern.compare(make(2048, 2, 1, 2), 2048, 2048).hit);
  assert.equal(BigPattern.compare(make(1024, 1, 0, 6), 1024, 1024).hit, false); assert.equal(BigPattern.compare(make(1024, 1, 0, 0), 1024, 1024).hit, false);
  assert.equal(BigPattern.compare(new Uint8ClampedArray(4e4), 100, 100), null);
});

test('the details live in a slip that opens on a click', () => {
  const slip = html.match(/<dialog[^>]*id="slip"[\s\S]*?<\/dialog>/)[0];
  assert.match(slip, /id="back"/); assert.match(slip, /id="close"/); assert.match(slip, /aria-labelledby="slip-title"/);
  assert.equal(html.match(/id="back"/g).length, 1); // nowhere else on the page
  assert.match(html, /addEventListener\('click', \(\) => \{ \$\('slip'\)\.showModal\(\)/);
});

test('works for thumbs: the page can zoom, and touch targets are big enough', () => {
  assert.match(html, /name="viewport" content="[^"]*viewport-fit=cover"/); assert.doesNotMatch(html, /user-scalable|maximum-scale/);
  assert.match(html, /@media \(pointer: coarse\) \{[\s\S]{0,300}min-height: 2\.75rem/); assert.match(html, /safe-area-inset-bottom/);
});

test('a pattern is drawn for a known match or a file that says AI, never for a plain photo', () => {
  const src = html.match(/const foundPattern = [^\n]+\nconst saysAI = [^\n]+/)[0];
  const make = (look) => new Function('look', `${src}; return { found: foundPattern(), saysAI };`)(look), { saysAI } = make(null);
  const photo = { known: false, big: null, match: { hit: false } };
  assert.equal(make(photo).found, false); assert.equal(make({ ...photo, saysAI: true }).found, true);
  assert.equal(make({ ...photo, known: true }).found, true); assert.equal(make({ ...photo, big: { hit: true } }).found, true);
  assert.equal(make({ ...photo, saysAI: true, match: null }).found, false); assert.equal(make(null).found, false);
  for (const v of ['ai', 'part', 'earlier', 'note']) assert.equal(saysAI({ verdict: v }), true);
  for (const v of ['none', 'noai', 'changed', 'damaged']) assert.equal(saysAI({ verdict: v }), false);
  assert.equal(saysAI({ verdict: 'unconfirmed', ai: 'full' }), true); assert.equal(saysAI({ verdict: 'unconfirmed', ai: 'none' }), false);
  assert.match(html, /if \(!foundPattern\(\)\)/); assert.match(html, /if \(!m\.hit && \(!look\.saysAI \|\| look\.webp\)\)/); // picture and details agree
});

test('WebP compression is never shown as an AI pattern', () => {
  const src = html.match(/const foundPattern = [^\n]+/)[0], found = (look) => new Function('look', `${src}; return foundPattern();`)(look);
  const webp = { known: false, big: null, match: { hit: false }, saysAI: true, webp: true };
  assert.equal(found(webp), false); assert.equal(found({ ...webp, webp: false }), true);
  assert.equal(found({ ...webp, known: true }), true); // a pattern we know still counts
  const lossy = new Function(`${html.match(/function isLossyWebP[\s\S]+?\n}\n/)[0]}; return isLossyWebP;`)();
  const chunk = (id, n) => { const b = Buffer.alloc(8 + n + (n & 1)); b.write(id, 'latin1'); b.writeUInt32LE(n, 4); return b; };
  const file = (...c) => new Uint8Array(Buffer.concat([Buffer.from('RIFF\0\0\0\0WEBP', 'latin1'), ...c]));
  assert.equal(lossy(file(chunk('VP8 ', 10))), true); assert.equal(lossy(file(chunk('VP8X', 10), chunk('ICCP', 7), chunk('VP8 ', 10))), true);
  assert.equal(lossy(file(chunk('VP8L', 10))), false); assert.equal(lossy(new Uint8Array([0xff, 0xd8, 0xff, 0xe0])), false); assert.equal(lossy(new Uint8Array(0)), false);
  // the same known pattern, half hidden: enough in its own place, not enough anywhere else
  const raw = [...html.matchAll(/any: 0\.\d+, tile: '([^']+)'/g)].map((m) => new Int8Array(Buffer.from(m[1], 'base64')))[0];
  let seed = 5; const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648) - 0.5, len = (a) => Math.hypot(...a);
  const noise = Array.from({ length: 256 }, rnd), k = len(raw) / len(noise) * 1.6, at = (dy, dx) => Float32Array.from(noise, (v, i) => v * k + raw[(((i >> 4) + dy) & 15) * 16 + ((i + dx) & 15)]);
  assert.equal(Pattern.known({ P: 16, spread: .12, data: at(0, 0) }), true); assert.equal(Pattern.known({ P: 16, spread: .12, data: at(5, 11) }), false);
});

test('the pattern is the only view: there are no filters to choose', () => {
  assert.doesNotMatch(html, /boost|fine detail|name="view"|id="views"|setView|viewNow/i);
  assert.match(html, /side\('after', 'Pattern'\)/);
});

test('no real picture is stored in the page', () => {
  assert.doesNotMatch(html, /id="(example|try)"|\$\('(example|try)'\)/);
  assert.doesNotMatch(html, /\/9j\/4AAQ|iVBORw0KGgo|UklGR/); // how JPG, PNG and WebP files start in base64
});

test('every function the page uses for its pictures exists', () => {
  const ui = html.slice(html.lastIndexOf('<script>') + 8, html.lastIndexOf('</script>'));
  new Function(ui); // still valid code
  const names = new Set([...html.matchAll(/^(?:const|let|function|async function) (\w+)/gm)].map((m) => m[1]));
  for (const name of ['flat', 'sideOf', 'glow', 'lit', 'grey', 'spreadOf', 'paint', 'paintFound', 'drawPattern', 'moveCut', 'buildStage', 'showBig', 'showMatch', 'offerDetails', 'prepare', 'check']) assert.ok(names.has(name), `${name} is missing`);
});

test('the page and its code name no AI company or product', () => {
  const visible = html.replace(/'[A-Za-z0-9+/=]{40,}'/g, "''");
  assert.doesNotMatch(visible, /google|gemini|synth ?id|openai|chatgpt|dall-?e|adobe|midjourney|microsoft|firefly/i);
});
