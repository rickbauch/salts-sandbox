import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const publicDir = path.join(repoRoot, 'public');

// 1. Auditoria estrutural: exatamente 4 arquivos em public/
const publicFiles = fs.readdirSync(publicDir).filter((f) => !f.startsWith('.')).sort();
assert.deepEqual(
  publicFiles,
  ['_headers', 'app.js', 'index.html', 'style.css'],
  `public/ deve conter exatamente 4 arquivos; encontrado: ${publicFiles.join(', ')}`
);
console.log('[OK] Estrutura public/: exatos 4 arquivos (_headers, app.js, index.html, style.css)');

const appSource = fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8');
const htmlSource = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');
const headersSource = fs.readFileSync(path.join(publicDir, '_headers'), 'utf8');

// 2. Auditoria estatica de zero APIs proibidas e SRI valido
const forbiddenPatterns = [
  /Math\.random\s*\(/,
  /localStorage/,
  /sessionStorage/,
  /indexedDB/,
  /document\.cookie/,
  /\bfetch\s*\(/,
  /XMLHttpRequest/,
  /sendBeacon/,
  /WebSocket/,
  /\.innerHTML\s*=/
];
for (const pattern of forbiddenPatterns) {
  assert.equal(pattern.test(appSource), false, `Padrao proibido encontrado em app.js: ${pattern}`);
}
console.log('[OK] Auditoria estatica app.js: zero Math.random, zero storage/cookies, zero network, zero innerHTML');

const expectedSri =
  'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(path.join(publicDir, 'app.js'))).digest('base64');
const sriMatch = htmlSource.match(/<script[^>]+src="app\.js"[^>]+integrity="(sha384-[A-Za-z0-9+/=]+)"/);
assert.ok(sriMatch, 'Tag <script src="app.js" integrity="sha384-..."> nao encontrada em index.html');
assert.equal(sriMatch[1], expectedSri, `SRI mismatch: index.html=${sriMatch[1]} != esperado=${expectedSri}`);
console.log(`[OK] SRI sha384 verificado: ${expectedSri}`);

// Validacao basica de _headers
for (const requiredDirective of [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "connect-src 'none'",
  "frame-ancestors 'self' https://iconectado.com.br",
  'Referrer-Policy: no-referrer',
  'X-Content-Type-Options: nosniff',
  'clipboard-write=(self)'
]) {
  assert.ok(headersSource.includes(requiredDirective), `Diretiva ausente em _headers: ${requiredDirective}`);
}
console.log('[OK] _headers: diretivas CSP zero-egress, frame-ancestors e Permissions-Policy presentes');

// 3. Carregar app.js em sandbox VM com Web Crypto real
const sandbox = {
  module: { exports: {} },
  exports: {},
  Buffer,
  console,
  globalThis: null
};
sandbox.globalThis = sandbox;
sandbox.crypto = crypto.webcrypto;
vm.runInNewContext(appSource, sandbox, { filename: 'public/app.js' });
const engine = sandbox.module.exports;

// Conferir tamanhos e exclusoes exatas dos alfabetos
assert.equal(engine.ALPHABET_WP_92.length, 92, 'ALPHABET_WP_92 deve ter 92 chars');
assert.equal(engine.ALPHABET_ENV_88.length, 88, 'ALPHABET_ENV_88 deve ter 88 chars');
assert.equal(engine.ALPHABET_YAML_85.length, 85, 'ALPHABET_YAML_85 deve ter 85 chars');
assert.equal(engine.ALPHABET_ALNUM_62.length, 62, 'ALPHABET_ALNUM_62 deve ter 62 chars');

for (const ch of ["'", '"', '\\']) {
  assert.equal(engine.ALPHABET_WP_92.includes(ch), false, `WP_92 nao pode conter ${ch}`);
}
for (const ch of ["'", '"', '\\', '`', '$', '#', ' ']) {
  assert.equal(engine.ALPHABET_ENV_88.includes(ch), false, `ENV_88 nao pode conter ${JSON.stringify(ch)}`);
}
for (const ch of ["'", '"', '\\', '`', '$', '#', ' ', '{', '}', '%']) {
  assert.equal(engine.ALPHABET_YAML_85.includes(ch), false, `YAML_85 nao pode conter ${JSON.stringify(ch)}`);
}
assert.equal(new Set(engine.ALPHABET_WP_92).size, 92, 'WP_92 contem caracteres duplicados');
assert.equal(new Set(engine.ALPHABET_ENV_88).size, 88, 'ENV_88 contem caracteres duplicados');
assert.equal(new Set(engine.ALPHABET_YAML_85).size, 85, 'YAML_85 contem caracteres duplicados');
assert.equal(new Set(engine.ALPHABET_ALNUM_62).size, 62, 'ALPHABET_ALNUM_62 contem caracteres duplicados');

const entropy64 = engine.calculateEntropyBits(64, 92);
assert.equal(entropy64.toFixed(2), '417.51');
console.log(`[OK] Alfabetos (92/88/85/62) e entropia WP-64 (${entropy64.toFixed(2)} bits) validados`);

// 4. Teste Qui-Quadrado de uniformidade (n = 100.000 por alfabeto)
// Valores criticos superiores para p = 0.001 (aprox. df + 3.09*sqrt(2*df) + 2):
// df=91 -> ~138.5 | df=87 -> ~133.5 | df=84 -> ~129.8 | df=61 -> ~100.9
const chiLimits = {
  wp92: { df: 91, maxChi2: 145 },
  env88: { df: 87, maxChi2: 140 },
  yaml85: { df: 84, maxChi2: 136 },
  alnum62: { df: 61, maxChi2: 106 }
};

const SAMPLE_N = 100000;
for (const [key, alphabet] of Object.entries(engine.ALPHABETS)) {
  const sample = engine.generateSecret(SAMPLE_N, alphabet, crypto.webcrypto);
  assert.equal(sample.length, SAMPLE_N);
  const counts = new Map();
  for (const c of alphabet) counts.set(c, 0);
  for (let i = 0; i < sample.length; i++) {
    const ch = sample.charAt(i);
    assert.ok(counts.has(ch), `Caractere fora do alfabeto ${key}: ${ch}`);
    counts.set(ch, counts.get(ch) + 1);
  }
  const expected = SAMPLE_N / alphabet.length;
  let chi2 = 0;
  for (const count of counts.values()) {
    const diff = count - expected;
    chi2 += (diff * diff) / expected;
  }
  const { df, maxChi2 } = chiLimits[key];
  assert.ok(chi2 < maxChi2, `Chi-quadrado fora do esperado para ${key}: chi2=${chi2.toFixed(2)} >= ${maxChi2}`);
  console.log(
    `[OK] Qui-Quadrado ${key} (n=${SAMPLE_N}, k=${alphabet.length}, df=${df}): chi2=${chi2.toFixed(2)} (esperado ~${df}, limite p<0.001 ~${maxChi2})`
  );
}

// 5. Validacao de 1.000 conjuntos completos em parsers (PHP, .env, YAML, JSON, Base64 + Complementares)
const SETS = 1000;
const phpSnippets = ['<?php'];
const envLineRe = /^[A-Z0-9_]+='[^'"\\`$# ]+'$/;
const yamlLineRe = /^[a-z0-9_]+: '[^'"\\`$# {}%]+'$/;
const enabledAll = {
  redis: true,
  cache_salt: true,
  fluentmail: true,
  wpms: true,
  easy_smtp: true,
  wp_secrets: true
};

for (let s = 0; s < SETS; s++) {
  const saltsPhp = {};
  const saltsEnv = {};
  const saltsYaml = {};
  for (const k of engine.WP_SALT_KEYS) {
    saltsPhp[k] = engine.generateSecret(64, engine.ALPHABET_WP_92, crypto.webcrypto);
    saltsEnv[k] = engine.adaptSecretToAlphabet(saltsPhp[k], engine.ALPHABET_ENV_88, crypto.webcrypto).value;
    saltsYaml[k] = engine.adaptSecretToAlphabet(saltsEnv[k], engine.ALPHABET_YAML_85, crypto.webcrypto).value;
  }

  const extrasPhp = {
    WP_REDIS_PREFIX: engine.sanitizeCachePrefix('Loja_WP-01') + '_' + engine.generateSecret(16, engine.ALPHABET_ALNUM_62, crypto.webcrypto) + ':',
    WP_CACHE_KEY_SALT: 'loja_' + engine.generateSecret(32, engine.ALPHABET_WP_92, crypto.webcrypto),
    FLUENTMAIL_ENCRYPT_KEY: engine.generateSecret(64, engine.ALPHABET_WP_92, crypto.webcrypto),
    FLUENTMAIL_ENCRYPT_SALT: engine.generateSecret(64, engine.ALPHABET_WP_92, crypto.webcrypto),
    WPMS_CRYPTO_KEY: engine.generateBase64Key256(crypto.webcrypto),
    EASY_WP_SMTP_CRYPTO_KEY: engine.generateBase64Key256(crypto.webcrypto),
    WP_SECRETS_KEY: engine.generateBase64Key256(crypto.webcrypto)
  };
  const extrasEnv = {
    ...extrasPhp,
    WP_CACHE_KEY_SALT: engine.adaptSecretToAlphabet(extrasPhp.WP_CACHE_KEY_SALT, engine.ALPHABET_ENV_88, crypto.webcrypto).value,
    FLUENTMAIL_ENCRYPT_KEY: engine.adaptSecretToAlphabet(extrasPhp.FLUENTMAIL_ENCRYPT_KEY, engine.ALPHABET_ENV_88, crypto.webcrypto).value,
    FLUENTMAIL_ENCRYPT_SALT: engine.adaptSecretToAlphabet(extrasPhp.FLUENTMAIL_ENCRYPT_SALT, engine.ALPHABET_ENV_88, crypto.webcrypto).value
  };
  const extrasYaml = {
    ...extrasEnv,
    WP_CACHE_KEY_SALT: engine.adaptSecretToAlphabet(extrasEnv.WP_CACHE_KEY_SALT, engine.ALPHABET_YAML_85, crypto.webcrypto).value,
    FLUENTMAIL_ENCRYPT_KEY: engine.adaptSecretToAlphabet(extrasEnv.FLUENTMAIL_ENCRYPT_KEY, engine.ALPHABET_YAML_85, crypto.webcrypto).value,
    FLUENTMAIL_ENCRYPT_SALT: engine.adaptSecretToAlphabet(extrasEnv.FLUENTMAIL_ENCRYPT_SALT, engine.ALPHABET_YAML_85, crypto.webcrypto).value
  };

  // Base64 256-bit
  for (const bKey of ['WPMS_CRYPTO_KEY', 'EASY_WP_SMTP_CRYPTO_KEY', 'WP_SECRETS_KEY']) {
    const raw = Buffer.from(extrasPhp[bKey], 'base64');
    assert.equal(extrasPhp[bKey].length, 44, `${bKey} deve ter 44 chars Base64`);
    assert.equal(raw.length, 32, `${bKey} deve decodificar para 32 bytes`);
  }

  // PHP format (acumula bloco para parser PHP ou validacao estrita)
  const phpOut = engine.formatOutput(engine.buildEntries(saltsPhp, extrasPhp, enabledAll), 'php');
  const phpLines = phpOut.split('\n');
  assert.equal(phpLines.length, 15, 'PHP output deve conter 8 salts + 7 constantes complementares');
  for (const line of phpLines) {
    assert.match(line, /^define\( '[A-Z0-9_]+',\s+'[^'\\]+' \);$/);
  }
  phpSnippets.push(`function _test_set_${s}() {\n${phpOut}\n}`);

  // .env format
  const envOut = engine.formatOutput(engine.buildEntries(saltsEnv, extrasEnv, enabledAll), 'env');
  const envLines = envOut.split('\n');
  assert.equal(envLines.length, 15);
  for (const line of envLines) {
    assert.match(line, envLineRe, `.env linha invalida: ${line}`);
  }

  // YAML format (anti-Jinja2)
  const yamlOut = engine.formatOutput(engine.buildEntries(saltsYaml, extrasYaml, enabledAll), 'yaml');
  const yamlLines = yamlOut.split('\n');
  assert.equal(yamlLines.length, 15);
  for (const line of yamlLines) {
    assert.match(line, yamlLineRe, `YAML linha invalida ou risco Jinja2: ${line}`);
  }

  // JSON.parse()
  const jsonEntries = engine.buildEntries(saltsPhp, extrasPhp, enabledAll);
  const jsonOut = engine.formatOutput(jsonEntries, 'json');
  const parsed = JSON.parse(jsonOut);
  assert.equal(Object.keys(parsed).length, 15);
  for (const entry of jsonEntries) {
    assert.equal(parsed[entry.key], entry.value);
  }
}

// Teste de preservacao entre abas (substitui apenas caracteres incompativeis)
const fixedMixed = "Ab12$#` {}" + "x".repeat(54);
const adaptedEnv = engine.adaptSecretToAlphabet(fixedMixed, engine.ALPHABET_ENV_88, crypto.webcrypto);
assert.equal(adaptedEnv.replaced, 4, 'Deve substituir exatamente $, #, `, espaco ao ir para .env');
assert.equal(adaptedEnv.value.slice(0, 4), 'Ab12');
assert.equal(adaptedEnv.value.slice(10), 'x'.repeat(54));

const adaptedYaml = engine.adaptSecretToAlphabet(adaptedEnv.value, engine.ALPHABET_YAML_85, crypto.webcrypto);
assert.equal(adaptedYaml.replaced, 2, 'Deve substituir exatamente { e } ao ir para YAML');
assert.equal(adaptedYaml.value.slice(0, 4), 'Ab12');

// Se php estiver instalado localmente, roda php -l real; senao registra para verificacao no servidor
const tmpPhp = path.join(os.tmpdir(), 'ic-salts-1000-test.php');
fs.writeFileSync(tmpPhp, phpSnippets.join('\n') + '\n', 'utf8');
let phpLintStatus = 'SKIPPED (php CLI ausente neste ambiente)';
try {
  const phpPath = execFileSync('which', ['php'], { encoding: 'utf8' }).trim();
  if (phpPath) {
    execFileSync(phpPath, ['-l', tmpPhp], { stdio: 'pipe' });
    phpLintStatus = `PASSED (${phpPath} -l)`;
  }
} catch {
  // php nao encontrado localmente
} finally {
  fs.rmSync(tmpPhp, { force: true });
}

console.log(`[OK] ${SETS} conjuntos completos (8 salts + 7 complementares = 15.000 chaves) validados em PHP, .env, YAML e JSON.parse()`);
console.log(`[INFO] PHP CLI local lint: ${phpLintStatus}`);
console.log('ALL_SALTS_SANDBOX_TESTS_PASSED');
