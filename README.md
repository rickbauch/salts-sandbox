# Salts Sandbox — Enclave Criptográfico para WordPress (`iConectado`)

Enclave estático *cross-origin* e *zero-egress* responsável pela geração client-side das chaves de segurança e salts do WordPress exibidos em:

- Ferramenta integrada: [https://iconectado.com.br/gerador-chaves-salt-wordpress/](https://iconectado.com.br/gerador-chaves-salt-wordpress/)
- Enclave standalone: [https://salts-sandbox.iconectado.com.br/](https://salts-sandbox.iconectado.com.br/)

## Arquitetura de Segurança e Privacidade

1. **Isolamento Cross-Origin:** o código roda em subdomínio estático separado (`salts-sandbox.iconectado.com.br`) no Cloudflare Pages, isolado dos scripts editoriais, cookies e tags de analytics do portal principal (`iconectado.com.br`).
2. **CSP Zero-Egress (`public/_headers`):**
   - `default-src 'none'`
   - `script-src 'self'` (com SRI `sha384-...` em `public/app.js`)
   - `style-src 'self'`
   - `connect-src 'none'`, `img-src 'none'`, `font-src 'none'`, `form-action 'none'`
   - `frame-ancestors 'self' https://iconectado.com.br`
3. **Web Crypto com Rejection Sampling 32-bit (Zero Modulo Bias):**
   - Toda entropia vem exclusivamente de `window.crypto.getRandomValues()` sobre `Uint32Array` (e `Uint8Array(32)` para chaves Base64 de 256 bits).
   - Valores acima de `Math.floor(0x100000000 / n) * n` são descartados antes do módulo (`val % n`), garantindo distribuição matematicamente uniforme em alfabetos de `92`, `88`, `85` e `62` caracteres.
   - Os buffers são zerados com `.fill(0)` em blocos `finally` e o DOM/estado é limpo nos eventos `pagehide` e `pageshow` (`bfcache`).
   - Comportamento **fail-closed**: se `window.crypto.getRandomValues()` estiver indisponível, o gerador exibe alerta com comandos WP-CLI/OpenSSL e nunca recorre a `Math.random()`.
4. **Zero persistência:** nenhum uso de `localStorage`, `sessionStorage`, `IndexedDB`, cookies ou parâmetros de URL.

## Estrutura do Repositório

- `public/index.html` — Interface estática acessível (WAI-ARIA tabs, sem scripts inline)
- `public/style.css` — Folha de estilo com tokens Light/Dark e fontes nativas do sistema
- `public/app.js` — Motor criptográfico e formatadores (`wp-config.php`, `.env`, `YAML`, `JSON`, `WP-CLI`)
- `public/_headers` — Política de segurança HTTP e cache para o Cloudflare Pages
- `tests/salts-sandbox.test.mjs` — Suíte automatizada de testes estatísticos, sintaxe e SRI

> **Deploy no Cloudflare Pages:** aponte o *Build output directory* para `public` (sem build command).

## Como Auditar em 15 Segundos no Navegador

1. Abra `https://salts-sandbox.iconectado.com.br/` (ou a página no iConectado) e pressione `F12` (`Cmd+Opt+I` no macOS).
2. Na aba **Network**, marque **Preserve log** e clique em **Regenerar Todas**: nenhuma requisição de rede é disparada.
3. Mude a aba **Network** para **Offline** e clique novamente em **Regenerar Todas**: o gerador continua operando localmente.

## Validar o Hash SRI (`sha384`) de `public/app.js`

```bash
openssl dgst -sha384 -binary public/app.js | openssl base64 -A
```

Compare a saída com o atributo `integrity="sha384-..."` da tag `<script>` em `public/index.html`.

## Executar os Testes Automatizados

Requer Node.js (`>= 18`):

```bash
node tests/salts-sandbox.test.mjs
```

A suíte verifica:
- Presença estrita de apenas 4 arquivos em `public/`;
- Ausência de APIs proibidas (`Math.random`, Web Storage, cookies, `fetch`, `XMLHttpRequest`, `innerHTML`);
- Correspondência exata do hash SRI `sha384` entre `public/app.js` e `public/index.html`;
- Teste Qui-Quadrado ($\chi^2$) com `n = 100.000` caracteres em cada alfabeto (`92`, `88`, `85` e `62`);
- Geração e validação sintática de `1.000` conjuntos completos (incluindo constantes complementares) em `wp-config.php`, `.env`, `YAML` (anti-Jinja2), `JSON.parse()` e Base64 256-bit.

## Licença

MIT © 2026 Ricardo Bauch (iConectado)
