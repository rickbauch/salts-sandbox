(function (globalScope) {
  'use strict';

  var PARENT_ORIGIN = 'https://iconectado.com.br';

  var WP_SALT_KEYS = [
    'AUTH_KEY',
    'SECURE_AUTH_KEY',
    'LOGGED_IN_KEY',
    'NONCE_KEY',
    'AUTH_SALT',
    'SECURE_AUTH_SALT',
    'LOGGED_IN_SALT',
    'NONCE_SALT'
  ];

  var EXTRA_SPECS = [
    { id: 'redis', keys: ['WP_REDIS_PREFIX'], kind: 'redis_prefix' },
    { id: 'cache_salt', keys: ['WP_CACHE_KEY_SALT'], kind: 'cache_salt' },
    { id: 'fluentmail', keys: ['FLUENTMAIL_ENCRYPT_KEY', 'FLUENTMAIL_ENCRYPT_SALT'], kind: 'fluent_64' },
    { id: 'wpms', keys: ['WPMS_CRYPTO_KEY'], kind: 'base64_256' },
    { id: 'easy_smtp', keys: ['EASY_WP_SMTP_CRYPTO_KEY'], kind: 'base64_256' },
    { id: 'wp_secrets', keys: ['WP_SECRETS_KEY'], kind: 'base64_256' }
  ];

  // Exatos 92 caracteres ASCII imprimiveis (exclui ', " e \)
  var ALPHABET_WP_92 =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_ []{}<>~`+=,.;:/?|';

  // Exatos 88 caracteres (exclui ', ", \, `, $, # e espaco)
  var ALPHABET_ENV_88 =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@%^&*()-_[]{}<>~+=,.;:/?|';

  // Exatos 85 caracteres (exclui os 7 do .env + {, }, % contra Jinja2)
  var ALPHABET_YAML_85 =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@^&*()-_[]<>~+=,.;:/?|';

  // Exatos 62 caracteres alfanumericos
  var ALPHABET_ALNUM_62 =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

  var ALPHABETS = {
    wp92: ALPHABET_WP_92,
    env88: ALPHABET_ENV_88,
    yaml85: ALPHABET_YAML_85,
    alnum62: ALPHABET_ALNUM_62
  };

  function getCryptoApi() {
    if (typeof globalScope !== 'undefined' && globalScope.crypto && typeof globalScope.crypto.getRandomValues === 'function') {
      return globalScope.crypto;
    }
    return null;
  }

  function generateSecret(length, alphabet, cryptoOverride) {
    var cryptoApi = cryptoOverride || getCryptoApi();
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function') {
      throw new Error('WEB_CRYPTO_UNAVAILABLE');
    }
    if (!Number.isInteger(length) || length < 1) {
      throw new Error('INVALID_LENGTH');
    }
    var n = alphabet.length;
    if (n < 2) {
      throw new Error('INVALID_ALPHABET');
    }

    // Rejection sampling em 32 bits para eliminar modulo bias (respeitando teto de 65.536 bytes da Web Crypto API)
    var maxUnbiased = Math.floor(0x100000000 / n) * n;
    var buffer = new Uint32Array(Math.min(Math.max(length * 2, 64), 16384));
    var chars = new Array(length);
    var idx = 0;

    try {
      while (idx < length) {
        cryptoApi.getRandomValues(buffer);
        for (var i = 0; i < buffer.length && idx < length; i++) {
          var val = buffer[i];
          if (val < maxUnbiased) {
            chars[idx++] = alphabet.charAt(val % n);
          }
        }
      }
      return chars.join('');
    } finally {
      buffer.fill(0);
    }
  }

  function generateBase64Key256(cryptoOverride) {
    var cryptoApi = cryptoOverride || getCryptoApi();
    if (!cryptoApi || typeof cryptoApi.getRandomValues !== 'function') {
      throw new Error('WEB_CRYPTO_UNAVAILABLE');
    }
    var bytes = new Uint8Array(32);
    try {
      cryptoApi.getRandomValues(bytes);
      var bin = '';
      for (var i = 0; i < bytes.length; i++) {
        bin += String.fromCharCode(bytes[i]);
      }
      if (typeof btoa === 'function') {
        return btoa(bin);
      }
      return Buffer.from(bytes).toString('base64');
    } finally {
      bytes.fill(0);
    }
  }

  function getEffectiveAlphabetKey(format, mode) {
    if (mode === 'alnum62') {
      return 'alnum62';
    }
    if (format === 'yaml') {
      return 'yaml85';
    }
    if (format === 'env') {
      return mode === 'yaml85' ? 'yaml85' : 'env88';
    }
    return mode === 'yaml85' ? 'yaml85' : 'wp92';
  }

  function adaptSecretToAlphabet(value, targetAlphabet, cryptoOverride) {
    var allowed = Object.create(null);
    for (var i = 0; i < targetAlphabet.length; i++) {
      allowed[targetAlphabet.charAt(i)] = true;
    }
    var out = new Array(value.length);
    var replaced = 0;
    for (var j = 0; j < value.length; j++) {
      var ch = value.charAt(j);
      if (allowed[ch]) {
        out[j] = ch;
      } else {
        out[j] = generateSecret(1, targetAlphabet, cryptoOverride);
        replaced++;
      }
    }
    return {
      value: out.join(''),
      replaced: replaced
    };
  }

  function sanitizeCachePrefix(rawPrefix) {
    if (typeof rawPrefix !== 'string') {
      return '';
    }
    return rawPrefix
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 24);
  }

  function calculateEntropyBits(length, alphabetSize) {
    return length * Math.log2(alphabetSize);
  }

  function buildEntries(saltsMap, extrasMap, enabledExtras) {
    var entries = [];
    for (var i = 0; i < WP_SALT_KEYS.length; i++) {
      var k = WP_SALT_KEYS[i];
      entries.push({ key: k, value: saltsMap[k] || '', isExtra: false });
    }
    for (var j = 0; j < EXTRA_SPECS.length; j++) {
      var spec = EXTRA_SPECS[j];
      if (!enabledExtras[spec.id]) {
        continue;
      }
      for (var m = 0; m < spec.keys.length; m++) {
        var ek = spec.keys[m];
        entries.push({ key: ek, value: extrasMap[ek] || '', isExtra: true, kind: spec.kind });
      }
    }
    return entries;
  }

  function formatOutput(entries, format) {
    if (format === 'php') {
      return entries
        .map(function (item) {
          var padded = ("'" + item.key + "',").padEnd(28, ' ');
          return 'define( ' + padded + "'" + item.value + "' );";
        })
        .join('\n');
    }

    if (format === 'env') {
      return entries
        .map(function (item) {
          return item.key + "='" + item.value + "'";
        })
        .join('\n');
    }

    if (format === 'yaml') {
      return entries
        .map(function (item) {
          return item.key.toLowerCase() + ": '" + item.value + "'";
        })
        .join('\n');
    }

    if (format === 'json') {
      var obj = {};
      for (var i = 0; i < entries.length; i++) {
        obj[entries[i].key] = entries[i].value;
      }
      return JSON.stringify(obj, null, 2);
    }

    return '';
  }

  function initBrowserApp() {
    if (typeof document === 'undefined') {
      return;
    }

    var isEmbedded = false;
    try {
      isEmbedded = globalScope.self !== globalScope.top;
    } catch (e) {
      isEmbedded = true;
    }
    if (!isEmbedded) {
      document.body.classList.add('is-standalone');
    }

    var failBox = document.getElementById('fail-closed-box');
    var appMain = document.getElementById('app-main');
    var statusLive = document.getElementById('status-live');
    var feedbackLine = document.getElementById('feedback-line');
    var adaptNotice = document.getElementById('adapt-notice');
    var outputWrap = document.getElementById('output-wrap');
    var outputPre = document.getElementById('output-pre');
    var outputCode = document.getElementById('salts-output');
    var outputFilename = document.getElementById('output-filename');
    var wpcliPanel = document.getElementById('wpcli-panel');
    var controlsBar = document.getElementById('controls-bar');
    var actionsRow = document.getElementById('actions-row');
    var keysDetails = document.getElementById('keys-details');
    var keysGrid = document.getElementById('keys-grid');
    var extrasDetails = document.getElementById('extras-details');
    var entropyMeter = document.getElementById('entropy-meter');
    var modeSelect = document.getElementById('char-mode');
    var prefixInput = document.getElementById('cache-prefix-input');
    var copyAllBtn = document.getElementById('copy-all-btn');
    var regenAllBtn = document.getElementById('regen-all-btn');
    var clearScreenBtn = document.getElementById('clear-screen-btn');
    var clearClipBtn = document.getElementById('clear-clip-btn');
    var auditBtn = document.getElementById('audit-btn');
    var auditDialog = document.getElementById('audit-dialog');
    var auditCloseBtn = document.getElementById('audit-close-btn');

    var tabButtons = Array.prototype.slice.call(document.querySelectorAll('[role="tab"]'));
    var lengthButtons = Array.prototype.slice.call(document.querySelectorAll('[data-length]'));
    var extraCheckboxes = Array.prototype.slice.call(document.querySelectorAll('[data-extra-id]'));

    var state = {
      format: 'php',
      length: 64,
      mode: 'wp92',
      cleared: false,
      salts: Object.create(null),
      extras: Object.create(null),
      enabledExtras: {
        redis: false,
        cache_salt: false,
        fluentmail: false,
        wpms: false,
        easy_smtp: false,
        wp_secrets: false
      },
      adaptInfo: ''
    };

    var FORMAT_FILENAMES = {
      php: 'wp-config.php (PHP Core)',
      env: '.env (Bedrock / Docker)',
      yaml: 'vault.yml (Trellis / Ansible)',
      json: 'salts.json (JSON)'
    };

    var FORMAT_LABELS = {
      php: 'wp-config.php',
      env: '.env',
      yaml: 'YAML',
      json: 'JSON'
    };

    var ALLOWED_METRIC_ACTIONS = {
      copy_all: true,
      copy_one: true,
      regen_all: true,
      regen_one: true,
      tab_change: true,
      clear_screen: true,
      clear_clipboard: true,
      toggle_extra: true
    };

    function announce(msg) {
      if (statusLive) {
        statusLive.textContent = msg;
      }
      if (feedbackLine) {
        feedbackLine.textContent = msg;
      }
    }

    function postMetric(action) {
      if (!isEmbedded || !globalScope.parent || !ALLOWED_METRIC_ACTIONS[action]) {
        return;
      }
      try {
        globalScope.parent.postMessage(
          {
            type: 'ic_salts_metric',
            action: action,
            format: state.format,
            length: state.length
          },
          PARENT_ORIGIN
        );
      } catch (e) {}
    }

    function notifyResize() {
      if (!isEmbedded || !globalScope.parent) {
        return;
      }
      try {
        var shell = document.querySelector('.enclave-shell');
        var h = shell ? Math.ceil(shell.getBoundingClientRect().height) + 4 : Math.ceil(document.documentElement.scrollHeight);
        globalScope.parent.postMessage({ type: 'ic_salts_resize', height: h }, PARENT_ORIGIN);
      } catch (e) {}
    }

    function copyText(text, successMsg) {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        return navigator.clipboard.writeText(text).then(
          function () {
            announce(successMsg);
            return true;
          },
          function () {
            return fallbackCopy(text, successMsg);
          }
        );
      }
      return Promise.resolve(fallbackCopy(text, successMsg));
    }

    function fallbackCopy(text, successMsg) {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-9999px';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try {
        ok = document.execCommand('copy');
      } catch (e) {
        ok = false;
      }
      document.body.removeChild(ta);
      announce(ok ? successMsg : 'Não foi possível acessar a área de transferência.');
      return ok;
    }

    function getActiveAlphabetKey() {
      return getEffectiveAlphabetKey(state.format === 'wpcli' ? 'php' : state.format, state.mode);
    }

    function getActiveAlphabet() {
      return ALPHABETS[getActiveAlphabetKey()];
    }

    function generateExtraValue(kind, alphabet, cryptoApi) {
      if (kind === 'redis_prefix') {
        var p = sanitizeCachePrefix(prefixInput ? prefixInput.value : '');
        var suffix = generateSecret(16, ALPHABET_ALNUM_62, cryptoApi);
        return (p ? p + '_' : 'wp_') + suffix + ':';
      }
      if (kind === 'cache_salt') {
        var cp = sanitizeCachePrefix(prefixInput ? prefixInput.value : '');
        var safeKey = state.format === 'yaml' || state.format === 'env' ? getActiveAlphabetKey() : getEffectiveAlphabetKey(state.format, state.mode);
        var randPart = generateSecret(32, ALPHABETS[safeKey], cryptoApi);
        return (cp ? cp + '_' : '') + randPart;
      }
      if (kind === 'fluent_64') {
        return generateSecret(64, alphabet, cryptoApi);
      }
      if (kind === 'base64_256') {
        return generateBase64Key256(cryptoApi);
      }
      return '';
    }

    function wipeStateSecrets() {
      for (var i = 0; i < WP_SALT_KEYS.length; i++) {
        state.salts[WP_SALT_KEYS[i]] = '';
      }
      for (var j = 0; j < EXTRA_SPECS.length; j++) {
        var keys = EXTRA_SPECS[j].keys;
        for (var m = 0; m < keys.length; m++) {
          state.extras[keys[m]] = '';
        }
      }
    }

    function regenerateAll() {
      var cryptoApi = getCryptoApi();
      if (!cryptoApi) {
        triggerFailClosed();
        return;
      }
      var alphabet = getActiveAlphabet();
      for (var i = 0; i < WP_SALT_KEYS.length; i++) {
        state.salts[WP_SALT_KEYS[i]] = generateSecret(state.length, alphabet, cryptoApi);
      }
      for (var j = 0; j < EXTRA_SPECS.length; j++) {
        var spec = EXTRA_SPECS[j];
        for (var m = 0; m < spec.keys.length; m++) {
          state.extras[spec.keys[m]] = generateExtraValue(spec.kind, alphabet, cryptoApi);
        }
      }
      state.cleared = false;
      state.adaptInfo = '';
      render();
    }

    function adaptExistingSecretsToCurrentFormat() {
      if (state.cleared || state.format === 'wpcli') {
        return;
      }
      var cryptoApi = getCryptoApi();
      if (!cryptoApi) {
        triggerFailClosed();
        return;
      }
      var alphabet = getActiveAlphabet();
      var totalReplaced = 0;

      for (var i = 0; i < WP_SALT_KEYS.length; i++) {
        var k = WP_SALT_KEYS[i];
        var adapted = adaptSecretToAlphabet(state.salts[k] || '', alphabet, cryptoApi);
        state.salts[k] = adapted.value;
        totalReplaced += adapted.replaced;
      }

      for (var j = 0; j < EXTRA_SPECS.length; j++) {
        var spec = EXTRA_SPECS[j];
        if (spec.kind === 'fluent_64' || spec.kind === 'cache_salt') {
          for (var m = 0; m < spec.keys.length; m++) {
            var ek = spec.keys[m];
            var cur = state.extras[ek] || '';
            if (cur) {
              var adExtra = adaptSecretToAlphabet(cur, alphabet, cryptoApi);
              state.extras[ek] = adExtra.value;
              totalReplaced += adExtra.replaced;
            }
          }
        }
      }

      if (totalReplaced > 0) {
        state.adaptInfo =
          totalReplaced +
          ' caractere(s) incompatível(is) com ' +
          FORMAT_LABELS[state.format] +
          ' foram substituídos localmente mantendo o restante das chaves.';
      } else {
        state.adaptInfo = '';
      }
    }

    function renderIndividualKeys(entries) {
      if (!keysGrid) {
        return;
      }
      var frag = document.createDocumentFragment();
      if (state.cleared) {
        keysGrid.replaceChildren();
        return;
      }

      for (var i = 0; i < entries.length; i++) {
        (function (entry) {
          var row = document.createElement('div');
          row.className = 'key-row';

          var nameSpan = document.createElement('span');
          nameSpan.className = 'key-name';
          nameSpan.textContent = entry.key;

          var valCode = document.createElement('code');
          valCode.className = 'key-val';
          valCode.setAttribute('spellcheck', 'false');
          valCode.textContent = entry.value;

          var actions = document.createElement('div');
          actions.className = 'key-actions';

          var copyBtn = document.createElement('button');
          copyBtn.type = 'button';
          copyBtn.className = 'btn btn-sm';
          copyBtn.textContent = 'Copiar';
          copyBtn.setAttribute('aria-label', 'Copiar valor de ' + entry.key);
          copyBtn.addEventListener('click', function () {
            copyText(entry.value, 'Chave individual copiada.');
            postMetric('copy_one');
          });

          var regenBtn = document.createElement('button');
          regenBtn.type = 'button';
          regenBtn.className = 'btn btn-sm';
          regenBtn.textContent = 'Regenerar';
          regenBtn.setAttribute('aria-label', 'Regenerar valor de ' + entry.key);
          regenBtn.addEventListener('click', function () {
            var cryptoApi = getCryptoApi();
            if (!cryptoApi) {
              triggerFailClosed();
              return;
            }
            var alphabet = getActiveAlphabet();
            if (!entry.isExtra) {
              state.salts[entry.key] = generateSecret(state.length, alphabet, cryptoApi);
            } else {
              state.extras[entry.key] = generateExtraValue(entry.kind, alphabet, cryptoApi);
            }
            state.adaptInfo = '';
            render();
            announce('Chave individual regenerada.');
            postMetric('regen_one');
          });

          actions.appendChild(copyBtn);
          actions.appendChild(regenBtn);
          row.appendChild(nameSpan);
          row.appendChild(valCode);
          row.appendChild(actions);
          frag.appendChild(row);
        })(entries[i]);
      }

      keysGrid.replaceChildren(frag);
    }

    function render() {
      var isWpCli = state.format === 'wpcli';

      if (controlsBar) {
        controlsBar.hidden = isWpCli;
      }
      if (outputWrap) {
        outputWrap.hidden = isWpCli;
      }
      if (actionsRow) {
        actionsRow.hidden = isWpCli;
      }
      if (keysDetails) {
        keysDetails.hidden = isWpCli;
      }
      if (extrasDetails) {
        extrasDetails.hidden = isWpCli;
      }
      if (wpcliPanel) {
        wpcliPanel.hidden = !isWpCli;
      }

      if (adaptNotice) {
        if (!isWpCli && state.adaptInfo) {
          adaptNotice.textContent = state.adaptInfo;
          adaptNotice.hidden = false;
        } else {
          adaptNotice.textContent = '';
          adaptNotice.hidden = true;
        }
      }

      if (!isWpCli) {
        var entries = buildEntries(state.salts, state.extras, state.enabledExtras);
        if (outputFilename) {
          outputFilename.textContent = FORMAT_FILENAMES[state.format] || 'wp-config.php';
        }
        if (state.cleared) {
          outputPre.classList.add('is-cleared');
          outputCode.textContent =
            'Chaves removidas da tela e da memória desta aba. Clique em "Regenerar Todas" para gerar um novo conjunto.';
          if (copyAllBtn) {
            copyAllBtn.disabled = true;
          }
          if (clearScreenBtn) {
            clearScreenBtn.disabled = true;
          }
        } else {
          outputPre.classList.remove('is-cleared');
          outputCode.textContent = formatOutput(entries, state.format);
          if (copyAllBtn) {
            copyAllBtn.disabled = false;
          }
          if (clearScreenBtn) {
            clearScreenBtn.disabled = false;
          }
        }
        renderIndividualKeys(entries);
      }

      if (entropyMeter) {
        var alpha = getActiveAlphabet();
        var bits = calculateEntropyBits(state.length, alpha.length).toFixed(2).replace('.', ',');
        entropyMeter.textContent =
          bits + ' bits · ' + alpha.length + ' chars · Web Crypto local sem viés';
      }

      lengthButtons.forEach(function (btn) {
        var len = parseInt(btn.getAttribute('data-length'), 10);
        btn.setAttribute('aria-pressed', len === state.length ? 'true' : 'false');
      });

      notifyResize();
      if (typeof globalScope.requestAnimationFrame === 'function') {
        globalScope.requestAnimationFrame(notifyResize);
      }
    }

    function setActiveTab(format, focusTab) {
      state.format = format;
      tabButtons.forEach(function (btn) {
        var active = btn.getAttribute('data-format') === format;
        btn.setAttribute('aria-selected', active ? 'true' : 'false');
        btn.setAttribute('tabindex', active ? '0' : '-1');
        if (active && focusTab) {
          btn.focus();
        }
      });

      if (format !== 'wpcli') {
        adaptExistingSecretsToCurrentFormat();
      }
      render();
      postMetric('tab_change');
    }

    function triggerFailClosed() {
      if (failBox) {
        failBox.hidden = false;
      }
      if (appMain) {
        appMain.hidden = true;
      }
      wipeStateSecrets();
      notifyResize();
      if (typeof globalScope.requestAnimationFrame === 'function') {
        globalScope.requestAnimationFrame(notifyResize);
      }
    }

    if (!getCryptoApi()) {
      triggerFailClosed();
      return;
    }

    // Tabs WAI-ARIA + navegacao por teclado
    tabButtons.forEach(function (btn, index) {
      btn.addEventListener('click', function () {
        setActiveTab(btn.getAttribute('data-format'), false);
      });
      btn.addEventListener('keydown', function (ev) {
        var nextIndex = null;
        if (ev.key === 'ArrowRight') {
          nextIndex = (index + 1) % tabButtons.length;
        } else if (ev.key === 'ArrowLeft') {
          nextIndex = (index - 1 + tabButtons.length) % tabButtons.length;
        } else if (ev.key === 'Home') {
          nextIndex = 0;
        } else if (ev.key === 'End') {
          nextIndex = tabButtons.length - 1;
        }
        if (nextIndex !== null) {
          ev.preventDefault();
          setActiveTab(tabButtons[nextIndex].getAttribute('data-format'), true);
        }
      });
    });

    // Presets de comprimento
    lengthButtons.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var nextLen = parseInt(btn.getAttribute('data-length'), 10);
        if (nextLen === 64 || nextLen === 96 || nextLen === 128) {
          state.length = nextLen;
          regenerateAll();
          announce('Novas chaves de ' + nextLen + ' caracteres geradas.');
        }
      });
    });

    // Seletor de modo de caracteres
    if (modeSelect) {
      modeSelect.addEventListener('change', function () {
        var v = modeSelect.value;
        if (v === 'wp92' || v === 'yaml85' || v === 'alnum62') {
          state.mode = v;
          regenerateAll();
          announce('Novo conjunto gerado no alfabeto selecionado.');
        }
      });
    }

    // Constantes complementares (toggles e prefixo de cache)
    extraCheckboxes.forEach(function (cb) {
      cb.addEventListener('change', function () {
        var id = cb.getAttribute('data-extra-id');
        if (Object.prototype.hasOwnProperty.call(state.enabledExtras, id)) {
          state.enabledExtras[id] = cb.checked;
          render();
          postMetric('toggle_extra');
        }
      });
    });

    if (prefixInput) {
      prefixInput.addEventListener('input', function () {
        var cryptoApi = getCryptoApi();
        if (!cryptoApi) {
          return;
        }
        var alphabet = getActiveAlphabet();
        state.extras.WP_REDIS_PREFIX = generateExtraValue('redis_prefix', alphabet, cryptoApi);
        state.extras.WP_CACHE_KEY_SALT = generateExtraValue('cache_salt', alphabet, cryptoApi);
        render();
      });
    }

    // Botoes principais
    if (copyAllBtn) {
      copyAllBtn.addEventListener('click', function () {
        if (state.cleared) {
          return;
        }
        var entries = buildEntries(state.salts, state.extras, state.enabledExtras);
        var text = formatOutput(entries, state.format);
        copyText(text, 'Bloco completo copiado para a área de transferência.');
        postMetric('copy_all');
      });
    }

    if (regenAllBtn) {
      regenAllBtn.addEventListener('click', function () {
        regenerateAll();
        announce('Novas chaves geradas.');
        postMetric('regen_all');
      });
    }

    if (clearScreenBtn) {
      clearScreenBtn.addEventListener('click', function () {
        wipeStateSecrets();
        state.cleared = true;
        state.adaptInfo = '';
        render();
        announce('Chaves limpas da tela e da memória.');
        postMetric('clear_screen');
      });
    }

    if (clearClipBtn) {
      clearClipBtn.addEventListener('click', function () {
        // Espaco simples (' ') evita rejeicao silenciosa no Safari/macOS ao sobrescrever com string vazia
        copyText(' ', 'Área de transferência sobrescrita com espaço simples.');
        postMetric('clear_clipboard');
      });
    }

    // Botoes de copia na aba WP-CLI
    var wpcliCopyBtns = Array.prototype.slice.call(document.querySelectorAll('[data-copy-target]'));
    wpcliCopyBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var targetId = btn.getAttribute('data-copy-target');
        var el = targetId ? document.getElementById(targetId) : null;
        if (el) {
          copyText(el.textContent || '', 'Comando copiado.');
        }
      });
    });

    // Atalho R fora de inputs
    document.addEventListener('keydown', function (ev) {
      if (ev.ctrlKey || ev.metaKey || ev.altKey) {
        return;
      }
      if (ev.key !== 'r' && ev.key !== 'R') {
        return;
      }
      var tag = ev.target && ev.target.tagName ? ev.target.tagName.toLowerCase() : '';
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || (ev.target && ev.target.isContentEditable)) {
        return;
      }
      if (auditDialog && auditDialog.open) {
        return;
      }
      if (state.format === 'wpcli') {
        return;
      }
      ev.preventDefault();
      regenerateAll();
      announce('Novas chaves geradas (atalho R).');
      postMetric('regen_all');
    });

    // Dialog de auditoria
    if (auditBtn && auditDialog) {
      auditBtn.addEventListener('click', function () {
        if (typeof auditDialog.showModal === 'function') {
          auditDialog.showModal();
        } else {
          auditDialog.setAttribute('open', '');
        }
      });
    }
    if (auditCloseBtn && auditDialog) {
      auditCloseBtn.addEventListener('click', function () {
        if (typeof auditDialog.close === 'function') {
          auditDialog.close();
        } else {
          auditDialog.removeAttribute('open');
        }
      });
    }
    if (auditDialog) {
      auditDialog.addEventListener('click', function (ev) {
        if (ev.target === auditDialog && typeof auditDialog.close === 'function') {
          auditDialog.close();
        }
      });
    }

    // Sincronia de tema recebida exclusivamente de https://iconectado.com.br
    globalScope.addEventListener('message', function (ev) {
      if (ev.origin !== PARENT_ORIGIN || ev.source !== globalScope.parent) {
        return;
      }
      if (ev.data && ev.data.type === 'ic_salts_theme') {
        var theme = ev.data.theme === 'dark' ? 'dark' : 'light';
        document.documentElement.setAttribute('data-theme', theme);
      }
    });

    // Higiene de memoria ao sair e protecao contra bfcache
    globalScope.addEventListener('pagehide', function () {
      wipeStateSecrets();
      if (outputCode) {
        outputCode.textContent = '';
      }
      if (keysGrid) {
        keysGrid.replaceChildren();
      }
    });

    globalScope.addEventListener('pageshow', function (ev) {
      if (ev.persisted) {
        if (!getCryptoApi()) {
          triggerFailClosed();
          return;
        }
        regenerateAll();
        announce('Chaves renovadas após restauração da página.');
      }
    });

    var enclaveShell = document.querySelector('.enclave-shell');
    if (typeof ResizeObserver === 'function' && enclaveShell) {
      var ro = new ResizeObserver(function () {
        notifyResize();
      });
      ro.observe(enclaveShell);
    }
    if (keysDetails) {
      keysDetails.addEventListener('toggle', notifyResize);
    }
    if (extrasDetails) {
      extrasDetails.addEventListener('toggle', notifyResize);
    }

    // Inicializacao
    regenerateAll();
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initBrowserApp);
    } else {
      initBrowserApp();
    }
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      WP_SALT_KEYS: WP_SALT_KEYS,
      EXTRA_SPECS: EXTRA_SPECS,
      ALPHABET_WP_92: ALPHABET_WP_92,
      ALPHABET_ENV_88: ALPHABET_ENV_88,
      ALPHABET_YAML_85: ALPHABET_YAML_85,
      ALPHABET_ALNUM_62: ALPHABET_ALNUM_62,
      ALPHABETS: ALPHABETS,
      generateSecret: generateSecret,
      generateBase64Key256: generateBase64Key256,
      getEffectiveAlphabetKey: getEffectiveAlphabetKey,
      adaptSecretToAlphabet: adaptSecretToAlphabet,
      sanitizeCachePrefix: sanitizeCachePrefix,
      calculateEntropyBits: calculateEntropyBits,
      buildEntries: buildEntries,
      formatOutput: formatOutput
    };
  }
})(typeof window !== 'undefined' ? window : globalThis);
