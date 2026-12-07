/**
 * SecuraVault 3.0 — Rust Fortress Edition (KeePass-Killer Architecture)
 * Pure Client-Side Reactive UI + Native Rust Win32 OS Integration
 * Author: Kartavya Joshi
 */

(function () {
  'use strict';

  const state = {
    status: {
      initialized: false,
      locked: true,
      pending_mfa: false,
      mfa_enabled: false,
      keyfile_required: false,
      vault_path: 'vault.db',
      rust_edition: true,
      session_token: null,
      theme: 'obsidian'
    },
    items: [],
    trashedItems: [],
    activeCategory: 'all',
    searchQuery: '',
    sortBy: 'title',
    selectedItemId: null,
    editingItemId: null,
    setupKeyfileB64: '',
    loginKeyfileB64: '',
    totpInterval: null,
    clipboardTimer: null,
    lastCopiedText: null
  };

  const API_BASE = '';

  function setSessionToken(tok) {
    state.status.session_token = tok || null;
    try {
      if (tok) window.sessionStorage.setItem('sv_session_token', tok);
      else window.sessionStorage.removeItem('sv_session_token');
    } catch (e) {}
  }

  function getSessionToken() {
    if (state.status.session_token) return state.status.session_token;
    try {
      return window.sessionStorage.getItem('sv_session_token');
    } catch (e) {
      return null;
    }
  }

  function svgIcon(name, cls = '') {
    const c = cls ? `sv-icon ${cls}` : 'sv-icon';
    switch (name) {
      case 'check-circle':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>`;
      case 'x-circle':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>`;
      case 'info':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>`;
      case 'globe':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>`;
      case 'credit-card':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><rect width="20" height="14" x="2" y="5" rx="2"/><line x1="2" x2="22" y1="10" y2="10"/></svg>`;
      case 'file-text':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/></svg>`;
      case 'server':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>`;
      case 'id-card':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`;
      case 'key':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg>`;
      case 'trash':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/></svg>`;
      case 'search':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>`;
      case 'copy':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`;
      case 'star':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`;
      case 'star-filled':
        return `<svg class="${c} sv-icon-filled" viewBox="0 0 24 24" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`;
      case 'eye':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`;
      case 'eye-off':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>`;
      case 'x':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>`;
      case 'shuffle':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><polyline points="16 3 21 3 21 8"/><line x1="4" x2="21" y1="20" y2="3"/><polyline points="21 16 21 21 16 21"/><line x1="15" x2="21" y1="15" y2="21"/><line x1="4" x2="9" y1="4" y2="9"/></svg>`;
      case 'database':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg>`;
      case 'shield-check':
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>`;
      default:
        return `<svg class="${c}" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/></svg>`;
    }
  }

  // =========================================================================
  // 1. API CLIENT
  // =========================================================================
  async function apiCall(endpoint, method = 'GET', body = null) {
    const headers = { 'Content-Type': 'application/json' };
    const tok = getSessionToken();
    if (tok) {
      headers['X-Session-Token'] = tok;
    }

    const opts = { method, headers };
    if (body) {
      opts.body = JSON.stringify(body);
    }

    const res = await fetch(`${API_BASE}${endpoint}`, opts);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  // =========================================================================
  // 2. TOAST & AUDIO FEEDBACK
  // =========================================================================
  function showToast(message, type = 'info', duration = 3000) {
    const shelf = document.getElementById('toast-shelf');
    if (!shelf) return;

    const pill = document.createElement('div');
    pill.className = `toast-pill ${type}`;
    const iconName = type === 'success' ? 'check-circle' : type === 'error' ? 'x-circle' : 'info';
    const iconColor = type === 'success' ? 'var(--success)' : type === 'error' ? 'var(--danger)' : 'var(--accent-light)';
    pill.innerHTML = `<span style="color: ${iconColor}; display: inline-flex;">${svgIcon(iconName, 'sv-icon-sm')}</span><span>${escapeHtml(message)}</span>`;
    shelf.appendChild(pill);

    setTimeout(() => {
      pill.style.opacity = '0';
      pill.style.transform = 'translateY(10px)';
      pill.style.transition = 'all 0.2s ease';
      setTimeout(() => pill.remove(), 200);
    }, duration);
  }

  const audioCtx = (typeof AudioContext !== 'undefined' || typeof webkitAudioContext !== 'undefined')
    ? new (window.AudioContext || window.webkitAudioContext)()
    : null;

  function playTone(freq = 440, type = 'sine', duration = 0.08, gain = 0.04) {
    if (!audioCtx) return;
    try {
      if (audioCtx.state === 'suspended') audioCtx.resume();
      const osc = audioCtx.createOscillator();
      const g = audioCtx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
      g.gain.setValueAtTime(gain, audioCtx.currentTime);
      g.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + duration);
      osc.connect(g);
      g.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + duration);
    } catch (e) {}
  }

  // =========================================================================
  // 3. OS-LEVEL CLIPBOARD SCRUBBING & AUTO-TYPE
  // =========================================================================
  async function copyToClipboard(text, label = 'Secret') {
    if (!text) return;
    const timeout = parseInt(document.getElementById('setting-clipboard')?.value || '30', 10);

    // Prefer Rust Native Win32 Clipboard + Background OS Scrubber when unlocked
    if (state.status.rust_edition && !state.status.locked && state.status.native_os === 'windows') {
      try {
        await apiCall('/api/native/copy', 'POST', { text });
        playTone(660, 'sine', 0.06, 0.05);
        showToast(`${label} copied! OS scrubber active (${timeout}s)`, 'success');
        return;
      } catch (e) {
        // Fallback to Web Clipboard API below
      }
    }

    try {
      await navigator.clipboard.writeText(text);
      playTone(660, 'sine', 0.06, 0.05);
      showToast(`${label} copied! (Auto-clearing in ${timeout}s)`, 'success');
      state.lastCopiedText = text;
      if (state.clipboardTimer) clearTimeout(state.clipboardTimer);
      state.clipboardTimer = setTimeout(async () => {
        try {
          const current = await navigator.clipboard.readText();
          if (current === state.lastCopiedText) {
            await navigator.clipboard.writeText('');
            showToast('Clipboard cleared for security', 'info', 2500);
          }
        } catch (e) {}
      }, timeout * 1000);
    } catch (err) {
      showToast('Failed to copy to clipboard', 'error');
    }
  }

  async function triggerAutoType(itemId) {
    if (!itemId) return;
    try {
      showToast('Auto-Typing into previous window...', 'info', 1800);
      await apiCall('/api/native/autotype', 'POST', { item_id: itemId, press_enter: true });
      playTone(880, 'sine', 0.08, 0.05);
    } catch (err) {
      showToast(`Auto-Type error: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // 4. CLIENT-SIDE RFC 6238 TOTP & KEYFILE UTILITIES
  // =========================================================================
  function extractTotpSecret(input) {
    const trimmed = (input || '').trim();
    if (trimmed.toLowerCase().startsWith('otpauth://')) {
      const qIdx = trimmed.indexOf('?');
      if (qIdx !== -1) {
        const params = new URLSearchParams(trimmed.slice(qIdx + 1));
        const sec = params.get('secret');
        if (sec) return sec.trim().toUpperCase();
      }
    }
    return trimmed.toUpperCase().replace(/[^A-Z2-7]/g, '');
  }

  function base32ToBytes(b32) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const clean = extractTotpSecret(b32);
    let bits = '';
    for (let i = 0; i < clean.length; i++) {
      const val = alphabet.indexOf(clean.charAt(i));
      if (val !== -1) bits += val.toString(2).padStart(5, '0');
    }
    const bytes = new Uint8Array(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(bits.substr(i * 8, 8), 2);
    }
    return bytes;
  }

  async function generateTOTPCode(secretInput) {
    const clean = extractTotpSecret(secretInput);
    if (!clean || clean.length < 8) return null;
    try {
      const keyBytes = base32ToBytes(clean);
      if (keyBytes.length === 0) return null;

      const counter = Math.floor(Math.floor(Date.now() / 1000) / 30);
      const buffer = new ArrayBuffer(8);
      new DataView(buffer).setBigUint64(0, BigInt(counter));

      const cryptoKey = await window.crypto.subtle.importKey(
        'raw',
        keyBytes,
        { name: 'HMAC', hash: 'SHA-1' },
        false,
        ['sign']
      );
      const signature = await window.crypto.subtle.sign('HMAC', cryptoKey, buffer);
      const hmacBytes = new Uint8Array(signature);
      const offset = hmacBytes[hmacBytes.length - 1] & 0x0f;
      const codeInt =
        ((hmacBytes[offset] & 0x7f) << 24) |
        ((hmacBytes[offset + 1] & 0xff) << 16) |
        ((hmacBytes[offset + 2] & 0xff) << 8) |
        (hmacBytes[offset + 3] & 0xff);
      const raw = (codeInt % 1000000).toString().padStart(6, '0');
      return `${raw.slice(0, 3)} ${raw.slice(3)}`;
    } catch (e) {
      return null;
    }
  }

  function readFileAsBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const bytes = new Uint8Array(reader.result);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
          binary += String.fromCharCode(bytes[i]);
        }
        resolve(btoa(binary));
      };
      reader.onerror = () => reject(reader.error);
      reader.readAsArrayBuffer(file);
    });
  }

  function stringToBase64(str) {
    const bytes = new TextEncoder().encode(str);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function downloadTextFile(filename, content, mime = 'text/plain') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  // =========================================================================
  // 5. ENTROPY & GENERATOR
  // =========================================================================
  function calculateEntropy(pwd) {
    if (!pwd) return { entropy: 0, score: 0, rating: 'None', crack: '0s' };
    let pool = 0;
    if (/[a-z]/.test(pwd)) pool += 26;
    if (/[A-Z]/.test(pwd)) pool += 26;
    if (/[0-9]/.test(pwd)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pwd)) pool += 33;
    if (pool === 0) pool = 1;

    const entropy = Math.round(pwd.length * Math.log2(pool));
    let score = 0;
    let rating = 'Very Weak';
    let crack = 'Milliseconds';

    if (entropy >= 80) { score = 4; rating = 'Very Strong'; crack = 'Centuries'; }
    else if (entropy >= 60) { score = 3; rating = 'Strong'; crack = 'Years'; }
    else if (entropy >= 45) { score = 2; rating = 'Fair'; crack = 'Days'; }
    else if (entropy >= 28) { score = 1; rating = 'Weak'; crack = 'Minutes'; }

    return { entropy, score, rating, crack };
  }

  const WORDLIST = [
    'apex', 'aura', 'bold', 'brave', 'breeze', 'calm', 'cipher', 'cloud', 'comet', 'crest',
    'crystal', 'dawn', 'drift', 'echo', 'ember', 'falcon', 'flame', 'frost', 'galaxy', 'glacier',
    'glow', 'granite', 'haven', 'horizon', 'iron', 'jade', 'laser', 'matrix', 'mystic', 'nebula',
    'nexus', 'oasis', 'ocean', 'onyx', 'orbit', 'peak', 'prism', 'pulse', 'quartz', 'quest',
    'radar', 'raven', 'ripple', 'rover', 'ruby', 'shadow', 'shield', 'silver', 'solar', 'spark',
    'storm', 'summit', 'swift', 'tempo', 'thunder', 'titan', 'vortex', 'wave', 'zenith', 'zephyr'
  ];

  function csprngInt(maxExclusive) {
    const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    const buf = new Uint32Array(1);
    while (true) {
      window.crypto.getRandomValues(buf);
      if (buf[0] < limit) return buf[0] % maxExclusive;
    }
  }

  function generatePassphrase(words = 5, sep = '-') {
    const selected = [];
    for (let i = 0; i < words; i++) {
      const word = WORDLIST[csprngInt(WORDLIST.length)];
      selected.push(word.charAt(0).toUpperCase() + word.slice(1));
    }
    const num = csprngInt(90) + 10;
    return selected.join(sep) + sep + num;
  }

  function generatePassword(len = 20, upper = true, lower = true, nums = true, syms = true) {
    let chars = '';
    if (upper) chars += 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    if (lower) chars += 'abcdefghijkmnopqrstuvwxyz';
    if (nums) chars += '23456789';
    if (syms) chars += '!@#$%^&*()-_=+[]{}|;:,.<>?';
    if (!chars) chars = 'abcdefghijkmnopqrstuvwxyz23456789';

    let result = '';
    for (let i = 0; i < len; i++) {
      result += chars[csprngInt(chars.length)];
    }
    return result;
  }

  // =========================================================================
  // 6. AUTH & STATUS LIFECYCLE
  // =========================================================================
  function renderSecurityPanel(d) {
    const set = (id, t) => { const el = document.getElementById(id); if (el) el.textContent = t; };
    if (!d || !d.crypto_suite) return;
    set('sec-suite', 'Suite: ' + d.crypto_suite);
    if (d.kdf) set('sec-kdf', `KDF: ${d.kdf.algorithm} (${Math.round(d.kdf.memory_kib / 1024)} MiB, t=${d.kdf.iterations}, p=${d.kdf.parallelism})`);
    set('sec-pqc', d.pqc_enabled ? 'Post-quantum: ENABLED (' + (d.pqc_algorithm || 'ML-KEM-768 + X25519') + ')' : 'Post-quantum: not enabled (AES-256 + Argon2id active; add a Quantum Keyfile for hybrid KEM)');
    const compEl = document.getElementById('sec-compliance');
    if (compEl) {
      const badges = [
        'AES-256-GCM AEAD',
        'Argon2id RFC 9106',
        'NIST SP 800-88 Shred',
        'NIST SP 800-63B KDF',
        'RFC 6238 TOTP',
        'CSP + Loopback Guard'
      ];
      if (d.pqc_enabled) badges.unshift('FIPS 203 ML-KEM-768');
      if (d.screen_protection) badges.push('Win32 Capture Guard');
      compEl.innerHTML = badges.map(b => `<span class="compliance-badge">${svgIcon('shield-check', 'sv-icon-xs')}<span>${escapeHtml(b)}</span></span>`).join('');
    }
  }

  async function checkVaultStatus() {
    try {
      const data = await apiCall('/api/status');
      const prevTok = getSessionToken();
      state.status = data;
      if (data.session_token) {
        setSessionToken(data.session_token);
      } else if (!data.locked && prevTok) {
        state.status.session_token = prevTok;
      } else if (data.locked) {
        setSessionToken(null);
      }
      renderSecurityPanel(data);

      const vaultName = data.vault_path || 'vault.db';
      document.getElementById('auth-vault-name').textContent = vaultName;
      document.getElementById('sidebar-vault-name').textContent = vaultName;
      document.getElementById('setup-vault-label').textContent = vaultName;

      if (data.theme) {
        document.documentElement.setAttribute('data-theme', data.theme);
        const sel = document.getElementById('setting-theme');
        if (sel) sel.value = data.theme;
      }
      const spEl = document.getElementById('setting-screen-protection');
      if (spEl && data.screen_protection !== undefined) {
        spEl.checked = Boolean(data.screen_protection);
      }
      if (data.auto_lock_minutes) {
        const al = document.getElementById('setting-autolock');
        if (al) al.value = String(data.auto_lock_minutes);
      }
      if (data.clipboard_timeout_secs) {
        const cl = document.getElementById('setting-clipboard');
        if (cl) cl.value = String(data.clipboard_timeout_secs);
      }

      if (!data.initialized) {
        showSetupScreen();
      } else if (data.locked) {
        showLoginScreen(data.rate_limit?.locked, data.rate_limit?.remaining_seconds);
      } else {
        showVaultApp();
      }
    } catch (err) {
      console.error('[STATUS] Check failed:', err);
    }
  }

  function showSetupScreen() {
    state.setupKeyfileB64 = '';
    document.getElementById('auth-overlay').classList.remove('hidden');
    document.getElementById('auth-box-setup').classList.remove('hidden');
    document.getElementById('auth-box-login').classList.add('hidden');
    document.getElementById('auth-box-recovery').classList.add('hidden');
  }

  function showLoginScreen(isRateLocked = false, remainingSecs = 0) {
    document.getElementById('auth-overlay').classList.remove('hidden');
    document.getElementById('auth-box-login').classList.remove('hidden');
    document.getElementById('auth-box-setup').classList.add('hidden');
    document.getElementById('auth-box-recovery').classList.add('hidden');

    const lockout = document.getElementById('lockout-banner');
    if (isRateLocked && remainingSecs > 0) {
      lockout.classList.remove('hidden');
      document.getElementById('lockout-seconds').textContent = remainingSecs;
    } else {
      lockout.classList.add('hidden');
    }

    const kfGroup = document.getElementById('login-keyfile-group');
    kfGroup.classList.toggle('hidden', !state.status.keyfile_required);

    if (state.status.pending_mfa) {
      document.getElementById('login-mfa-group').classList.remove('hidden');
      document.getElementById('login-totp').focus();
    } else {
      document.getElementById('login-mfa-group').classList.add('hidden');
      document.getElementById('login-pwd').focus();
    }
  }

  async function showVaultApp() {
    document.getElementById('auth-overlay').classList.add('hidden');
    playTone(523, 'sine', 0.1, 0.05);
    await loadVaultItems();
    startTOTPTimer();
  }

  // =========================================================================
  // 7. ITEMS RETRIEVAL & RENDERING
  // =========================================================================
  async function loadVaultItems() {
    try {
      const res = await apiCall('/api/items?include_trashed=true');
      const all = res.items || [];
      state.items = all.filter(i => !i.is_trashed);
      state.trashedItems = all.filter(i => i.is_trashed);

      renderItemList();
      updateCategoryCounts();
      updateWatchtowerBadge();
    } catch (err) {
      if (err.message.includes('401') || err.message.includes('locked')) {
        checkVaultStatus();
      }
    }
  }

  function updateCategoryCounts() {
    const counts = { all: state.items.length, fav: 0, login: 0, card: 0, note: 0, server: 0, identity: 0 };
    for (const item of state.items) {
      if (item.is_favorite) counts.fav++;
      if (counts[item.item_type] !== undefined) counts[item.item_type]++;
    }
    document.getElementById('count-all').textContent = counts.all;
    document.getElementById('count-fav').textContent = counts.fav;
    document.getElementById('count-trash').textContent = state.trashedItems.length;
    document.getElementById('count-login').textContent = counts.login;
    document.getElementById('count-card').textContent = counts.card;
    document.getElementById('count-note').textContent = counts.note;
    document.getElementById('count-server').textContent = counts.server;
    document.getElementById('count-identity').textContent = counts.identity;
  }

  function getCategoryIcon(type, cls = 'sv-icon') {
    switch (type) {
      case 'login': return svgIcon('globe', cls);
      case 'card': return svgIcon('credit-card', cls);
      case 'note': return svgIcon('file-text', cls);
      case 'server': return svgIcon('server', cls);
      case 'identity': return svgIcon('id-card', cls);
      default: return svgIcon('key', cls);
    }
  }

  function renderItemList() {
    const container = document.getElementById('item-list-container');
    if (!container) return;

    const isTrashView = state.activeCategory === 'trash';
    const emptyTrashBtn = document.getElementById('btn-empty-trash');
    if (emptyTrashBtn) {
      emptyTrashBtn.classList.toggle('hidden', !isTrashView || state.trashedItems.length === 0);
    }

    let sourceList = isTrashView ? state.trashedItems : state.items;
    let filtered = sourceList.filter(item => {
      if (isTrashView || state.activeCategory === 'all') return true;
      if (state.activeCategory === 'favorites') return item.is_favorite;
      return item.item_type === state.activeCategory;
    });

    if (state.searchQuery) {
      const q = state.searchQuery.toLowerCase();
      filtered = filtered.filter(item => {
        const titleMatch = item.title?.toLowerCase().includes(q);
        const userMatch = item.data?.username?.toLowerCase().includes(q);
        const urlMatch = item.data?.url?.toLowerCase().includes(q);
        const catMatch = item.category?.toLowerCase().includes(q);
        const tagMatch = item.tags?.toLowerCase().includes(q);
        return titleMatch || userMatch || urlMatch || catMatch || tagMatch;
      });
    }

    filtered.sort((a, b) => {
      if (state.sortBy === 'recent') return (b.updated_at || 0) - (a.updated_at || 0);
      if (state.sortBy === 'category') return a.item_type.localeCompare(b.item_type);
      return a.title.localeCompare(b.title);
    });

    document.getElementById('current-category-count').textContent = `(${filtered.length})`;

    if (filtered.length === 0) {
      container.innerHTML = `
        <div class="empty-list-view">
          <div class="empty-list-icon">${svgIcon(isTrashView ? 'trash' : 'search', 'sv-icon-xl')}</div>
          <div style="font-weight: 600; font-size: 13px;">${isTrashView ? 'Recycle Bin is empty' : 'No items found'}</div>
          <div style="font-size: 11.5px; margin-top: 4px;">${isTrashView ? 'Deleted entries stay safely here until purged' : 'Click "+ New Item" or import from KeePass'}</div>
        </div>
      `;
      if (!state.selectedItemId) showEmptyInspector();
      return;
    }

    container.innerHTML = '';
    filtered.forEach(item => {
      const card = document.createElement('div');
      card.className = `vault-item-card ${item.id === state.selectedItemId ? 'active' : ''}`;
      card.setAttribute('data-id', item.id);

      const icon = getCategoryIcon(item.item_type);
      const subtitle = item.data?.username || item.data?.cardholder || item.data?.host || item.category || 'General';

      card.innerHTML = `
        <div class="item-card-left">
          <div class="item-avatar">${icon}</div>
          <div class="item-card-text">
            <div class="item-card-title">${escapeHtml(item.title)}</div>
            <div class="item-card-subtitle">${escapeHtml(subtitle)}</div>
          </div>
        </div>
        <div class="item-card-right">
          ${!item.is_trashed && item.data?.password ? `<button class="item-quick-copy" title="Quick Copy Password" aria-label="Quick Copy Password" data-id="${item.id}">${svgIcon('copy', 'sv-icon-sm')}</button>` : ''}
          ${!item.is_trashed ? `<button class="item-btn-star ${item.is_favorite ? 'favorited' : ''}" aria-label="Toggle Favorite" data-id="${item.id}">${svgIcon(item.is_favorite ? 'star-filled' : 'star', 'sv-icon-sm')}</button>` : ''}
        </div>
      `;

      card.addEventListener('click', (e) => {
        if (e.target.closest('.item-btn-star')) {
          toggleFavoriteItem(item.id);
          return;
        }
        if (e.target.closest('.item-quick-copy')) {
          e.stopPropagation();
          quickCopyItemPassword(item.id);
          return;
        }
        selectItem(item.id);
      });

      container.appendChild(card);
    });
  }

  function findItemById(id) {
    return state.items.find(i => i.id === id) || state.trashedItems.find(i => i.id === id);
  }

  function showEmptyInspector() {
    document.getElementById('inspector-empty-state').classList.remove('hidden');
    document.getElementById('inspector-details').classList.add('hidden');
    state.selectedItemId = null;
  }

  function selectItem(id) {
    state.selectedItemId = id;
    const item = findItemById(id);
    if (!item) {
      showEmptyInspector();
      return;
    }

    document.querySelectorAll('.vault-item-card').forEach(el => {
      el.classList.toggle('active', parseInt(el.getAttribute('data-id'), 10) === id);
    });

    document.getElementById('inspector-empty-state').classList.add('hidden');
    document.getElementById('inspector-details').classList.remove('hidden');

    document.getElementById('item-detail-avatar').innerHTML = getCategoryIcon(item.item_type, 'sv-icon-lg');
    document.getElementById('item-detail-title').textContent = item.title;
    document.getElementById('item-detail-cat-badge').textContent = item.item_type.toUpperCase();
    document.getElementById('item-detail-category-tag').textContent = item.category || 'General';
    document.getElementById('item-detail-date').textContent = `Updated ${timeAgo(item.updated_at)}`;

    // Expiration Badge
    const expBadge = document.getElementById('item-detail-expiry-badge');
    if (item.expires_at && item.expires_at > 0) {
      const now = Math.floor(Date.now() / 1000);
      expBadge.classList.remove('hidden');
      if (item.expires_at <= now) {
        expBadge.textContent = 'EXPIRED';
        expBadge.style.color = 'var(--danger)';
      } else {
        const days = Math.ceil((item.expires_at - now) / 86400);
        expBadge.textContent = `Expires in ${days}d`;
        expBadge.style.color = days <= 14 ? 'var(--warning)' : 'var(--text-muted)';
      }
    } else {
      expBadge.classList.add('hidden');
    }

    // Action Bar Controls
    const autoTypeBtn = document.getElementById('btn-autotype-item');
    const restoreBtn = document.getElementById('btn-restore-item');
    const editBtn = document.getElementById('btn-edit-current-item');
    const starBtn = document.getElementById('btn-toggle-favorite');
    const delBtn = document.getElementById('btn-delete-current-item');

    const data = item.data || {};
    const isTrashed = Boolean(item.is_trashed);
    const hasAutoTypeCreds = !isTrashed && (data.username || data.password) && state.status.native_os === 'windows';
    autoTypeBtn.classList.toggle('hidden', !hasAutoTypeCreds);
    restoreBtn.classList.toggle('hidden', !isTrashed);
    editBtn.classList.toggle('hidden', isTrashed);
    starBtn.classList.toggle('hidden', isTrashed);
    delBtn.title = isTrashed ? 'Delete Permanently Forever' : 'Move to Recycle Bin';

    starBtn.innerHTML = svgIcon(item.is_favorite ? 'star-filled' : 'star');
    starBtn.style.color = item.is_favorite ? '#eab308' : 'var(--text-muted)';

    // Username
    const userGroup = document.getElementById('group-username');
    if (data.username) {
      userGroup.classList.remove('hidden');
      document.getElementById('val-username').textContent = data.username;
    } else {
      userGroup.classList.add('hidden');
    }

    // Password
    const pwdGroup = document.getElementById('group-password');
    const pwdVal = document.getElementById('val-password');
    if (data.password) {
      pwdGroup.classList.remove('hidden');
      pwdVal.textContent = '••••••••••••••••';
      pwdVal.setAttribute('data-plain', data.password);
      pwdVal.setAttribute('data-masked', '1');

      const ent = calculateEntropy(data.password);
      const strPill = document.getElementById('val-pwd-strength');
      strPill.textContent = `${ent.rating} (${ent.entropy} bits)`;
      strPill.className = `strength-pill ${ent.score >= 3 ? 'strong' : ent.score >= 2 ? 'medium' : 'weak'}`;
      document.getElementById('val-pwd-crack').textContent = `Crack time: ${ent.crack}`;
    } else {
      pwdGroup.classList.add('hidden');
    }

    // 2FA TOTP
    const totpGroup = document.getElementById('group-totp');
    if (data.totp_secret && extractTotpSecret(data.totp_secret).length >= 8) {
      totpGroup.classList.remove('hidden');
      updateInspectorTOTP(data.totp_secret);
    } else {
      totpGroup.classList.add('hidden');
    }

    // URL
    const urlGroup = document.getElementById('group-url');
    if (data.url) {
      urlGroup.classList.remove('hidden');
      document.getElementById('val-url').textContent = data.url;
      const rawUrl = String(data.url).trim();
      const safeHref = /^https?:\/\//i.test(rawUrl)
        ? rawUrl
        : (/^[a-z][a-z0-9+.-]*:/i.test(rawUrl) ? '#' : `https://${rawUrl}`);
      document.getElementById('link-launch-url').href = safeHref;
    } else {
      urlGroup.classList.add('hidden');
    }

    // Notes
    const notesGroup = document.getElementById('group-notes');
    if (data.notes || item.item_type === 'note') {
      notesGroup.classList.remove('hidden');
      document.getElementById('val-notes').textContent = data.notes || data.content || 'No notes attached.';
    } else {
      notesGroup.classList.add('hidden');
    }

    renderDynamicCategoryFields(item);
    renderCustomFieldsInspector(data.custom_fields || []);
    renderPasswordHistoryInspector(item.history || []);
  }

  function renderDynamicCategoryFields(item) {
    const container = document.getElementById('card-dynamic-fields');
    const data = item.data || {};
    const fields = [];

    if (item.item_type === 'card') {
      if (data.cardholder) fields.push({ label: 'Cardholder Name', val: data.cardholder });
      if (data.card_number) fields.push({ label: 'Card Number', val: data.card_number, isSecret: true });
      if (data.expiry) fields.push({ label: 'Expires', val: data.expiry });
      if (data.cvv) fields.push({ label: 'CVV / Security Code', val: data.cvv, isSecret: true });
    } else if (item.item_type === 'server') {
      if (data.host) fields.push({ label: 'Server Host / IP', val: data.host });
      if (data.port) fields.push({ label: 'Port', val: data.port });
      if (data.ssh_key) fields.push({ label: 'SSH Private Key', val: data.ssh_key, isSecret: true });
    } else if (item.item_type === 'identity') {
      if (data.fullname) fields.push({ label: 'Full Legal Name', val: data.fullname });
      if (data.email) fields.push({ label: 'Primary Email', val: data.email });
      if (data.phone) fields.push({ label: 'Phone Number', val: data.phone });
      if (data.id_number) fields.push({ label: 'Passport / ID', val: data.id_number, isSecret: true });
    }

    if (fields.length === 0) {
      container.classList.add('hidden');
      return;
    }

    container.classList.remove('hidden');
    container.innerHTML = renderFieldRowsHtml(fields);
    wireFieldRowActions(container);
  }

  function renderCustomFieldsInspector(customFields) {
    const container = document.getElementById('card-custom-fields');
    if (!Array.isArray(customFields) || customFields.length === 0) {
      container.classList.add('hidden');
      return;
    }
    container.classList.remove('hidden');
    const mapped = customFields.map(cf => ({
      label: cf.label || 'Custom Field',
      val: cf.value || '',
      isSecret: !!cf.protected
    }));
    container.innerHTML = `<div class="field-label">Custom Fields</div>` + renderFieldRowsHtml(mapped);
    wireFieldRowActions(container);
  }

  function renderFieldRowsHtml(fields) {
    return fields.map(f => `
      <div class="field-group">
        <div class="field-label">${escapeHtml(f.label)}</div>
        <div class="field-value-row">
          <span class="field-value-text" ${f.isSecret ? 'data-masked="1" data-plain="' + escapeHtml(f.val) + '"' : ''}>
            ${f.isSecret ? '••••••••••••••••' : escapeHtml(f.val)}
          </span>
          <div class="field-actions">
            ${f.isSecret ? `<button class="btn-field-action btn-dyn-reveal" title="Show / Hide" aria-label="Toggle secret visibility">${svgIcon('eye', 'sv-icon-sm')}</button>` : ''}
            <button class="btn-field-action btn-dyn-copy" data-val="${escapeHtml(f.val)}" title="Copy" aria-label="Copy field value">${svgIcon('copy', 'sv-icon-sm')}</button>
          </div>
        </div>
      </div>
    `).join('');
  }

  function wireFieldRowActions(container) {
    container.querySelectorAll('.btn-dyn-copy').forEach(btn => {
      btn.addEventListener('click', () => copyToClipboard(btn.getAttribute('data-val'), 'Field'));
    });
    container.querySelectorAll('.btn-dyn-reveal').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const b = e.currentTarget;
        const span = b.closest('.field-value-row').querySelector('.field-value-text');
        if (span.getAttribute('data-masked') === '1') {
          span.textContent = span.getAttribute('data-plain');
          span.setAttribute('data-masked', '0');
          b.innerHTML = svgIcon('eye-off', 'sv-icon-sm');
        } else {
          span.textContent = '••••••••••••••••';
          span.setAttribute('data-masked', '1');
          b.innerHTML = svgIcon('eye', 'sv-icon-sm');
        }
      });
    });
  }

  function renderPasswordHistoryInspector(history) {
    const card = document.getElementById('card-password-history');
    const list = document.getElementById('val-history-list');
    if (!Array.isArray(history) || history.length === 0) {
      card.classList.add('hidden');
      return;
    }
    card.classList.remove('hidden');
    list.innerHTML = history.map((h) => `
      <div class="history-row">
        <div>
          <div style="font-family: var(--font-mono); color: var(--text-main);" class="hist-pwd" data-masked="1" data-plain="${escapeHtml(h.password)}">••••••••••••</div>
          <div style="font-size: 11px; color: var(--text-faint);">Saved ${timeAgo(h.saved_at)}</div>
        </div>
        <div style="display: flex; gap: 6px;">
          <button class="btn-field-action btn-hist-reveal" title="Show Old Password" aria-label="Toggle old password visibility">${svgIcon('eye', 'sv-icon-sm')}</button>
          <button class="btn-field-action btn-hist-copy" data-val="${escapeHtml(h.password)}" title="Copy Old Password" aria-label="Copy old password">${svgIcon('copy', 'sv-icon-sm')}</button>
        </div>
      </div>
    `).join('');

    list.querySelectorAll('.btn-hist-reveal').forEach(btn => {
      btn.addEventListener('click', (e) => {
        const b = e.currentTarget;
        const span = b.closest('.history-row').querySelector('.hist-pwd');
        if (span.getAttribute('data-masked') === '1') {
          span.textContent = span.getAttribute('data-plain');
          span.setAttribute('data-masked', '0');
          b.innerHTML = svgIcon('eye-off', 'sv-icon-sm');
        } else {
          span.textContent = '••••••••••••';
          span.setAttribute('data-masked', '1');
          b.innerHTML = svgIcon('eye', 'sv-icon-sm');
        }
      });
    });
    list.querySelectorAll('.btn-hist-copy').forEach(btn => {
      btn.addEventListener('click', () => copyToClipboard(btn.getAttribute('data-val'), 'Old Password'));
    });
  }

  async function updateInspectorTOTP(secret) {
    const code = await generateTOTPCode(secret);
    document.getElementById('val-totp-code').textContent = code || 'INVALID KEY';
  }

  function startTOTPTimer() {
    if (state.totpInterval) clearInterval(state.totpInterval);
    state.totpInterval = setInterval(() => {
      const epoch = Math.floor(Date.now() / 1000);
      const remaining = 30 - (epoch % 30);
      const offset = 100 - (remaining / 30) * 100;
      const ring = document.getElementById('totp-ring-svg');
      if (ring) {
        ring.setAttribute('stroke-dashoffset', offset.toFixed(1));
        ring.style.stroke = remaining <= 5 ? 'var(--danger)' : 'var(--accent)';
      }
      if (remaining === 30 || remaining === 1) {
        const item = findItemById(state.selectedItemId);
        if (item?.data?.totp_secret) updateInspectorTOTP(item.data.totp_secret);
      }
    }, 1000);
  }

  async function toggleFavoriteItem(id) {
    try {
      const res = await apiCall(`/api/items/${id}/favorite`, 'POST');
      const it = findItemById(id);
      if (it) it.is_favorite = res.is_favorite;
      renderItemList();
      updateCategoryCounts();
      if (state.selectedItemId === id) selectItem(id);
      playTone(res.is_favorite ? 784 : 440, 'sine', 0.08, 0.04);
    } catch (e) {
      showToast('Failed to update favorite', 'error');
    }
  }

  function quickCopyItemPassword(id) {
    const it = findItemById(id);
    if (it?.data?.password) copyToClipboard(it.data.password, 'Password');
  }

  // =========================================================================
  // 8. ITEM EDITOR (WITH CUSTOM FIELDS & EXPIRATION)
  // =========================================================================
  function openItemEditor(item = null) {
    state.editingItemId = item ? item.id : null;
    const modal = document.getElementById('modal-item-editor');
    document.getElementById('modal-editor-action').textContent = item ? 'Edit Item' : 'New Item';

    const type = item
      ? item.item_type
      : (state.activeCategory !== 'all' && state.activeCategory !== 'favorites' && state.activeCategory !== 'trash'
          ? state.activeCategory
          : 'login');

    document.querySelectorAll('#editor-type-pills .tab-pill').forEach(pill => {
      pill.classList.toggle('active', pill.getAttribute('data-type') === type);
    });

    document.getElementById('edit-title').value = item ? item.title : '';
    document.getElementById('edit-folder').value = item ? (item.category || '') : '';
    document.getElementById('edit-tags').value = item ? (item.tags || '') : '';
    document.getElementById('edit-notes').value = item?.data?.notes || '';

    const expInput = document.getElementById('edit-expiry');
    if (item?.expires_at) {
      const d = new Date(item.expires_at * 1000);
      expInput.value = d.toISOString().slice(0, 10);
    } else {
      expInput.value = '';
    }

    renderEditorFields(type, item?.data || {});
    renderEditorCustomFields(item?.data?.custom_fields || []);
    modal.classList.add('open');
    document.getElementById('edit-title').focus();
  }

  function renderEditorCustomFields(fields) {
    const list = document.getElementById('editor-custom-fields-list');
    list.innerHTML = '';
    (fields || []).forEach(cf => addCustomFieldRow(cf.label, cf.value, cf.protected));
  }

  function addCustomFieldRow(label = '', value = '', isProtected = true) {
    const list = document.getElementById('editor-custom-fields-list');
    const row = document.createElement('div');
    row.className = 'custom-field-editor-row';
    row.innerHTML = `
      <input type="text" class="form-input-clean cf-label" placeholder="Field Name (e.g. PIN)" value="${escapeHtml(label)}">
      <input type="text" class="form-input-clean cf-value" placeholder="Value" value="${escapeHtml(value)}">
      <label style="font-size: 11px; display: flex; align-items: center; gap: 4px; color: var(--text-muted); cursor: pointer;">
        <input type="checkbox" class="cf-prot" ${isProtected ? 'checked' : ''} style="accent-color: var(--accent);"> Hide
      </label>
      <button type="button" class="btn-icon-action danger cf-del" title="Remove Field" aria-label="Remove Field" style="width: 30px; height: 30px;">${svgIcon('x', 'sv-icon-xs')}</button>
    `;
    row.querySelector('.cf-del').addEventListener('click', () => row.remove());
    list.appendChild(row);
  }

  function renderEditorFields(type, data = {}) {
    const container = document.getElementById('editor-dynamic-form');
    if (!container) return;

    if (type === 'login') {
      container.innerHTML = `
        <div class="field-group">
          <label class="field-label">Username / Email</label>
          <input type="text" id="form-user" class="form-input-clean" value="${escapeHtml(data.username || '')}" placeholder="e.g. user@example.com">
        </div>
        <div class="field-group">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <label class="field-label">Password</label>
            <button type="button" id="btn-editor-gen-pwd" style="background: transparent; border: none; color: var(--accent-light); font-size: 11px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 4px;">${svgIcon('shuffle', 'sv-icon-xs')}<span>Generate Strong</span></button>
          </div>
          <div class="input-field-wrapper">
            <input type="password" id="form-pwd" class="form-input-clean" value="${escapeHtml(data.password || '')}" placeholder="Password...">
            <button type="button" class="auth-input-btn" id="btn-toggle-edit-pwd" aria-label="Toggle password visibility">${svgIcon('eye', 'sv-icon-sm')}</button>
          </div>
        </div>
        <div class="field-group">
          <label class="field-label">Website URL</label>
          <input type="text" id="form-url" class="form-input-clean" value="${escapeHtml(data.url || '')}" placeholder="https://...">
        </div>
        <div class="field-group">
          <label class="field-label">2FA Secret Key (Base32 or otpauth:// URI)</label>
          <input type="text" id="form-totp" class="form-input-clean" value="${escapeHtml(data.totp_secret || '')}" placeholder="e.g. JBSWY3DPEHPK3PXP or otpauth://..." style="font-family: var(--font-mono);">
        </div>
      `;
      document.getElementById('btn-editor-gen-pwd')?.addEventListener('click', () => {
        const inp = document.getElementById('form-pwd');
        inp.value = generatePassword(22);
        inp.type = 'text';
        const eyeBtn = document.getElementById('btn-toggle-edit-pwd');
        if (eyeBtn) eyeBtn.innerHTML = svgIcon('eye-off', 'sv-icon-sm');
        showToast('Generated strong 22-character password!', 'info');
      });
      document.getElementById('btn-toggle-edit-pwd')?.addEventListener('click', (e) => {
        const inp = document.getElementById('form-pwd');
        const show = inp.type === 'password';
        inp.type = show ? 'text' : 'password';
        e.currentTarget.innerHTML = svgIcon(show ? 'eye-off' : 'eye', 'sv-icon-sm');
      });
    } else if (type === 'card') {
      container.innerHTML = `
        <div class="field-group">
          <label class="field-label">Cardholder Name</label>
          <input type="text" id="form-cardholder" class="form-input-clean" value="${escapeHtml(data.cardholder || '')}" placeholder="Name on card">
        </div>
        <div class="field-group">
          <label class="field-label">Card Number</label>
          <input type="text" id="form-cardnum" class="form-input-clean" value="${escapeHtml(data.card_number || '')}" placeholder="16-digit card number" maxlength="19">
        </div>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px;">
          <div class="field-group">
            <label class="field-label">Expiry (MM/YY)</label>
            <input type="text" id="form-expiry" class="form-input-clean" value="${escapeHtml(data.expiry || '')}" placeholder="MM/YY" maxlength="5">
          </div>
          <div class="field-group">
            <label class="field-label">Security Code (CVV)</label>
            <input type="password" id="form-cvv" class="form-input-clean" value="${escapeHtml(data.cvv || '')}" placeholder="CVV" maxlength="4">
          </div>
        </div>
      `;
    } else if (type === 'note') {
      container.innerHTML = `
        <div class="field-group">
          <label class="field-label">Secure Note Content</label>
          <textarea id="form-note-body" class="form-input-clean" style="min-height: 140px;" placeholder="Sensitive notes, seed phrases, or keys...">${escapeHtml(data.notes || data.content || '')}</textarea>
        </div>
      `;
    } else if (type === 'server') {
      container.innerHTML = `
        <div style="display: grid; grid-template-columns: 2fr 1fr; gap: 12px;">
          <div class="field-group">
            <label class="field-label">Hostname / IP Address</label>
            <input type="text" id="form-host" class="form-input-clean" value="${escapeHtml(data.host || '')}" placeholder="192.168.1.1">
          </div>
          <div class="field-group">
            <label class="field-label">Port</label>
            <input type="text" id="form-port" class="form-input-clean" value="${escapeHtml(data.port || '22')}" placeholder="22">
          </div>
        </div>
        <div class="field-group">
          <label class="field-label">Username</label>
          <input type="text" id="form-server-user" class="form-input-clean" value="${escapeHtml(data.username || 'root')}" placeholder="root">
        </div>
        <div class="field-group">
          <label class="field-label">SSH Private Key / Root Password</label>
          <textarea id="form-server-pwd" class="form-input-clean" placeholder="SSH key or password...">${escapeHtml(data.password || data.ssh_key || '')}</textarea>
        </div>
      `;
    } else if (type === 'identity') {
      container.innerHTML = `
        <div class="field-group">
          <label class="field-label">Full Legal Name</label>
          <input type="text" id="form-fullname" class="form-input-clean" value="${escapeHtml(data.fullname || '')}" placeholder="John Doe">
        </div>
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px;">
          <div class="field-group">
            <label class="field-label">Email</label>
            <input type="email" id="form-id-email" class="form-input-clean" value="${escapeHtml(data.email || '')}" placeholder="john@example.com">
          </div>
          <div class="field-group">
            <label class="field-label">Phone</label>
            <input type="tel" id="form-id-phone" class="form-input-clean" value="${escapeHtml(data.phone || '')}" placeholder="+1 ...">
          </div>
        </div>
        <div class="field-group">
          <label class="field-label">Passport / National ID</label>
          <input type="text" id="form-id-number" class="form-input-clean" value="${escapeHtml(data.id_number || '')}" placeholder="ID / Passport">
        </div>
      `;
    }
  }

  async function saveItemFromEditor() {
    const title = document.getElementById('edit-title').value.trim();
    if (!title) {
      showToast('Please provide a title for the item', 'error');
      document.getElementById('edit-title').focus();
      return;
    }

    const activePill = document.querySelector('#editor-type-pills .tab-pill.active');
    const itemType = activePill ? activePill.getAttribute('data-type') : 'login';
    const folder = document.getElementById('edit-folder').value.trim();
    const tags = document.getElementById('edit-tags').value.trim();
    const notes = document.getElementById('edit-notes').value.trim();

    const expDateStr = document.getElementById('edit-expiry').value;
    const expiresAt = expDateStr ? Math.floor(new Date(expDateStr + 'T23:59:59Z').getTime() / 1000) : null;

    const customFields = [];
    document.querySelectorAll('#editor-custom-fields-list .custom-field-editor-row').forEach(row => {
      const label = row.querySelector('.cf-label').value.trim();
      const value = row.querySelector('.cf-value').value;
      const prot = row.querySelector('.cf-prot').checked;
      if (label || value) customFields.push({ label: label || 'Field', value, protected: prot });
    });

    const data = { notes, custom_fields: customFields };

    if (itemType === 'login') {
      data.username = document.getElementById('form-user')?.value.trim() || '';
      data.password = document.getElementById('form-pwd')?.value || '';
      data.url = document.getElementById('form-url')?.value.trim() || '';
      data.totp_secret = extractTotpSecret(document.getElementById('form-totp')?.value || '');
    } else if (itemType === 'card') {
      data.cardholder = document.getElementById('form-cardholder')?.value.trim() || '';
      data.card_number = document.getElementById('form-cardnum')?.value.trim() || '';
      data.expiry = document.getElementById('form-expiry')?.value.trim() || '';
      data.cvv = document.getElementById('form-cvv')?.value.trim() || '';
    } else if (itemType === 'note') {
      data.notes = document.getElementById('form-note-body')?.value || '';
    } else if (itemType === 'server') {
      data.host = document.getElementById('form-host')?.value.trim() || '';
      data.port = document.getElementById('form-port')?.value.trim() || '22';
      data.username = document.getElementById('form-server-user')?.value.trim() || 'root';
      data.password = document.getElementById('form-server-pwd')?.value || '';
    } else if (itemType === 'identity') {
      data.fullname = document.getElementById('form-fullname')?.value.trim() || '';
      data.email = document.getElementById('form-id-email')?.value.trim() || '';
      data.phone = document.getElementById('form-id-phone')?.value.trim() || '';
      data.id_number = document.getElementById('form-id-number')?.value.trim() || '';
    }

    try {
      if (state.editingItemId) {
        await apiCall(`/api/items/${state.editingItemId}`, 'POST', {
          title,
          data,
          category: folder,
          tags,
          expires_at: expiresAt
        });
        showToast('Item updated (previous password archived in history)', 'success');
      } else {
        const res = await apiCall('/api/items', 'POST', {
          item_type: itemType,
          title,
          data,
          category: folder,
          tags,
          is_favorite: false,
          expires_at: expiresAt
        });
        state.selectedItemId = res.id;
        showToast('New item encrypted & stored!', 'success');
      }

      document.getElementById('modal-item-editor').classList.remove('open');
      await loadVaultItems();
      if (state.selectedItemId) selectItem(state.selectedItemId);
    } catch (err) {
      showToast(`Error saving item: ${err.message}`, 'error');
    }
  }

  async function deleteCurrentItem() {
    if (!state.selectedItemId) return;
    const it = findItemById(state.selectedItemId);
    if (!it) return;

    const isPerm = !!it.is_trashed;
    if (isPerm && !confirm(`Permanently shred "${it.title}" forever? This cannot be undone.`)) {
      return;
    }

    try {
      await apiCall(`/api/items/${state.selectedItemId}/delete`, 'POST', { permanent: isPerm });
      showToast(isPerm ? `"${it.title}" permanently purged` : `"${it.title}" moved to Recycle Bin`, 'info');
      state.selectedItemId = null;
      await loadVaultItems();
      showEmptyInspector();
    } catch (e) {
      showToast('Failed to delete item', 'error');
    }
  }

  async function restoreCurrentItem() {
    if (!state.selectedItemId) return;
    try {
      await apiCall(`/api/items/${state.selectedItemId}/restore`, 'POST');
      showToast('Item restored from Recycle Bin!', 'success');
      state.selectedItemId = null;
      await loadVaultItems();
      showEmptyInspector();
    } catch (e) {
      showToast('Failed to restore item', 'error');
    }
  }

  // =========================================================================
  // 9. WATCHTOWER, AUDIT LOGS, IMPORT/EXPORT & MULTI-VAULT
  // =========================================================================
  async function updateWatchtowerBadge() {
    try {
      const audit = await apiCall('/api/health');
      const badge = document.getElementById('badge-health');
      if (badge && audit.health_score !== undefined) {
        badge.textContent = `${audit.health_score}%`;
        if (audit.health_score >= 80) {
          badge.style.color = 'var(--success)';
          badge.style.background = 'rgba(16, 185, 129, 0.15)';
        } else if (audit.health_score >= 50) {
          badge.style.color = 'var(--warning)';
          badge.style.background = 'rgba(245, 158, 11, 0.15)';
        } else {
          badge.style.color = 'var(--danger)';
          badge.style.background = 'rgba(244, 63, 94, 0.15)';
        }
      }
    } catch (e) {}
  }

  async function openWatchtowerModal() {
    const modal = document.getElementById('modal-watchtower');
    try {
      const audit = await apiCall('/api/health');
      document.getElementById('watchtower-score-number').textContent = `${audit.health_score}%`;
      document.getElementById('wt-count-weak').textContent = audit.weak_count || 0;
      document.getElementById('wt-count-reused').textContent = audit.reused_count || 0;
      document.getElementById('wt-count-expired').textContent = audit.expired_count || 0;
      document.getElementById('wt-count-stale').textContent = audit.stale_count || 0;
      document.getElementById('wt-count-2fa').textContent = audit.missing_2fa_count || 0;

      const recs = document.getElementById('watchtower-recommendations');
      recs.innerHTML = '';

      (audit.weak_items || []).forEach(w => {
        recs.innerHTML += `
          <div style="display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; background: var(--bg-card); border: 1px solid var(--danger-glow); border-radius: var(--radius-md);">
            <div><strong style="color: var(--text-main);">${escapeHtml(w.title)}</strong><div style="font-size: 11.5px; color: var(--danger);">${escapeHtml(w.reason)}</div></div>
            <button class="btn-primary-action btn-fix-item" data-id="${w.id}" style="width: auto; padding: 5px 12px; font-size: 11.5px;">Fix Now</button>
          </div>
        `;
      });

      (audit.expired_items || []).forEach(ex => {
        recs.innerHTML += `
          <div style="display: flex; align-items: center; justify-content: space-between; padding: 10px 14px; background: var(--bg-card); border: 1px solid var(--danger-glow); border-radius: var(--radius-md);">
            <div><strong style="color: var(--text-main);">${escapeHtml(ex.title)}</strong><div style="font-size: 11.5px; color: var(--danger);">Entry Expired — rotate password & update date</div></div>
            <button class="btn-primary-action btn-fix-item" data-id="${ex.id}" style="width: auto; padding: 5px 12px; font-size: 11.5px;">Renew</button>
          </div>
        `;
      });

      (audit.reused_groups || []).forEach(g => {
        const titles = g.map(x => x.title).join(', ');
        recs.innerHTML += `
          <div style="padding: 10px 14px; background: var(--bg-card); border: 1px solid rgba(245, 158, 11, 0.25); border-radius: var(--radius-md);">
            <div style="font-size: 12px; color: var(--warning); font-weight: 700;">REUSED PASSWORD ACROSS ACCOUNTS:</div>
            <div style="font-size: 12px; color: var(--text-main); margin-top: 4px;">${escapeHtml(titles)}</div>
          </div>
        `;
      });

      if (recs.innerHTML === '') {
        recs.innerHTML = `<div style="text-align: center; color: var(--success); padding: 24px; font-weight: 600; display: flex; align-items: center; justify-content: center; gap: 8px;">${svgIcon('shield-check')}<span>Pristine Vault Health! No weak, expired, or reused credentials found.</span></div>`;
      }

      recs.querySelectorAll('.btn-fix-item').forEach(btn => {
        btn.addEventListener('click', () => {
          modal.classList.remove('open');
          const id = parseInt(btn.getAttribute('data-id'), 10);
          selectItem(id);
          const item = findItemById(id);
          if (item) openItemEditor(item);
        });
      });

      modal.classList.add('open');
    } catch (e) {
      showToast('Failed to load Watchtower audit', 'error');
    }
  }

  async function openLogsModal() {
    const modal = document.getElementById('modal-logs');
    try {
      const res = await apiCall('/api/logs');
      const container = document.getElementById('audit-log-table-container');
      const logs = res.logs || [];

      if (logs.length === 0) {
        container.innerHTML = '<div style="padding: 24px; text-align: center; color: var(--text-faint);">No security logs recorded yet.</div>';
      } else {
        container.innerHTML = logs.map(l => {
          const color = l.status === 'SUCCESS' ? 'var(--success)' : l.status === 'DANGER' ? 'var(--danger)' : l.status === 'WARNING' ? 'var(--warning)' : 'var(--text-muted)';
          return `
            <div style="display: flex; align-items: center; justify-content: space-between; padding: 12px 20px; border-bottom: 1px solid var(--border-subtle); font-size: 12px;">
              <div>
                <span style="font-family: var(--font-mono); font-weight: 700; color: ${color}; margin-right: 8px;">[${escapeHtml(l.event_type)}]</span>
                <span style="color: var(--text-main);">${escapeHtml(l.details)}</span>
              </div>
              <span style="color: var(--text-faint); font-family: var(--font-mono); font-size: 11px;">${escapeHtml(l.formatted_time || '')}</span>
            </div>
          `;
        }).join('');
      }
      modal.classList.add('open');
    } catch (e) {
      showToast('Failed to load logs', 'error');
    }
  }

  async function openVaultSwitcher() {
    const modal = document.getElementById('modal-vault-switcher');
    try {
      const res = await apiCall('/api/vault/list');
      const container = document.getElementById('vault-list-container');
      container.innerHTML = (res.vaults || []).map(v => `
        <div class="vault-item-card ${v === res.current ? 'active' : ''}" data-vault="${escapeHtml(v)}">
          <span style="display: inline-flex; align-items: center; gap: 8px;">${svgIcon('database', 'sv-icon-sm')}<strong>${escapeHtml(v)}</strong></span>
          <span style="font-size: 11px; color: var(--accent-light);">${v === res.current ? 'Active' : 'Open'}</span>
        </div>
      `).join('');

      container.querySelectorAll('.vault-item-card').forEach(card => {
        card.addEventListener('click', () => switchToVault(card.getAttribute('data-vault')));
      });
      modal.classList.add('open');
    } catch (e) {
      showToast('Failed to list vault files', 'error');
    }
  }

  async function switchToVault(path) {
    if (!path) return;
    try {
      await apiCall('/api/vault/switch', 'POST', { path });
      document.getElementById('modal-vault-switcher').classList.remove('open');
      state.selectedItemId = null;
      state.loginKeyfileB64 = '';
      showToast(`Switched active vault to ${path}`, 'info');
      await checkVaultStatus();
    } catch (e) {
      showToast(e.message, 'error');
    }
  }

  // =========================================================================
  // 10. EVENT LISTENERS
  // =========================================================================
  function initEventListeners() {
    // Keyboard activation for accessible role="button" elements
    document.querySelectorAll('[role="button"]').forEach(el => {
      el.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          el.click();
        }
      });
    });

    // Sidebar Navigation
    document.querySelectorAll('.sidebar .nav-item[data-category]').forEach(nav => {
      nav.addEventListener('click', () => {
        document.querySelectorAll('.sidebar .nav-item').forEach(el => el.classList.remove('active'));
        nav.classList.add('active');
        state.activeCategory = nav.getAttribute('data-category');
        document.getElementById('current-category-name').textContent = nav.querySelector('span:nth-child(2)').textContent;
        state.selectedItemId = null;
        showEmptyInspector();
        renderItemList();
      });
    });

    document.getElementById('nav-watchtower')?.addEventListener('click', openWatchtowerModal);
    document.getElementById('nav-generator')?.addEventListener('click', () => {
      document.getElementById('modal-generator').classList.add('open');
      triggerGeneratorUpdate();
    });
    document.getElementById('nav-import-export')?.addEventListener('click', () => {
      document.getElementById('modal-import-export').classList.add('open');
    });
    document.getElementById('nav-logs')?.addEventListener('click', openLogsModal);
    document.getElementById('nav-settings')?.addEventListener('click', () => {
      document.getElementById('modal-settings').classList.add('open');
    });

    // Multi-Vault Switcher triggers
    document.getElementById('auth-vault-pill')?.addEventListener('click', openVaultSwitcher);
    document.getElementById('sidebar-vault-pill')?.addEventListener('click', openVaultSwitcher);
    document.getElementById('btn-setup-switch-vault')?.addEventListener('click', openVaultSwitcher);
    document.getElementById('btn-close-vault-switcher')?.addEventListener('click', () => {
      document.getElementById('modal-vault-switcher').classList.remove('open');
    });
    document.getElementById('btn-switch-new-vault')?.addEventListener('click', () => {
      let name = document.getElementById('new-vault-filename').value.trim();
      if (!name) return;
      if (!name.endsWith('.svault') && !name.endsWith('.db')) name += '.svault';
      switchToVault(name);
    });

    // Lock
    document.getElementById('btn-sidebar-lock')?.addEventListener('click', async () => {
      try {
        await apiCall('/api/auth/lock', 'POST');
        playTone(330, 'sine', 0.1, 0.05);
        setSessionToken(null);
        state.status.locked = true;
        state.items = [];
        state.trashedItems = [];
        state.selectedItemId = null;
        await checkVaultStatus();
        showToast('Vault locked & RAM keys wiped', 'info');
      } catch (e) {
        location.reload();
      }
    });

    // Empty Trash
    document.getElementById('btn-empty-trash')?.addEventListener('click', async () => {
      if (!confirm(`Permanently shred all ${state.trashedItems.length} trashed items forever?`)) return;
      try {
        await apiCall('/api/items/empty-trash', 'POST');
        showToast('Recycle Bin emptied permanently', 'info');
        state.selectedItemId = null;
        await loadVaultItems();
        showEmptyInspector();
      } catch (e) {
        showToast(e.message, 'error');
      }
    });

    // Quick Actions
    document.getElementById('btn-sidebar-new')?.addEventListener('click', () => openItemEditor(null));
    document.getElementById('qa-add-login')?.addEventListener('click', () => {
      state.activeCategory = 'login';
      openItemEditor(null);
    });
    document.getElementById('qa-import-keepass')?.addEventListener('click', () => {
      document.getElementById('modal-import-export').classList.add('open');
    });
    document.getElementById('qa-open-gen')?.addEventListener('click', () => {
      document.getElementById('modal-generator').classList.add('open');
      triggerGeneratorUpdate();
    });
    document.getElementById('qa-open-audit')?.addEventListener('click', openWatchtowerModal);

    // Search & Sort
    const searchInput = document.getElementById('search-input');
    searchInput?.addEventListener('input', (e) => {
      state.searchQuery = e.target.value.trim();
      renderItemList();
    });
    document.getElementById('sort-select')?.addEventListener('change', (e) => {
      state.sortBy = e.target.value;
      renderItemList();
    });

    // Inspector Actions
    document.getElementById('btn-autotype-item')?.addEventListener('click', () => {
      triggerAutoType(state.selectedItemId);
    });
    document.getElementById('btn-restore-item')?.addEventListener('click', restoreCurrentItem);
    document.getElementById('btn-toggle-favorite')?.addEventListener('click', () => {
      if (state.selectedItemId) toggleFavoriteItem(state.selectedItemId);
    });
    document.getElementById('btn-edit-current-item')?.addEventListener('click', () => {
      const it = findItemById(state.selectedItemId);
      if (it) openItemEditor(it);
    });
    document.getElementById('btn-delete-current-item')?.addEventListener('click', deleteCurrentItem);

    document.getElementById('btn-copy-user')?.addEventListener('click', () => {
      copyToClipboard(document.getElementById('val-username').textContent, 'Username');
    });
    document.getElementById('btn-copy-pwd')?.addEventListener('click', () => {
      copyToClipboard(document.getElementById('val-password').getAttribute('data-plain'), 'Password');
    });
    document.getElementById('btn-reveal-pwd')?.addEventListener('click', (e) => {
      const span = document.getElementById('val-password');
      const btn = e.currentTarget;
      if (span.getAttribute('data-masked') === '1') {
        span.textContent = span.getAttribute('data-plain');
        span.setAttribute('data-masked', '0');
        btn.innerHTML = svgIcon('eye-off', 'sv-icon-sm');
      } else {
        span.textContent = '••••••••••••••••';
        span.setAttribute('data-masked', '1');
        btn.innerHTML = svgIcon('eye', 'sv-icon-sm');
      }
    });
    document.getElementById('btn-copy-totp')?.addEventListener('click', () => {
      copyToClipboard(document.getElementById('val-totp-code').textContent.replace(/\s/g, ''), '2FA Code');
    });
    document.getElementById('btn-copy-url')?.addEventListener('click', () => {
      copyToClipboard(document.getElementById('val-url').textContent, 'URL');
    });

    // Editor Modal
    document.getElementById('btn-close-editor')?.addEventListener('click', () => {
      document.getElementById('modal-item-editor').classList.remove('open');
    });
    document.getElementById('btn-cancel-editor')?.addEventListener('click', () => {
      document.getElementById('modal-item-editor').classList.remove('open');
    });
    document.getElementById('btn-save-item')?.addEventListener('click', saveItemFromEditor);
    document.getElementById('btn-add-custom-field')?.addEventListener('click', () => addCustomFieldRow());

    document.querySelectorAll('#editor-type-pills .tab-pill').forEach(pill => {
      pill.addEventListener('click', () => {
        document.querySelectorAll('#editor-type-pills .tab-pill').forEach(p => p.classList.remove('active'));
        pill.classList.add('active');
        const it = findItemById(state.editingItemId);
        renderEditorFields(pill.getAttribute('data-type'), it?.data || {});
      });
    });

    // Other Modal Close Buttons
    document.getElementById('btn-close-gen')?.addEventListener('click', () => document.getElementById('modal-generator').classList.remove('open'));
    document.getElementById('btn-close-watchtower')?.addEventListener('click', () => document.getElementById('modal-watchtower').classList.remove('open'));
    document.getElementById('btn-close-logs')?.addEventListener('click', () => document.getElementById('modal-logs').classList.remove('open'));
    document.getElementById('btn-close-settings')?.addEventListener('click', () => document.getElementById('modal-settings').classList.remove('open'));
    document.getElementById('btn-close-import-export')?.addEventListener('click', () => document.getElementById('modal-import-export').classList.remove('open'));
    document.getElementById('btn-close-rec-kit')?.addEventListener('click', () => document.getElementById('modal-recovery-kit').classList.remove('open'));

    // Recovery Kit Actions
    document.getElementById('btn-copy-rec-kit')?.addEventListener('click', () => {
      copyToClipboard(document.getElementById('rec-kit-value').textContent, 'Recovery Key');
    });
    document.getElementById('btn-download-rec-kit')?.addEventListener('click', () => {
      const k = document.getElementById('rec-kit-value').textContent;
      downloadTextFile(
        'SecuraVault_Emergency_Recovery_Kit.txt',
        `SECURAVAULT EMERGENCY RECOVERY KIT\nVault: ${state.status.vault_path}\nRecovery Key: ${k}\n\nKeep this file offline and safe.`
      );
    });

    // Generator Modal
    document.getElementById('btn-gen-refresh')?.addEventListener('click', triggerGeneratorUpdate);
    document.getElementById('btn-gen-copy')?.addEventListener('click', () => {
      copyToClipboard(document.getElementById('gen-output').textContent, 'Generated Password');
    });
    document.getElementById('gen-len-slider')?.addEventListener('input', (e) => {
      document.getElementById('gen-len-label').textContent = e.target.value;
      triggerGeneratorUpdate();
    });
    document.getElementById('gen-words-slider')?.addEventListener('input', (e) => {
      document.getElementById('gen-words-label').textContent = e.target.value;
      triggerGeneratorUpdate();
    });
    ['gen-opt-upper', 'gen-opt-lower', 'gen-opt-nums', 'gen-opt-syms'].forEach(id => {
      document.getElementById(id)?.addEventListener('change', triggerGeneratorUpdate);
    });
    document.getElementById('gen-mode-pwd')?.addEventListener('click', () => {
      document.getElementById('gen-mode-pwd').classList.add('active');
      document.getElementById('gen-mode-passphrase').classList.remove('active');
      document.getElementById('gen-pwd-controls').classList.remove('hidden');
      document.getElementById('gen-passphrase-controls').classList.add('hidden');
      triggerGeneratorUpdate();
    });
    document.getElementById('gen-mode-passphrase')?.addEventListener('click', () => {
      document.getElementById('gen-mode-passphrase').classList.add('active');
      document.getElementById('gen-mode-pwd').classList.remove('active');
      document.getElementById('gen-passphrase-controls').classList.remove('hidden');
      document.getElementById('gen-pwd-controls').classList.add('hidden');
      triggerGeneratorUpdate();
    });

    // Import & Export
    document.getElementById('import-file-input')?.addEventListener('change', (e) => {
      const f = e.target.files?.[0];
      const sealed = !!(f && f.name.endsWith('.svault'));
      document.getElementById('import-bk-pwd-row').classList.toggle('hidden', !sealed);
      document.getElementById('import-bk-kf-row').classList.toggle('hidden', !sealed);
    });

    document.getElementById('btn-run-import')?.addEventListener('click', async () => {
      const inp = document.getElementById('import-file-input');
      const file = inp.files?.[0];
      if (!file) {
        showToast('Please select a KeePass .xml, .csv, .svault, or .json file', 'error');
        return;
      }
      try {
        const text = await file.text();
        const bkPwd = document.getElementById('import-bk-pwd').value;
        const kfFile = document.getElementById('import-bk-kf')?.files?.[0];
        const res = await apiCall('/api/import', 'POST', {
          content: text,
          format: 'auto',
          password: bkPwd || null,
          keyfile_b64: kfFile ? await readFileAsBase64(kfFile) : ''
        });
        showToast(`Successfully imported ${res.count} entries!`, 'success');
        document.getElementById('modal-import-export').classList.remove('open');
        await loadVaultItems();
      } catch (e) {
        showToast(`Import failed: ${e.message}`, 'error');
      }
    });

    document.getElementById('btn-export-svault')?.addEventListener('click', async () => {
      const pwd = document.getElementById('export-bk-pwd').value;
      if (pwd.length < 10) {
        showToast('Please enter a backup password (min 10 chars) for encrypted .svault export', 'error');
        return;
      }
      try {
        const res = await apiCall('/api/export', 'POST', { format: 'svault', password: pwd });
        downloadTextFile(res.filename, res.data, 'application/json');
        showToast('Encrypted .svault backup exported!', 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    });

    document.getElementById('btn-export-pqc')?.addEventListener('click', async () => {
      try {
        const res = await apiCall('/api/export', 'POST', { format: 'pqc_sealed' });
        downloadTextFile(res.filename, res.data, 'application/json');
        showToast('PQC-sealed backup exported (needs your Quantum Keyfile to restore)', 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    });

    document.getElementById('btn-export-keepass-xml')?.addEventListener('click', async () => {
      try {
        const res = await apiCall('/api/export', 'POST', { format: 'keepass_xml' });
        downloadTextFile(res.filename, res.data, 'application/xml');
        showToast('KeePass 2.x XML exported!', 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    });

    document.getElementById('btn-export-csv')?.addEventListener('click', async () => {
      try {
        const res = await apiCall('/api/export', 'POST', { format: 'csv' });
        downloadTextFile(res.filename, res.data, 'text/csv');
        showToast('KeePass CSV exported!', 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    });

    document.getElementById('btn-export-json')?.addEventListener('click', async () => {
      try {
        const res = await apiCall('/api/export/unencrypted');
        downloadTextFile(res.filename || `securavault_backup_${Date.now()}.json`, res.json, 'application/json');
        showToast('Decrypted JSON exported', 'success');
      } catch (e) {
        showToast('Export failed', 'error');
      }
    });

    // Settings
    document.getElementById('setting-theme')?.addEventListener('change', (e) => {
      const theme = e.target.value;
      document.documentElement.setAttribute('data-theme', theme);
      apiCall('/api/settings/theme', 'POST', { theme });
    });
    document.getElementById('setting-screen-protection')?.addEventListener('change', async (e) => {
      try {
        await apiCall('/api/settings', 'POST', { settings: { screen_protection: e.target.checked ? '1' : '0' } });
        state.status.screen_protection = e.target.checked;
        renderSecurityPanel(state.status);
        showToast(e.target.checked ? 'Win32 Anti-Screenshot guard enabled' : 'Anti-Screenshot guard disabled', 'info');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
    document.getElementById('setting-autolock')?.addEventListener('change', (e) => {
      apiCall('/api/settings', 'POST', { settings: { auto_lock_minutes: e.target.value } });
      showToast('Auto-Lock timer updated', 'info');
    });
    document.getElementById('setting-clipboard')?.addEventListener('change', (e) => {
      apiCall('/api/settings', 'POST', { settings: { clipboard_timeout_secs: e.target.value } });
      showToast('Clipboard scrubber timer updated', 'info');
    });

    document.getElementById('btn-rotate-master-pwd')?.addEventListener('click', async () => {
      const newPwd = document.getElementById('setting-new-master-pwd').value;
      if (newPwd.length < 8) {
        showToast('New password must be at least 8 characters', 'error');
        return;
      }
      try {
        const res = await apiCall('/api/auth/change-password', 'POST', {
          new_password: newPwd,
          hw_bound: state.status.hw_bound
        });
        if (res.session_token) {
          setSessionToken(res.session_token);
        }
        document.getElementById('setting-new-master-pwd').value = '';
        showToast('Master Password rotated safely!', 'success');
      } catch (e) {
        showToast(e.message, 'error');
      }
    });

    document.getElementById('btn-self-destruct')?.addEventListener('click', async () => {
      const p = window.prompt('Type "DELETE MY VAULT FOREVER" to confirm NIST 800-88 3-pass cryptographic shredding:');
      if (p === 'DELETE MY VAULT FOREVER') {
        try {
          await apiCall('/api/self-destruct', 'POST', { confirmation: 'DELETE MY VAULT FOREVER' });
          setSessionToken(null);
          location.reload();
        } catch (e) {
          showToast('Self-destruct failed', 'error');
        }
      }
    });

    // Keyfile Handlers (Setup & Login)
    document.getElementById('setup-keyfile-toggle')?.addEventListener('change', (e) => {
      document.getElementById('setup-keyfile-shelf').classList.toggle('hidden', !e.target.checked);
    });

    document.getElementById('btn-gen-download-keyfile')?.addEventListener('click', async () => {
      try {
        const res = await apiCall('/api/tools/keyfile');
        state.setupKeyfileB64 = stringToBase64(res.content);
        downloadTextFile(res.filename, res.content, 'application/xml');
        document.getElementById('setup-keyfile-status').textContent = `Generated & Loaded: ${res.filename}`;
        document.getElementById('setup-keyfile-status').style.color = 'var(--success)';
        showToast('Generated SecuraVault.svkey! Keep it safe!', 'success');
      } catch (e) {
        showToast('Failed to generate keyfile', 'error');
      }
    });

    document.getElementById('setup-keyfile-input')?.addEventListener('change', async (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      state.setupKeyfileB64 = await readFileAsBase64(f);
      document.getElementById('setup-keyfile-status').textContent = `Keyfile Loaded: ${f.name}`;
      document.getElementById('setup-keyfile-status').style.color = 'var(--success)';
    });

    document.getElementById('btn-toggle-login-keyfile')?.addEventListener('click', () => {
      document.getElementById('login-keyfile-group').classList.toggle('hidden');
    });

    document.getElementById('login-keyfile-input')?.addEventListener('change', async (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      state.loginKeyfileB64 = await readFileAsBase64(f);
      document.getElementById('login-keyfile-label').textContent = `Loaded: ${f.name}`;
      document.getElementById('login-keyfile-label').style.color = 'var(--success)';
      document.getElementById('login-keyfile-box').classList.add('loaded');
    });

    // Auth Forms
    document.getElementById('btn-toggle-login-eye')?.addEventListener('click', (e) => {
      const inp = document.getElementById('login-pwd');
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      e.currentTarget.innerHTML = svgIcon(show ? 'eye-off' : 'eye');
    });
    document.getElementById('btn-toggle-setup-eye')?.addEventListener('click', (e) => {
      const inp = document.getElementById('setup-pwd');
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      e.currentTarget.innerHTML = svgIcon(show ? 'eye-off' : 'eye');
    });
    document.getElementById('setup-pwd')?.addEventListener('input', (e) => {
      const ent = calculateEntropy(e.target.value);
      const meter = document.getElementById('setup-strength-meter');
      meter.style.width = `${Math.min(100, (ent.entropy / 80) * 100)}%`;
      meter.style.background = ent.score >= 3 ? 'var(--success)' : ent.score >= 2 ? 'var(--warning)' : 'var(--danger)';
      document.getElementById('setup-strength-label').textContent = `Strength: ${ent.rating} (${ent.entropy} bits)`;
      document.getElementById('setup-crack-label').textContent = `Crack time: ${ent.crack}`;
    });

    document.getElementById('setup-mfa-toggle')?.addEventListener('change', async (e) => {
      const shelf = document.getElementById('setup-mfa-shelf');
      if (e.target.checked) {
        shelf.classList.remove('hidden');
        try {
          const res = await apiCall('/api/tools/totp-secret');
          document.getElementById('setup-mfa-secret-display').textContent = res.secret;
        } catch (err) {}
      } else {
        shelf.classList.add('hidden');
      }
    });

    document.getElementById('form-setup')?.addEventListener('submit', handleSetupSubmit);
    document.getElementById('form-login')?.addEventListener('submit', handleLoginSubmit);

    document.getElementById('btn-show-recovery')?.addEventListener('click', () => {
      document.getElementById('auth-box-login').classList.add('hidden');
      document.getElementById('auth-box-recovery').classList.remove('hidden');
    });
    document.getElementById('btn-cancel-recovery')?.addEventListener('click', () => {
      document.getElementById('auth-box-recovery').classList.add('hidden');
      document.getElementById('auth-box-login').classList.remove('hidden');
    });
    document.getElementById('form-recovery')?.addEventListener('submit', handleRecoverySubmit);

    // Keyboard Shortcuts
    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInput?.focus();
      } else if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
        e.preventDefault();
        searchInput?.focus();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n' && !state.status.locked) {
        e.preventDefault();
        openItemEditor(null);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l' && !state.status.locked) {
        e.preventDefault();
        document.getElementById('btn-sidebar-lock')?.click();
      } else if (e.key === 'Escape') {
        document.querySelectorAll('.modal-overlay.open').forEach(m => m.classList.remove('open'));
      }
    });
  }

  function triggerGeneratorUpdate() {
    const isPassphrase = document.getElementById('gen-mode-passphrase')?.classList.contains('active');
    const out = document.getElementById('gen-output');
    if (isPassphrase) {
      const words = parseInt(document.getElementById('gen-words-slider')?.value || '5', 10);
      out.textContent = generatePassphrase(words);
    } else {
      const len = parseInt(document.getElementById('gen-len-slider')?.value || '20', 10);
      out.textContent = generatePassword(
        len,
        document.getElementById('gen-opt-upper')?.checked,
        document.getElementById('gen-opt-lower')?.checked,
        document.getElementById('gen-opt-nums')?.checked,
        document.getElementById('gen-opt-syms')?.checked
      );
    }
  }

  async function handleSetupSubmit() {
    const pwd = document.getElementById('setup-pwd').value;
    const confirmPwd = document.getElementById('setup-pwd-confirm').value;
    if (pwd.length < 8) { showToast('Master Password must be at least 8 characters', 'error'); return; }
    if (pwd !== confirmPwd) { showToast('Passwords do not match', 'error'); return; }

    const useKeyfile = document.getElementById('setup-keyfile-toggle').checked;
    if (useKeyfile && !state.setupKeyfileB64) {
      showToast('Please generate or browse a Keyfile first', 'error');
      return;
    }

    const usePqc = !!document.getElementById('setup-pqc-toggle')?.checked;
    const hw = document.getElementById('setup-hw-toggle').checked;
    const mfa = document.getElementById('setup-mfa-toggle').checked;
    const mfaSec = document.getElementById('setup-mfa-secret-display').textContent;
    const testCode = document.getElementById('setup-mfa-code').value.trim();

    if (mfa && !testCode) { showToast('Please verify 2FA test code first', 'error'); return; }

    try {
      const btn = document.getElementById('btn-submit-setup');
      btn.disabled = true;
      btn.textContent = 'Encrypting Vault...';

      const res = await apiCall('/api/auth/setup', 'POST', {
        master_password: pwd,
        hw_bound: hw,
        keyfile_b64: useKeyfile ? state.setupKeyfileB64 : '',
        pqc: usePqc,
        mfa_enabled: mfa,
        mfa_secret: mfa ? mfaSec : '',
        test_code: mfa ? testCode : ''
      });

      setSessionToken(res.session_token);
      state.status.initialized = true;
      state.status.locked = false;
      state.status.keyfile_required = useKeyfile || usePqc;
      state.setupKeyfileB64 = '';
      if (res.pqc_keyfile) {
        downloadTextFile('SecuraVault_Quantum.svkey', typeof res.pqc_keyfile === 'string' ? res.pqc_keyfile : JSON.stringify(res.pqc_keyfile, null, 2), 'application/json');
        showToast('Quantum Keyfile downloaded - store it offline. It cannot be re-issued!', 'success');
      }

      document.getElementById('rec-kit-value').textContent = res.recovery_key;
      document.getElementById('modal-recovery-kit').classList.add('open');

      showToast('Vault Initialized & Unlocked!', 'success');
      showVaultApp();
    } catch (err) {
      showToast(err.message, 'error');
      const btn = document.getElementById('btn-submit-setup');
      btn.disabled = false;
      btn.textContent = 'Create Encrypted Vault';
    }
  }

  async function handleLoginSubmit() {
    const pwd = document.getElementById('login-pwd').value;
    const code = document.getElementById('login-totp').value.trim();
    if (!pwd) { showToast('Please enter your master password', 'error'); return; }

    try {
      const btn = document.getElementById('btn-submit-login');
      btn.disabled = true;
      btn.textContent = 'Verifying...';

      const res = await apiCall('/api/auth/login', 'POST', {
        master_password: pwd,
        totp_code: code,
        keyfile_b64: state.loginKeyfileB64
      });

      if (res.mfa_required) {
        state.status.pending_mfa = true;
        document.getElementById('login-mfa-group').classList.remove('hidden');
        document.getElementById('login-totp').focus();
        showToast('Enter your 6-digit Authenticator Code', 'info');
        btn.disabled = false;
        btn.textContent = 'Verify 2FA';
        return;
      }

      setSessionToken(res.session_token);
      state.status.locked = false;
      document.getElementById('login-pwd').value = '';
      state.loginKeyfileB64 = '';
      showToast('Vault decrypted in RAM!', 'success');
      showVaultApp();
    } catch (err) {
      showToast(err.message, 'error');
      const btn = document.getElementById('btn-submit-login');
      btn.disabled = false;
      btn.textContent = 'Unlock Vault';
      checkVaultStatus();
    }
  }

  async function handleRecoverySubmit() {
    const recKey = document.getElementById('rec-key').value.trim();
    const newPwd = document.getElementById('rec-new-pwd').value;
    if (!recKey) { showToast('Please enter your 24-character recovery key', 'error'); return; }
    if (newPwd.length < 8) { showToast('New password must be at least 8 characters', 'error'); return; }

    try {
      const res = await apiCall('/api/auth/recover', 'POST', {
        recovery_key: recKey,
        new_master_password: newPwd
      });
      showToast('Master password reset! Save your NEW recovery key.', 'success');
      if (res.new_recovery_key) {
        document.getElementById('rec-kit-value').textContent = res.new_recovery_key;
        document.getElementById('modal-recovery-kit').classList.add('open');
      }
      document.getElementById('auth-box-recovery').classList.add('hidden');
      document.getElementById('auth-box-login').classList.remove('hidden');
    } catch (e) {
      showToast(e.message, 'error');
    }
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function timeAgo(ts) {
    if (!ts) return 'recently';
    const diff = Math.floor(Date.now() / 1000) - ts;
    if (diff < 60) return 'just now';
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    if (diff < 2592000) return `${Math.floor(diff / 86400)}d ago`;
    return `${Math.floor(diff / 2592000)}mo ago`;
  }

  window.addEventListener('DOMContentLoaded', () => {
    initEventListeners();
    checkVaultStatus();
  });
})();

// CSP forbids inline handlers: block native form submission globally.
document.addEventListener('submit', (e) => e.preventDefault());
