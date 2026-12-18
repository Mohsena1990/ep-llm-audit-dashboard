// Password gate for the dashboards. Data files are AES-256-GCM encrypted at build time
// (scripts/publish_dashboards.py) with a key derived from the shared password (PBKDF2-SHA256).
// The password is kept for this browser tab only (sessionStorage) and never sent anywhere.
window.Vault = (() => {
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const KEY = 'ep-dash-pw';

  async function decrypt(box, password) {
    const raw = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      {name: 'PBKDF2', salt: b64(box.salt), iterations: box.iter, hash: 'SHA-256'},
      raw, {name: 'AES-GCM', length: 256}, false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b64(box.iv)}, key, b64(box.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  }

  async function fetchBox(url, onProgress) {
    const res = await fetch(url, {cache: 'no-cache'});
    if (!res.ok) throw new Error('missing data file');
    if (!res.body || !onProgress) return res.json();
    const reader = res.body.getReader(); const chunks = []; let got = 0;
    for (;;) { const {done, value} = await reader.read(); if (done) break; chunks.push(value); got += value.length; onProgress(got); }
    const all = new Uint8Array(got); let o = 0; for (const c of chunks) { all.set(c, o); o += c.length; }
    return JSON.parse(new TextDecoder().decode(all));
  }

  // Shows the gate in `gate` (an element with a form#pw-form, input#pw, p#pw-msg) until the data opens.
  async function open(url, gate) {
    const msg = gate.querySelector('#pw-msg');
    const box = await fetchBox(url, n => { msg.textContent = `Loading ${Math.round(n / 1024)} KB…`; });
    msg.textContent = '';
    const saved = (() => { try { return sessionStorage.getItem(KEY); } catch (e) { return null; } })();
    if (saved) { try { const d = await decrypt(box, saved); gate.hidden = true; return d; } catch (e) {} }
    gate.hidden = false;
    gate.querySelector('#pw').focus();
    return new Promise(resolve => {
      gate.querySelector('#pw-form').addEventListener('submit', async e => {
        e.preventDefault();
        const pw = gate.querySelector('#pw').value;
        msg.textContent = 'Opening…';
        try {
          const d = await decrypt(box, pw);
          try { sessionStorage.setItem(KEY, pw); } catch (x) {}
          gate.hidden = true; msg.textContent = ''; resolve(d);
        } catch (x) { msg.textContent = 'That password does not open the data. Ask the project lead for the current one.'; }
      });
    });
  }

  function forget() { try { sessionStorage.removeItem(KEY); } catch (e) {} }
  return {open, forget};
})();
