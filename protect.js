// Protected copy of a walk: every picture, the model and the settings lie encrypted under meaningless names (made by protect.py).
// The key is the part of the link behind the #. A browser never sends that part to the server; everything is unlocked here, in memory.
// index.html sets window.LOCK = { dir, check, hosts } just before this file. hosts: the addresses the walk may run on, and may be framed by.
{
  const enc = new TextEncoder(), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join(''), found = location.hash.match(/[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/)?.[0];
  const TYPE = { jpg: 'image/jpeg', png: 'image/png', webp: 'image/webp', svg: 'image/svg+xml', json: 'application/json', js: 'text/javascript' };
  // Not on somebody else's address and not inside somebody else's page; a frame that does not say where it stands counts as somebody else's.
  const host = u => { try { return new URL(u).hostname; } catch { return ''; } }, ok = h => LOCK.hosts.includes(h), around = self === top ? [] : location.ancestorOrigins?.length ? [...location.ancestorOrigins].map(host) : [host(document.referrer)], home = ok(location.hostname) && around.every(ok);
  const ready = (async () => {
    if (!found || !home) return null;
    const raw = Uint8Array.from(atob(found.replace(/-/g, '+').replace(/_/g, '/') + '='), c => c.charCodeAt(0)), base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
    const from = (info, alg, use) => crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) }, base, alg, false, use);
    const files = await from('files', { name: 'AES-GCM', length: 256 }, ['decrypt']), names = await from('names', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign']), sign = async t => hex(await crypto.subtle.sign('HMAC', names, enc.encode(t)));
    return (await sign('check')).startsWith(LOCK.check) ? { files, sign } : null;
  })().catch(e => { console.error(e); return null; });
  const known = new Map(), name = url => { const p = url.replace(/^\.\//, '').split('?')[0]; return known.get(p) ?? known.set(p, ready.then(async k => `${LOCK.dir}/${(await k.sign('name:' + p)).slice(0, 24)}`)).get(p); };
  async function open(blob, url) {
    const p = url.replace(/^\.\//, '').split('?')[0], b = await blob.arrayBuffer(), k = await ready;
    return new Blob([await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(b, 0, 12), additionalData: enc.encode(p) }, k.files, new Uint8Array(b, 12))], { type: TYPE[p.split('.').pop()] || '' });
  }
  window.lock = { on: true, name, open, url: async url => { if (/^(blob|data):/.test(url)) return url; const r = await fetch(await name(url)); if (!r.ok) throw new Error('file ' + r.status); return URL.createObjectURL(await open(await r.blob(), url)); } };
  // Without the right key nothing starts: one picture and one sentence.
  const until = async f => { for (;;) { const x = f(); if (x) return x; await new Promise(r => setTimeout(r, 8)); } };      // not DOMContentLoaded: that may wait for the very script that waits for us
  window.__cfg = ready.then(async k => {
    if (k) {
      lock.url(matchMedia('(max-aspect-ratio: 1/1)').matches ? 'preview-tall.jpg' : 'preview-wide.jpg').then(async u => { const l = await until(() => document.getElementById('loading')), p = document.createElement('picture'); p.append(Object.assign(new Image(), { src: u, alt: '' })); l.prepend(p); }).catch(() => {});      // the quick first picture
      await until(() => typeof getJSON !== 'undefined'); const c = await getJSON('config.json'); if (c.title) document.title = c.title; return c; }
    const show = () => { const l = document.getElementById('loading'); l.style.background = '#050912'; l.innerHTML = '<img src="preview.jpg" alt="" style="left:0;width:100%;height:100%;object-fit:contain;transform:none"><p role="status" style="position:absolute;left:50%;top:80%;transform:translate(-50%,-50%);margin:0;width:min(440px,84vw);text-align:center;font-size:17px;line-height:1.45"></p>';
      l.querySelector('p').textContent = !home ? 'This walk opens only on its own page. Please ask Aubin Leynaud.' : !globalThis.crypto?.subtle ? 'This page needs a secure connection (https) and a current browser.' : found || location.hash.length > 1 ? 'This link is not complete or no longer valid. Please ask Aubin Leynaud for the link.' : 'Private preview. Please ask Aubin Leynaud for the link.'; document.getElementById('hud').hidden = true; };
    await until(() => document.getElementById('hud') && document.getElementById('loading')); show();
    return new Promise(() => {});                                  // the walk itself waits for ever, quietly
  });
  addEventListener('hashchange', () => location.reload());         // the key pasted in afterwards
  // Pictures are not saved by a right click, a long press or by dragging them out.
  const onPicture = e => { if (e.target.closest?.('canvas, img, #out, #loading, #plan')) e.preventDefault(); };
  addEventListener('contextmenu', onPicture); addEventListener('dragstart', onPicture);
  document.head.append(Object.assign(document.createElement('style'), { textContent: 'canvas, img, #out { -webkit-touch-callout: none; -webkit-user-drag: none; } #hud[hidden] { display: none; }' }));
}
