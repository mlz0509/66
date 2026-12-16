(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const form = byId('gate');
  if (!form) return;
  const input = byId('secret'), reveal = byId('reveal'), enter = byId('enter'), msg = byId('msg');
  const decode = s => Uint8Array.from(atob(s), ch => ch.charCodeAt(0));
  const ready = window.isSecureContext && window.crypto && crypto.subtle && window.TextDecoder;
  if (!ready) {
    msg.textContent = '请用新版Safari或Chrome通过HTTPS打开此页。';
    return;
  }
  const lockedData = JSON.parse(byId('vault').textContent);
  let busy = false, opened = false;
  function hideInput(hidden) {
    input.type = hidden ? 'password' : 'text';
    reveal.setAttribute('aria-pressed', String(!hidden));
    reveal.setAttribute('aria-label', hidden ? '显示密码' : '隐藏密码');
  }
  reveal.onclick = () => hideInput(input.type !== 'password');
  input.oninput = () => {
    msg.textContent = '';
    input.removeAttribute('aria-invalid');
  };
  async function recover(bytes) {
    let base;
    try {
      base = await crypto.subtle.importKey('raw', bytes, 'PBKDF2', false, ['deriveKey']);
    } finally {
      bytes.fill(0);
    }
    const key = await crypto.subtle.deriveKey({
      name:'PBKDF2', hash:'SHA-256', salt:decode(lockedData.salt), iterations:lockedData.count
    }, base, {name:'AES-GCM', length:256}, false, ['decrypt']);
    const plaintext = new Uint8Array(await crypto.subtle.decrypt({
      name:'AES-GCM', iv:decode(lockedData.iv), tagLength:128
    }, key, decode(lockedData.payload)));
    try {
      return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(plaintext));
    } finally {
      plaintext.fill(0);
    }
  }
  function relock() {
    document.body.replaceChildren();
    location.reload();
  }
  function start({html, js}) {
    const page = new DOMParser().parseFromString(html, 'text/html');
    page.querySelectorAll('script').forEach(el => el.remove());
    if (!page.getElementById('fullapp') || !page.getElementById('fallback')) throw Error();
    const style = document.createElement('style');
    style.textContent = `
      #relock{position:absolute;top:17px;right:66px;background:#ffffffc2;color:#265947;border-radius:50%;border:1px solid #ffffffaa}
      .dark #relock{background:#18382d;color:var(--brand);border-color:#ffffff25}
      #relock svg{width:19px;height:19px}
      @media(max-width:760px){#relock{width:32px;height:32px;top:6px;right:45px}#relock svg{width:17px;height:17px}}
    `;
    const lock = document.createElement('button');
    lock.id = 'relock';
    lock.type = 'button';
    lock.className = 'square';
    lock.title = '重新锁定';
    lock.setAttribute('aria-label', lock.title);
    lock.innerHTML = '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-width="1.85"><rect x="4" y="10" width="16" height="11" rx="3"/><path d="M7 10V7a5 5 0 0 1 10 0v3m-5 4v3"/></svg>';
    lock.addEventListener('click', relock);
    page.getElementById('night').before(lock);
    const app = document.createElement('script');
    app.textContent = js;
    opened = true;
    byId('entry-style').remove();
    document.head.append(...page.head.querySelectorAll('style'), style);
    document.body.replaceChildren(...Array.from(page.body.childNodes));
    document.body.append(app);
    app.remove();
    window.scrollTo(0,0);
  }
  window.addEventListener('pagehide', () => {
    input.value = '';
    if (opened) document.body.replaceChildren();
  });
  window.addEventListener('pageshow', event => {
    if (event.persisted) location.reload();
  });
  enter.disabled = false;
  form.onsubmit = async event => {
    event.preventDefault();
    if (busy) return;
    if (!input.value) {
      msg.textContent = '请输入访问密码。';
      input.focus();
      return;
    }
    busy = true;
    enter.disabled = input.disabled = reveal.disabled = true;
    enter.textContent = '正在解锁…';
    msg.textContent = '';
    const password = new TextEncoder().encode(input.value);
    input.value = '';
    hideInput(true);
    try {
      start(await recover(password));
    } catch (error) {
      if (opened) return relock();
      msg.textContent = error.name === 'OperationError'
        ? '无法解锁，请检查密码后重试。' : '加载失败，请刷新页面后重试。';
      busy = false;
      enter.disabled = input.disabled = reveal.disabled = false;
      input.setAttribute('aria-invalid','true');
      enter.textContent = '解锁';
      input.focus();
    }
  };
})();
