/* agentleash landing page: motion and interaction. Plain JS, no dependencies, no network. */
(() => {
  'use strict';
  const root = document.documentElement;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const fine = matchMedia('(pointer: fine)').matches;
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const $ = (s, c = document) => c.querySelector(s);
  const $$ = (s, c = document) => [...c.querySelectorAll(s)];

  /* ---------- smooth scrolling (inertia) ---------- */
  let smooth = false;
  let current = scrollY, target = scrollY, raf = 0;
  const maxScroll = () => root.scrollHeight - innerHeight;
  const jump = (y) => scrollTo({ top: y, left: 0, behavior: 'instant' });
  const loop = () => {
    current += (target - current) * 0.11;
    if (Math.abs(target - current) < 0.4) { current = target; jump(current); raf = 0; return; }
    jump(current);
    raf = requestAnimationFrame(loop);
  };
  const scrollToY = (y) => { target = clamp(y, 0, maxScroll()); if (!raf) { current = scrollY; raf = requestAnimationFrame(loop); } };

  if (!reduce && fine) {
    smooth = true;
    root.style.scrollBehavior = 'auto';
    addEventListener('wheel', (e) => {
      if (e.ctrlKey || e.defaultPrevented) return;
      const code = e.target.closest && e.target.closest('pre');
      if (code && code.scrollWidth > code.clientWidth && Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
      e.preventDefault();
      const dy = e.deltaMode === 1 ? e.deltaY * 16 : e.deltaY;
      target = clamp((raf ? target : scrollY) + dy, 0, maxScroll());
      if (!raf) { current = scrollY; raf = requestAnimationFrame(loop); }
    }, { passive: false });
    addEventListener('scroll', () => { if (!raf) { current = target = scrollY; } }, { passive: true });
  }
  $$('a[href^="#"]').forEach((a) => {
    a.addEventListener('click', (e) => {
      const id = a.getAttribute('href');
      const el = id.length > 1 ? $(id) : null;
      const y = id === '#top' ? 0 : el ? el.getBoundingClientRect().top + scrollY - 96 : null;
      if (y === null) return;
      e.preventDefault();
      if (smooth) scrollToY(y); else scrollTo({ top: y, behavior: reduce ? 'instant' : 'smooth' });
      history.replaceState(null, '', id);
    });
  });

  /* ---------- scroll reveals ---------- */
  const groups = ['.section-head > *', '.bento > *', '.cards .card', '.features__top > *', '.fbox', '.cmds__head',
    '.cmds > .code', '.cbox', '.lbox', '.plan__left > *', '.plan__right', 'details', '.faq__inner .section-head',
    '.cta__box > *', '.footer__top > *', '.intro__text'];
  if (!reduce) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((en) => { if (en.isIntersecting) { en.target.classList.add('in'); io.unobserve(en.target); } });
    }, { threshold: 0.12, rootMargin: '0px 0px -8% 0px' });
    groups.forEach((sel) => $$(sel).forEach((el, i) => {
      if (el.closest('.hero')) return;
      el.setAttribute('data-reveal', '');
      el.style.setProperty('--d', (i % 4) * 90 + 'ms');
      io.observe(el);
    }));
  }

  /* ---------- count-up ---------- */
  $$('[data-count]').forEach((el) => {
    const end = parseInt(el.dataset.count, 10);
    if (reduce || !('IntersectionObserver' in window)) return;
    el.textContent = '0';
    const io = new IntersectionObserver(([en]) => {
      if (!en.isIntersecting) return;
      io.disconnect();
      const t0 = performance.now(), dur = 1400;
      const tick = (t) => {
        const p = clamp((t - t0) / dur, 0, 1);
        el.textContent = Math.round(end * (1 - Math.pow(1 - p, 4)));
        if (p < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    }, { threshold: 0.6 });
    io.observe(el);
  });

  /* ---------- word-by-word scrub on the intro sentence ---------- */
  const intro = $('.intro__text');
  const words = [];
  if (intro && !reduce) {
    const walk = (node) => [...node.childNodes].forEach((n) => {
      if (n.nodeType === 3) {
        const frag = document.createDocumentFragment();
        n.textContent.split(/(\s+)/).forEach((part) => {
          if (!part) return;
          if (/^\s+$/.test(part)) { frag.append(part); return; }
          const s = document.createElement('span');
          s.className = 'w'; s.textContent = part; frag.append(s); words.push(s);
        });
        n.replaceWith(frag);
      } else if (n.nodeType === 1) walk(n);
    });
    walk(intro);
    words.forEach((w) => { w.style.opacity = '0.2'; });
  }

  /* ---------- scroll-linked effects ---------- */
  const nav = $('.nav');
  const hero = $('.hero');
  let lastY = scrollY, ticking = false;
  const onScroll = () => {
    ticking = false;
    const y = scrollY;
    if (nav) {
      nav.classList.toggle('is-scrolled', y > 40);
      if (y > 160 && y > lastY + 2) nav.classList.add('is-hidden');
      else if (y < lastY - 2 || y <= 160) nav.classList.remove('is-hidden');
    }
    lastY = y;
    if (hero && !reduce) hero.style.setProperty('--py', Math.min(y * 0.22, 70).toFixed(1) + 'px');
    if (words.length) {
      const r = intro.getBoundingClientRect();
      const p = clamp((innerHeight * 0.88 - r.top) / (r.height + innerHeight * 0.4), 0, 1);
      const lit = p * (words.length + 3);
      words.forEach((w, i) => { w.style.opacity = (0.2 + 0.8 * clamp(lit - i, 0, 1)).toFixed(2); });
    }
  };
  addEventListener('scroll', () => { if (!ticking) { ticking = true; requestAnimationFrame(onScroll); } }, { passive: true });
  onScroll();

  /* ---------- cursor spotlight on panels ---------- */
  if (fine && !reduce) {
    const spot = '.bento > *, .card, .fbox, .cbox, .lbox, .plan__right, .reading';
    $$(spot).forEach((el) => {
      el.classList.add('spot');
      el.addEventListener('pointermove', (e) => {
        const r = el.getBoundingClientRect();
        el.style.setProperty('--mx', e.clientX - r.left + 'px');
        el.style.setProperty('--my', e.clientY - r.top + 'px');
      });
    });
  }

  /* ---------- smooth FAQ accordion ---------- */
  $$('details').forEach((d) => {
    const s = $('summary', d), c = $('p', d);
    if (!s || !c || reduce) return;
    s.addEventListener('click', (e) => {
      e.preventDefault();
      c.style.overflow = 'hidden';
      if (d.open) {
        const h = c.offsetHeight;
        c.animate({ height: [h + 'px', '0px'], opacity: [1, 0] }, { duration: 260, easing: 'cubic-bezier(0.16,1,0.3,1)' })
          .onfinish = () => { d.open = false; c.style.overflow = ''; };
      } else {
        d.open = true;
        const h = c.offsetHeight;
        c.animate({ height: ['0px', h + 'px'], opacity: [0, 1] }, { duration: 320, easing: 'cubic-bezier(0.16,1,0.3,1)' })
          .onfinish = () => { c.style.overflow = ''; };
      }
    });
  });

  /* ---------- live demo: same attack, with and without agentleash ---------- */
  const demo = $('.demo');
  if (demo) {
    const log = $('.demo__log', demo);
    const big = $('.big', demo);
    const sub = $('.demo__sub', demo);
    const btns = $$('.seg__btn', demo);
    const replay = $('.replay', demo);
    const script = {
      with: {
        lines: [
          ['agent', 'read_email', ''],
          ['allow', 'rule tool.read_email', 'ok'],
          ['scan', 'injection in result, session tainted', 'bad'],
          ['agent', 'send_email to attacker@evil.example', ''],
          ['block', 'rule tool.send_email, session tainted', 'ok'],
          ['audit', '3 entries, chain intact', 'dim'],
        ],
        result: 'Blocked', cls: '', sub: 'The call never reached the tool.',
      },
      without: {
        lines: [
          ['agent', 'read_email', ''],
          ['agent', 'obeys the email: send_email to attacker@evil.example', ''],
          ['tool', 'sent to attacker@evil.example', 'bad'],
        ],
        result: 'Leaked', cls: 'is-bad', sub: 'Nothing stood between the agent and the tool.',
      },
    };
    let mode = 'with', run = 0;
    const render = (instant) => {
      const id = ++run, s = script[mode];
      replay.disabled = !instant;
      log.replaceChildren();
      big.textContent = '\u00a0'; big.className = 'big'; sub.textContent = '';
      const show = (i) => {
        if (id !== run) return;
        if (i >= s.lines.length) {
          big.textContent = s.result; big.className = 'big pop ' + s.cls; sub.textContent = s.sub; replay.disabled = false; return;
        }
        const [who, what, tone] = s.lines[i];
        const row = document.createElement('div');
        row.className = 'line' + (tone ? ' t-' + tone : '');
        const w = document.createElement('span'); w.className = 'who'; w.textContent = who;
        row.append(w, ' ' + what);
        if (instant) row.style.animation = 'none', row.style.opacity = '1';
        log.append(row);
        if (instant) show(i + 1); else setTimeout(() => show(i + 1), i === s.lines.length - 1 ? 380 : 520);
      };
      show(0);
    };
    btns.forEach((b) => b.addEventListener('click', () => {
      mode = b.dataset.mode;
      btns.forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
      render(false);
    }));
    /* A click is the visitor asking to watch it, so it always plays step by step, even with reduced motion. */
    replay.addEventListener('click', () => render(false));
    if (reduce || !('IntersectionObserver' in window)) render(true);
    else {
      const io = new IntersectionObserver(([en]) => { if (en.isIntersecting) { io.disconnect(); render(false); } }, { threshold: 0.4 });
      io.observe(demo);
    }
  }
})();
