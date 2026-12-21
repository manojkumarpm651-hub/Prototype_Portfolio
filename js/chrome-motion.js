(function () {
  'use strict';

  var STORAGE_THEME = 'mk_portfolio_theme';
  var STORAGE_CHROME = 'mk_portfolio_chrome';
  var root = document.documentElement;

  var reducedMotionQuery = window.matchMedia
    ? window.matchMedia('(prefers-reduced-motion: reduce)')
    : null;
  var prefersReduced = reducedMotionQuery ? reducedMotionQuery.matches : false;

  // 1. Theme & Chrome Backdrop State Manager
  function getState() {
    var t = root.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    var c = root.getAttribute('data-chrome') === 'off' ? 'off' : 'on';
    return { theme: t, chrome: c };
  }

  function applyState(nextTheme, nextChrome, isInitial) {
    var theme = nextTheme === 'light' ? 'light' : 'dark';
    var chrome = nextChrome === 'off' ? 'off' : 'on';

    if (!isInitial && root.getAttribute('data-theme') !== theme) {
      root.classList.add('theme-switching');
      window.requestAnimationFrame(function () {
        window.requestAnimationFrame(function () {
          root.classList.remove('theme-switching');
        });
      });
    }

    root.setAttribute('data-theme', theme);
    root.setAttribute('data-chrome', chrome);

    var themeMeta = document.querySelector('meta[name="theme-color"]');
    if (themeMeta) {
      themeMeta.setAttribute('content', theme === 'light' ? '#FAF8F3' : '#07080B');
    }

    try {
      localStorage.setItem(STORAGE_THEME, theme);
      localStorage.setItem(STORAGE_CHROME, chrome);
    } catch (e) {
      // Safe no-op if storage disabled
    }

    document.querySelectorAll('[data-set-theme]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', String(btn.getAttribute('data-set-theme') === theme));
    });

    document.querySelectorAll('[data-toggle-chrome]').forEach(function (btn) {
      var isOn = chrome === 'on';
      btn.setAttribute('aria-pressed', String(isOn));
      var stateText = btn.querySelector('.chrome-state-text');
      if (stateText) {
        stateText.textContent = isOn ? 'Chrome: On' : 'Chrome: Off';
      }
    });

    if (chromeEngine) {
      chromeEngine.setMode(theme, chrome === 'on');
    }
  }

  // Bind all theme & chrome controls across desktop hero dock, subpages, and mobile drawer
  document.querySelectorAll('[data-set-theme]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var s = getState();
      applyState(btn.getAttribute('data-set-theme'), s.chrome, false);
    });
  });

  document.querySelectorAll('[data-toggle-chrome]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var s = getState();
      applyState(s.theme, s.chrome === 'on' ? 'off' : 'on');
    });
  });

  // 2. Procedural Liquid Metallic Chrome Canvas Engine
  function createChromeBackdrop() {
    var canvas = document.getElementById('chrome-bg-canvas');
    if (!canvas) {
      canvas = document.createElement('canvas');
      canvas.id = 'chrome-bg-canvas';
      canvas.setAttribute('aria-hidden', 'true');
      document.body.insertBefore(canvas, document.body.firstChild);
    }

    var ctx = canvas.getContext('2d');
    if (!ctx) return null;

    var state = {
      theme: getState().theme,
      enabled: getState().chrome === 'on',
      width: 0,
      height: 0,
      dpr: 1,
      time: 0,
      pointerX: 0.5,
      pointerY: 0.3,
      targetX: 0.5,
      targetY: 0.3,
      scrollY: window.scrollY || 0,
      rafId: 0,
    };

    function resize() {
      state.dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      state.width = window.innerWidth;
      state.height = window.innerHeight;
      canvas.width = Math.floor(state.width * state.dpr);
      canvas.height = Math.floor(state.height * state.dpr);
      ctx.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);
      if (prefersReduced || !state.enabled) {
        drawFrame(0);
      }
    }

    function drawFrame(dt) {
      if (!state.enabled) {
        ctx.clearRect(0, 0, state.width, state.height);
        return;
      }

      state.time += dt * 0.00055;
      state.pointerX += (state.targetX - state.pointerX) * 0.04;
      state.pointerY += (state.targetY - state.pointerY) * 0.04;

      var w = state.width;
      var h = state.height;
      var isLight = state.theme === 'light';
      var t = state.time;
      var scrollFactor = (state.scrollY % 1400) / 1400;

      // Multi-tone chromatic base metallic gradient field
      var baseGrad = ctx.createLinearGradient(0, 0, w, h);
      if (isLight) {
        baseGrad.addColorStop(0, '#F5EDF2');
        baseGrad.addColorStop(0.32, '#FAF8F3');
        baseGrad.addColorStop(0.66, '#ECEAF8');
        baseGrad.addColorStop(1, '#EFF6F5');
      } else {
        baseGrad.addColorStop(0, '#07080B');
        baseGrad.addColorStop(0.36, '#12101F');
        baseGrad.addColorStop(0.7, '#091119');
        baseGrad.addColorStop(1, '#15101A');
      }
      ctx.fillStyle = baseGrad;
      ctx.fillRect(0, 0, w, h);

      // Iridescent multi-hue liquid chrome ribbons (Rose/Peach, Indigo/Violet, Cerulean/Mint)
      var ribbons = [
        {
          yBias: 0.16,
          amp: 78,
          freq: 0.0023,
          speed: 1.0,
          thickness: 270,
          c1: isLight ? 'rgba(255, 107, 139, 0.30)' : 'rgba(255, 46, 91, 0.22)',
          c2: isLight ? 'rgba(255, 198, 165, 0.42)' : 'rgba(251, 146, 60, 0.14)',
        },
        {
          yBias: 0.44,
          amp: 98,
          freq: 0.0018,
          speed: -0.75,
          thickness: 330,
          c1: isLight ? 'rgba(139, 92, 246, 0.24)' : 'rgba(124, 58, 237, 0.20)',
          c2: isLight ? 'rgba(226, 232, 255, 0.84)' : 'rgba(167, 139, 250, 0.14)',
        },
        {
          yBias: 0.72,
          amp: 68,
          freq: 0.0027,
          speed: 0.65,
          thickness: 240,
          c1: isLight ? 'rgba(56, 189, 248, 0.22)' : 'rgba(56, 189, 248, 0.16)',
          c2: isLight ? 'rgba(255, 255, 255, 0.82)' : 'rgba(52, 211, 153, 0.12)',
        },
      ];

      var pxShift = (state.pointerX - 0.5) * 90;
      var pyShift = (state.pointerY - 0.5) * 55;

      ribbons.forEach(function (rb, idx) {
        ctx.save();
        ctx.beginPath();
        var baseY = h * rb.yBias + pyShift * (idx % 2 === 0 ? 1 : -0.7) - scrollFactor * 36;
        ctx.moveTo(0, baseY);
        var step = Math.max(26, Math.floor(w / 22));
        for (var x = 0; x <= w + step; x += step) {
          var wave =
            Math.sin(x * rb.freq + t * rb.speed + idx * 1.9) * rb.amp +
            Math.cos(x * rb.freq * 0.55 - t * 0.6 + pxShift * 0.01) * (rb.amp * 0.45);
          ctx.lineTo(x, baseY + wave);
        }
        ctx.lineTo(w, baseY + rb.thickness + 180);
        ctx.lineTo(0, baseY + rb.thickness + 180);
        ctx.closePath();

        var rGrad = ctx.createLinearGradient(0, baseY - rb.amp, w, baseY + rb.thickness);
        rGrad.addColorStop(0, 'transparent');
        rGrad.addColorStop(0.28, rb.c1);
        rGrad.addColorStop(0.56, rb.c2);
        rGrad.addColorStop(1, 'transparent');
        ctx.fillStyle = rGrad;
        ctx.fill();
        ctx.restore();
      });

      // Multi-tone chromatic pointer aura glinting across warm peach-rose & cool violet-cyan
      var hx = w * state.pointerX;
      var hy = h * state.pointerY;
      var halo = ctx.createRadialGradient(hx, hy, 12, hx, hy, Math.max(w, h) * 0.44);
      if (isLight) {
        halo.addColorStop(0, 'rgba(255, 255, 255, 0.78)');
        halo.addColorStop(0.38, 'rgba(255, 107, 139, 0.09)');
        halo.addColorStop(0.7, 'rgba(139, 92, 246, 0.07)');
        halo.addColorStop(1, 'rgba(255, 255, 255, 0)');
      } else {
        halo.addColorStop(0, 'rgba(226, 232, 240, 0.14)');
        halo.addColorStop(0.38, 'rgba(255, 46, 91, 0.08)');
        halo.addColorStop(0.72, 'rgba(56, 189, 248, 0.07)');
        halo.addColorStop(1, 'rgba(7, 8, 11, 0)');
      }
      ctx.fillStyle = halo;
      ctx.fillRect(0, 0, w, h);
    }

    var lastTs = 0;
    function tick(ts) {
      if (!state.enabled || prefersReduced) {
        state.rafId = 0;
        return;
      }
      if (lastTs && ts - lastTs < 30) {
        state.rafId = window.requestAnimationFrame(tick);
        return;
      }
      var dt = lastTs ? Math.min(48, ts - lastTs) : 16;
      lastTs = ts;
      drawFrame(dt);
      state.rafId = window.requestAnimationFrame(tick);
    }

    function start() {
      if (state.rafId || !state.enabled || prefersReduced) {
        drawFrame(0);
        return;
      }
      lastTs = 0;
      state.rafId = window.requestAnimationFrame(tick);
    }

    function stop() {
      if (state.rafId) {
        window.cancelAnimationFrame(state.rafId);
        state.rafId = 0;
      }
      drawFrame(0);
    }

    window.addEventListener('resize', resize);
    window.addEventListener('scroll', function () {
      state.scrollY = window.scrollY || 0;
      if (prefersReduced && state.enabled) drawFrame(0);
    }, { passive: true });
    window.addEventListener('pointermove', function (e) {
      if (!state.enabled || prefersReduced || state.width <= 0) return;
      state.targetX = Math.max(0.05, Math.min(0.95, e.clientX / state.width));
      state.targetY = Math.max(0.05, Math.min(0.95, e.clientY / state.height));
    }, { passive: true });

    resize();
    start();

    return {
      setMode: function (theme, enabled) {
        state.theme = theme;
        state.enabled = enabled;
        if (enabled) start();
        else stop();
      },
    };
  }

  var chromeEngine = createChromeBackdrop();
  var init = getState();
  applyState(init.theme, init.chrome, true);

  // 3. Framer-Inspired Spring Entrance & Scroll Motion (Compositor-Only)
  if (!prefersReduced && typeof Element.prototype.animate === 'function') {
    var springCurve = 'cubic-bezier(0.22, 1, 0.36, 1)';

    // Immediate non-blocking hero settle choreography
    var heroNodes = document.querySelectorAll(
      '.hero-copy-tile, .hero-visual-tile, .subpage-hero h1, .subpage-hero .subpage-lead'
    );
    heroNodes.forEach(function (el, idx) {
      el.animate(
        [
          { opacity: 0.25, transform: 'translate3d(0, 14px, 0)', filter: 'blur(4px)' },
          { opacity: 1, transform: 'translate3d(0, 0, 0)', filter: 'blur(0px)' },
        ],
        {
          duration: 460,
          delay: idx * 70,
          easing: springCurve,
          fill: 'both',
        }
      );
    });

    // Scroll reveal for Bento & Memo cards (only when below fold initially)
    if ('IntersectionObserver' in window) {
      var revealTargets = document.querySelectorAll(
        '.project-panel, .memo-card, .method-cell, .compare-col, .shot-card'
      );
      var io = new IntersectionObserver(
        function (entries) {
          entries.forEach(function (entry) {
            if (!entry.isIntersecting) return;
            io.unobserve(entry.target);
            entry.target.animate(
              [
                { opacity: 0.92, transform: 'translate3d(0, 10px, 0)' },
                { opacity: 1, transform: 'translate3d(0, 0, 0)' },
              ],
              {
                duration: 280,
                easing: springCurve,
                fill: 'both',
              }
            );
          });
        },
        { threshold: 0.08, rootMargin: '0px 0px -24px 0px' }
      );
      revealTargets.forEach(function (el) {
        var rect = el.getBoundingClientRect();
        if (rect.top > window.innerHeight * 0.92) {
          io.observe(el);
        }
      });
    }
  }

  // 4. Interactive Operating Flow Switcher & Experience Accordion (Sant1513 + MailFlow inspired)
  var flowTabs = document.querySelectorAll('[data-flow-step]');
  var flowPanels = document.querySelectorAll('[data-flow-panel]');
  if (flowTabs.length && flowPanels.length) {
    flowTabs.forEach(function (tab) {
      tab.addEventListener('click', function () {
        var step = tab.getAttribute('data-flow-step');
        flowTabs.forEach(function (t) {
          t.setAttribute('aria-selected', String(t === tab));
        });
        flowPanels.forEach(function (p) {
          var active = p.getAttribute('data-flow-panel') === step;
          p.classList.toggle('is-active', active);
          p.hidden = !active;
        });
      });
    });
  }

  var expToggles = document.querySelectorAll('.exp-accordion-btn');
  if (expToggles.length) {
    expToggles.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var panelId = btn.getAttribute('aria-controls');
        var panel = panelId ? document.getElementById(panelId) : null;
        var expanded = btn.getAttribute('aria-expanded') === 'true';
        btn.setAttribute('aria-expanded', String(!expanded));
        if (panel) {
          panel.hidden = expanded;
        }
      });
    });
  }
})();
