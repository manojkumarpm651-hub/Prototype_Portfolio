(function () {
  'use strict';

  // 1. Mobile Navigation Drawer
  var menuToggle = document.getElementById('menu-toggle');
  var mobileMenu = document.getElementById('mobile-menu');
  if (menuToggle && mobileMenu) {
    menuToggle.addEventListener('click', function () {
      var expanded = menuToggle.getAttribute('aria-expanded') === 'true';
      menuToggle.setAttribute('aria-expanded', String(!expanded));
      menuToggle.setAttribute('aria-label', expanded ? 'Open navigation menu' : 'Close navigation menu');
      mobileMenu.classList.toggle('is-open', !expanded);
    });

    mobileMenu.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        menuToggle.setAttribute('aria-expanded', 'false');
        menuToggle.setAttribute('aria-label', 'Open navigation menu');
        mobileMenu.classList.remove('is-open');
      });
    });
  }

  // 2. One-Click Copy Email
  var copyBtn = document.getElementById('copy-email-btn');
  var copyLabel = document.getElementById('copy-email-label');
  var copyFeedback = document.getElementById('copy-feedback');
  var copyTimer = null;

  function fallbackCopy(text) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  if (copyBtn && copyLabel && copyFeedback) {
    copyBtn.addEventListener('click', function () {
      var email = copyBtn.getAttribute('data-email') || 'manojkumarpm651@gmail.com';
      function announce(ok) {
        if (copyTimer) window.clearTimeout(copyTimer);
        if (ok) {
          copyLabel.textContent = 'Email copied';
          copyFeedback.textContent = 'Copied ' + email + ' to clipboard.';
        } else {
          copyFeedback.textContent = 'Copy unavailable — email: ' + email;
        }
        copyTimer = window.setTimeout(function () {
          copyLabel.textContent = 'Copy Email';
          copyFeedback.textContent = '';
        }, 3000);
      }

      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(email).then(
          function () { announce(true); },
          function () { announce(fallbackCopy(email)); }
        );
      } else {
        announce(fallbackCopy(email));
      }
    });
  }

  // 3. Index Work Filter Tabs
  var filterBtns = document.querySelectorAll('.filter-btn[data-filter]');
  var projectPanels = document.querySelectorAll('.project-panel[data-category]');
  if (filterBtns.length && projectPanels.length) {
    filterBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var target = btn.getAttribute('data-filter');
        filterBtns.forEach(function (b) {
          b.setAttribute('aria-pressed', String(b === btn));
        });
        projectPanels.forEach(function (panel) {
          var cat = panel.getAttribute('data-category');
          var show = target === 'all' || cat === target;
          panel.classList.toggle('is-hidden', !show);
        });
      });
    });
  }

})();

