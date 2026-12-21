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

  // 4. Virtual StarkScan Runner + Virtual Windows 11 Desktop (on work/starkscan.html)
  var workbench = document.getElementById('starkscan-workbench');
  if (workbench && window.StarkScanEngine) {
    var Engine = window.StarkScanEngine;
    var presetBtns = workbench.querySelectorAll('[data-preset]');
    var fileListEl = document.getElementById('vfile-list');
    var addressBar = document.getElementById('win-address-bar');
    var pathInput = document.getElementById('vfile-path');
    var contentInput = document.getElementById('vfile-content');
    var symlinkInput = document.getElementById('vfile-symlink');
    var minSevSelect = document.getElementById('flag-min-sev');
    var failOnSelect = document.getElementById('flag-fail-on');
    var formatSelect = document.getElementById('flag-format');
    var checkInputs = workbench.querySelectorAll('input[name="scan-check"]');
    var runBtn = document.getElementById('run-starkscan-btn');
    var addFileBtn = document.getElementById('add-vfile-btn');
    var cliPreview = document.getElementById('cli-preview');
    var exitBadge = document.getElementById('scan-exit-badge');
    var statsText = document.getElementById('scan-stats-text');
    var findingsFeed = document.getElementById('findings-feed');
    var rawReport = document.getElementById('raw-report');
    var guiTabBtn = document.getElementById('shell-tab-gui');
    var cliTabBtn = document.getElementById('shell-tab-cli');
    var cliPane = document.getElementById('cli-pane');

    var state = {
      presetKey: 'windows-docs',
      scopeRoots: [],
      files: [],
      selectedIndex: 0,
      shellMode: 'gui',
    };

    function setShellMode(mode) {
      state.shellMode = mode === 'cli' ? 'cli' : 'gui';
      if (guiTabBtn && cliTabBtn && findingsFeed && cliPane) {
        guiTabBtn.setAttribute('aria-selected', String(state.shellMode === 'gui'));
        cliTabBtn.setAttribute('aria-selected', String(state.shellMode === 'cli'));
        findingsFeed.classList.toggle('is-hidden', state.shellMode !== 'gui');
        cliPane.classList.toggle('is-hidden', state.shellMode !== 'cli');
      }
    }

    if (guiTabBtn && cliTabBtn) {
      guiTabBtn.addEventListener('click', function () { setShellMode('gui'); });
      cliTabBtn.addEventListener('click', function () { setShellMode('cli'); });
    }

    function clonePreset(key) {
      var p = Engine.PRESETS[key] || Engine.PRESETS['windows-docs'];
      state.presetKey = Engine.PRESETS[key] ? key : 'windows-docs';
      state.scopeRoots = p.scopeRoots.slice();
      state.files = p.files.map(function (f) {
        return Object.assign({}, f);
      });
      state.selectedIndex = 0;
      if (addressBar && state.scopeRoots[0]) {
        var rootStr = state.scopeRoots[0];
        var isWin = /^[a-zA-Z]:/.test(rootStr);
        addressBar.textContent = (isWin ? 'THIS PC > ' : 'ROOT > ') + rootStr;
      }
    }

    function renderFileList() {
      fileListEl.innerHTML = '';
      state.files.forEach(function (f, idx) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'vfile-btn';
        btn.setAttribute('aria-selected', String(idx === state.selectedIndex));

        var left = document.createElement('span');
        var norm = String(f.path || '').replace(/\\/g, '/');
        var parts = norm.split('/');
        left.textContent = parts[parts.length - 1] || f.path;
        left.title = f.path;

        var right = document.createElement('span');
        right.style.color = 'var(--ink-muted)';
        if (f.symlinkTarget) right.textContent = 'SYMLINK';
        else if (f.hardlinkOutside) right.textContent = 'HARDLINK';
        else if (f.sizeBytes) right.textContent = '64 MIB';
        else right.textContent = 'FILE';

        btn.appendChild(left);
        btn.appendChild(right);
        btn.addEventListener('click', function () {
          saveActiveFileEdits();
          state.selectedIndex = idx;
          loadSelectedFile();
          renderFileList();
        });
        fileListEl.appendChild(btn);
      });
    }

    function loadSelectedFile() {
      var f = state.files[state.selectedIndex];
      if (!f) return;
      pathInput.value = f.path || '';
      contentInput.value = f.content || '';
      symlinkInput.value = f.symlinkTarget || f.hardlinkOutside || '';
    }

    function saveActiveFileEdits() {
      var f = state.files[state.selectedIndex];
      if (!f) return;
      f.path = pathInput.value.trim() || f.path;
      f.content = contentInput.value;
      var targetVal = symlinkInput.value.trim();
      if (f.hardlinkOutside && targetVal === f.hardlinkOutside) {
        return;
      }
      if (targetVal) {
        f.symlinkTarget = targetVal;
      } else {
        delete f.symlinkTarget;
        delete f.hardlinkOutside;
      }
    }

    function getEnabledChecks() {
      var list = [];
      checkInputs.forEach(function (box) {
        if (box.checked) list.push(box.value);
      });
      return list;
    }

    function executeScan() {
      saveActiveFileEdits();
      var checks = getEnabledChecks();
      var minSeverity = minSevSelect.value;
      var failOn = failOnSelect.value;
      var format = formatSelect.value;

      var result = Engine.runVirtualScan({
        scopeRoots: state.scopeRoots,
        files: state.files,
        checks: checks,
        minSeverity: minSeverity,
        failOn: failOn,
      });

      var root = state.scopeRoots[0] || '';
      var isWin = /^[a-zA-Z]:/.test(root);
      var cmdPrefix = isWin ? 'PS C:\\Users\\Manoj> .\\starkscan.exe' : 'starkscan';
      var quotedRoot = isWin ? '"' + root + '"' : root;

      cliPreview.textContent =
        cmdPrefix + ' -checks ' + (checks.join(',') || 'none') +
        ' -min-severity ' + minSeverity.toLowerCase() +
        ' -fail-on ' + failOn.toLowerCase() +
        ' -format ' + format +
        ' ' + quotedRoot;

      exitBadge.textContent = 'exit ' + result.exitCode + (result.exitCode === 0 ? ' (clean)' : ' (findings >= ' + failOn.toLowerCase() + ')');
      exitBadge.className = 'meta-note ' + (result.exitCode === 0 ? 'is-live' : 'is-critical');

      statsText.textContent =
        result.scannedFiles + ' scanned · ' +
        result.refusedScope + ' scope-refused · ' +
        result.skippedSize + ' size-skipped · ' +
        result.findings.length + ' findings';

      findingsFeed.innerHTML = '';
      if (result.findings.length === 0) {
        var empty = document.createElement('div');
        empty.className = 'finding-row';
        empty.innerHTML = '<div class="finding-title">No findings matched the active filters</div><p class="finding-detail">A clean report means these rules found nothing at or above -min-severity ' + minSeverity.toLowerCase() + ', not that files are guaranteed safe.</p>';
        findingsFeed.appendChild(empty);
      } else {
        result.findings.forEach(function (item) {
          var row = document.createElement('div');
          row.className = 'finding-row';

          var head = document.createElement('div');
          head.className = 'finding-head';

          var title = document.createElement('span');
          title.className = 'finding-title';
          title.textContent = item.rule_id + ' · ' + item.title;

          var badge = document.createElement('span');
          var sevClass = item.severity === 'CRITICAL' ? 'is-critical' : item.severity === 'HIGH' ? 'is-warn' : '';
          badge.className = 'meta-note ' + sevClass;
          badge.textContent = item.severity;

          head.appendChild(title);
          head.appendChild(badge);
          row.appendChild(head);

          var meta = document.createElement('div');
          meta.className = 'finding-meta';
          meta.textContent = item.check + ' · ' + item.path + (item.line ? ':' + item.line : '');
          row.appendChild(meta);

          if (item.evidence) {
            var ev = document.createElement('div');
            ev.className = 'finding-evidence';
            ev.textContent = item.evidence;
            row.appendChild(ev);
          }

          if (item.detail) {
            var det = document.createElement('p');
            det.className = 'finding-detail';
            det.textContent = item.detail;
            row.appendChild(det);
          }

          findingsFeed.appendChild(row);
        });
      }

      if (format === 'json') {
        rawReport.textContent = JSON.stringify({
          scope_roots: result.scopeRoots,
          scanned_files: result.scannedFiles,
          refused_scope: result.refusedScope,
          skipped_size: result.skippedSize,
          exit_code: result.exitCode,
          findings: result.findings,
        }, null, 2);
      } else {
        rawReport.textContent = Engine.formatTextReport(result);
      }
    }

    presetBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var key = btn.getAttribute('data-preset');
        presetBtns.forEach(function (b) {
          b.setAttribute('aria-pressed', String(b === btn));
        });
        clonePreset(key);
        renderFileList();
        loadSelectedFile();
        executeScan();
      });
    });

    if (addFileBtn) {
      addFileBtn.addEventListener('click', function () {
        saveActiveFileEdits();
        var root = state.scopeRoots[0] || '/workspace/audit';
        var isWin = /^[a-zA-Z]:/.test(root);
        var sep = isWin ? '\\' : '/';
        state.files.push({
          path: root + sep + 'custom_check_' + (state.files.length + 1) + '.env',
          content: 'STRIPE_KEY=sk_live_9876543210abcdef123456\n',
        });
        state.selectedIndex = state.files.length - 1;
        renderFileList();
        loadSelectedFile();
        executeScan();
      });
    }

    runBtn.addEventListener('click', executeScan);
    minSevSelect.addEventListener('change', executeScan);
    failOnSelect.addEventListener('change', executeScan);
    formatSelect.addEventListener('change', function () {
      executeScan();
      if (formatSelect.value === 'json') {
        setShellMode('cli');
      }
    });
    checkInputs.forEach(function (box) {
      box.addEventListener('change', executeScan);
    });

    clonePreset('windows-docs');
    renderFileList();
    loadSelectedFile();
    setShellMode('gui');
    executeScan();
  }
})();
