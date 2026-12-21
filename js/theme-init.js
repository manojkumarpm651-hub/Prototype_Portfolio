(function () {
  var theme = 'dark';
  var chrome = 'on';
  try {
    var savedTheme = localStorage.getItem('mk_portfolio_theme');
    var savedChrome = localStorage.getItem('mk_portfolio_chrome');
    if (savedTheme === 'light' || savedTheme === 'dark') {
      theme = savedTheme;
    }
    if (savedChrome === 'off' || savedChrome === 'on') {
      chrome = savedChrome;
    }
  } catch (e) {
    // Ignore storage restriction errors in sandboxed contexts
  }
  var root = document.documentElement;
  root.setAttribute('data-theme', theme);
  root.setAttribute('data-chrome', chrome);
})();
