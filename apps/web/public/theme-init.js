/* global localStorage, window, document */
(function () {
  try {
    var pref = localStorage.getItem('pv-theme');
    var dark =
      pref === 'dark' ||
      (!pref && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    if (dark) {
      document.documentElement.classList.add('dark');
    }
  } catch {
    // Ignore restricted storage environments (incognito/CSP fallback)
  }
})();
