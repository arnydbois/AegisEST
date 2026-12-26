// Applies the preferences of the user, then starts the interface. The language must be known before the start.
(() => {
  const read = name => { try { return localStorage.getItem(name); } catch { return null; } };
  const write = (name, value) => { try { localStorage.setItem(name, value); } catch { /* Lasts until the page closes. */ } };
  const root = document.documentElement;

  const known = ['en', 'fr'];
  const wanted = [read('language'), ...navigator.languages.map(l => l.slice(0, 2).toLowerCase())];
  root.lang = wanted.find(l => known.includes(l)) ?? 'en';
  root.dataset.theme = ['light', 'dark'].includes(read('theme')) ? read('theme') : 'system';

  window.aegisest = {
    theme: () => root.dataset.theme,
    setTheme: theme => { root.dataset.theme = theme; write('theme', theme); },
    setLanguage: language => { write('language', language); location.reload(); },
    showDialog: dialog => dialog.showModal(),
  };

  // Dates are written with a 24-hour clock in both languages.
  Blazor.start({ applicationCulture: root.lang === 'fr' ? 'fr-FR' : 'en-GB' });
})();
