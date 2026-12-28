/*===============================================================================================================
 Name        : start.js
 Version     : 0.1.0-dev
 Author      : GASTIGER Arnaud
 Function    : Starts the web interface.
 Description : Chooses the language and the theme before the start, and gives the pages the few functions that
               only a browser has.
===============================================================================================================*/

// Applies the preferences of the user, then starts the interface. The language must be known before the start.
(() => {
  // A browser can forbid the storage. The interface then works with the default choices.
  const read = name => { try { return localStorage.getItem(name); } catch { return null; } };
  const write = (name, value) => { try { localStorage.setItem(name, value); } catch { /* Lasts until the page closes. */ } };
  const root = document.documentElement;

  // The choice of the user comes first, then the languages of the browser, then English.
  const known = ['en', 'fr'];
  const wanted = [read('language'), ...navigator.languages.map(l => l.slice(0, 2).toLowerCase())];
  root.lang = wanted.find(l => known.includes(l)) ?? 'en';
  root.dataset.theme = ['light', 'dark'].includes(read('theme')) ? read('theme') : 'system';

  // Functions called by the pages: App.razor, MainLayout.razor and Dialog.razor.
  window.aegisest = {
    // Whether someone has already signed in with this browser. It holds neither a name nor a password.
    signedIn: () => read('signed-in') === 'yes',
    setSignedIn: () => write('signed-in', 'yes'),
    theme: () => root.dataset.theme,
    setTheme: theme => { root.dataset.theme = theme; write('theme', theme); },
    setLanguage: language => { write('language', language); location.reload(); },
    showDialog: dialog => dialog.showModal(),
  };

  // The message about the browser is already shown.
  if (root.dataset.browser === 'old') { return; }

  // Dates are written with a 24-hour clock in both languages.
  Blazor.start({ applicationCulture: root.lang === 'fr' ? 'fr-FR' : 'en-GB' });
})();
