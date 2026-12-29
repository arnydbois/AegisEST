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

  // Functions called by the pages: MainLayout.razor, Dialog.razor and SaveButton.razor.
  window.aegisest = {
    theme: () => root.dataset.theme,
    setTheme: theme => { root.dataset.theme = theme; write('theme', theme); },
    setLanguage: language => { write('language', language); location.reload(); },
    showDialog: dialog => dialog.showModal(),

    // Saves an answer of the API in a file, without going through the interface. Gives the code of a failure, or nothing.
    save: async (method, path) => {
      try {
        const response = await fetch(`/api/v1/${path}`, { method, headers: { 'AegisEST-Request': 'web' } });
        if (!response.ok) { return (await response.json()).code ?? 'internal-error'; }
        const link = document.createElement('a');
        link.href = URL.createObjectURL(await response.blob());
        link.download = /filename=([^;]+)/.exec(response.headers.get('Content-Disposition'))[1].replaceAll('"', '');
        link.click();
        setTimeout(() => URL.revokeObjectURL(link.href), 60000);
        return null;
      } catch {
        return 'unreachable';
      }
    },
  };

  // The message about the browser is already shown.
  if (root.dataset.browser === 'old') { return; }

  // Dates are written with a 24-hour clock in both languages.
  Blazor.start({ applicationCulture: root.lang === 'fr' ? 'fr-FR' : 'en-GB' });
})();
