/*===============================================================================================================
 Name        : manual.js
 Version     : 0.1.0-dev
 Author      : GASTIGER Arnaud
 Function    : Shows and searches the manual.
 Description : Shows one topic at a time, finds words in both languages without accents, and prints everything.
               The manual can also be read in a browser that runs no script.
===============================================================================================================*/

// Shows one topic of the manual at a time, and searches in all of them. Without scripts, the page shows everything.
(() => {
  const root = document.documentElement;
  const theme = () => {
    let choice = null;
    try { choice = localStorage.getItem('theme'); } catch { /* Uses that of the system. */ }
    root.dataset.theme = ['light', 'dark'].includes(choice) ? choice : 'system';
  };
  theme();
  addEventListener('storage', theme);

  // The language button keeps the topic: "other" is its link, and "address" the file of the other language.
  const topics = [...document.querySelectorAll('article')];
  const links = [...document.querySelectorAll('nav a')];
  const search = document.getElementById('search');
  const results = document.getElementById('results');
  const other = document.getElementById('other');
  const address = other.getAttribute('href');

  // Shows the topic of the address, at the right paragraph.
  const show = () => {
    const target = document.getElementById(decodeURIComponent(location.hash.slice(1))) ?? topics[0];
    // The link that goes to the text is not a topic: what is shown does not change, except for the first page.
    const topic = target.closest('article') ?? ('ready' in root.dataset ? null : topics[0]);
    if (!topic) return;
    results.hidden = true;
    for (const each of topics) each.hidden = each !== topic;
    root.dataset.ready = ''; // Until now, manual.css hides every topic.
    for (const link of links) {
      if (link.hash === `#${topic.id}`) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    document.title = `${topic.querySelector('h1').textContent} - AegisEST`;
    other.href = `${address}#${target.id}`;
    if (target === topic) scrollTo(0, 0); else target.scrollIntoView();
    (target === topic ? topic.querySelector('h1') : target).focus({ preventScroll: true });
  };

  // Each part of a topic, under its title: what a search finds.
  const plain = text => text.normalize('NFD').replace(/\p{M}/gu, '').replace(/[’']/g, ' ').toLowerCase();
  const parts = topics.flatMap(topic => {
    const found = [];
    for (const each of topic.children) {
      if (/^H[12]$/.test(each.tagName)) {
        found.push({ id: each.id || topic.id, title: each.textContent, topic: topic.querySelector('h1').textContent, lines: [] });
      } else {
        const lines = each.querySelectorAll('li, tbody tr');
        for (const line of lines.length ? lines : [each]) {
          found.at(-1).lines.push([...line.children].some(c => /^T[HD]$/.test(c.tagName))
            ? [...line.children].map(c => c.textContent).join(' - ') : line.textContent);
        }
      }
    }
    return found;
  }).map(part => ({ ...part, head: plain(part.title), body: part.lines.map(plain) }));

  // Lists the parts that contain every word, the best first.
  const find = () => {
    // Short words such as "a" or "un" are in every text.
    const words = plain(search.value).split(/[^\p{L}\p{N}]+/u).filter(w => w.length > 2);
    if (words.length === 0) { show(); return; }
    // Without its last letters, a word is also found in the plural or as a verb.
    const roots = words.map(w => w.length > 5 ? w.slice(0, -2) : w);
    const list = parts.map(part => {
      const known = roots.filter(r => part.head.includes(r) || part.body.some(b => b.includes(r)));
      const best = part.body.map(b => roots.filter(r => b.includes(r)).length);
      const line = best.length ? best.indexOf(Math.max(...best)) : -1;
      const score = known.length * 10 + roots.filter(r => part.head.includes(r)).length * 6 + Math.max(0, ...best);
      return { part, all: known.length === roots.length, score, text: line >= 0 && best[line] > 0 ? part.lines[line] : part.lines[0] };
    }).filter(r => r.all).sort((a, b) => b.score - a.score).slice(0, 12);

    const title = document.createElement('h1');
    title.textContent = list.length ? `${results.dataset.title} (${list.length})` : results.dataset.none;
    results.replaceChildren(title, ...list.map(({ part, text }) => {
      const item = document.createElement('a');
      const head = document.createElement('strong');
      const where = document.createElement('small');
      const extract = document.createElement('span');
      item.className = 'found';
      item.href = `#${part.id}`;
      head.textContent = part.title;
      where.textContent = part.topic === part.title ? '' : part.topic;
      extract.textContent = text && text.length > 160 ? `${text.slice(0, 160)}...` : text ?? '';
      item.append(head, where, extract);
      return item;
    }));
    results.hidden = false;
    for (const topic of topics) topic.hidden = true;
  };

  search.addEventListener('input', find);
  addEventListener('hashchange', () => { search.value = ''; show(); });
  // The address does not change when the result is the topic that was open before.
  results.addEventListener('click', e => {
    if (e.target.closest('a')?.hash === location.hash) { search.value = ''; show(); }
  });
  // A printed manual is complete.
  addEventListener('beforeprint', () => { results.hidden = true; for (const topic of topics) topic.hidden = false; });
  addEventListener('afterprint', show);
  show();
})();
