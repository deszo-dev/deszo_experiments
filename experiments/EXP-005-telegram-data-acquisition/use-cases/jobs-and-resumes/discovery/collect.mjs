import fs from 'node:fs/promises';
import path from 'node:path';
import { catalogDir as root } from '../../../scripts/paths.mjs';

await fs.mkdir(root, { recursive: true });
const sources = [
  ['choiceit', 'https://choiceit.me/ru/tg-kanaly-dlya-poiska-razrabotchikov'],
  ['firstmessage', 'https://firstmessage.ru/telegram-kanaly-s-vakansiyami/'],
  ['newhr', 'https://raw.githubusercontent.com/NewHR/telegram/master/README.md'],
  ['ebazhanov', 'https://raw.githubusercontent.com/Ebazhanov/it-vacancies/main/README.md'],
  ['broccoli', 'https://digitalbroccoli.com/ru/30-telegram-channels-it/'],
  ['unjobs', 'https://unjobs.ru/novosti/telegram-kanaly-s-vakansiyami-kotorye-my-chitaem'],
  ['kazakhstan', 'https://saubakirov.github.io/KZ-IT-telegram-list/ru/'],
  ['huntflow', 'https://huntflow.media/it-vacancies-chats-and-channels/'],
  ['potok', 'https://potok.io/blog/hr-howto/telegram-channels-and-chats-with-vacancies-it-digital/'],
  ['tjournal', 'https://t-j.ru/short/tg-it-jobs/'],
  ['junior', 'https://setka.ru/posts/0196d8b6-7e45-46db-af7c-5df498c6ae84'],
  ['mel', 'https://mel.fm/ucheba/vuz/817523-25-telegram-kanalov-s-vakansiyami-i-stazhirovkami'],
  ['jobs_directory', 'https://raw.githubusercontent.com/telegram-jobs/telegram-jobs.github.io/master/index.html'],
];

function decode(s = '') {
  return s.replace(/&#(x[\da-f]+|\d+);/gi, (_, n) => String.fromCodePoint(n[0].toLowerCase() === 'x' ? parseInt(n.slice(1), 16) : Number(n)))
    .replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&nbsp;/g, ' ');
}
const clean = s => decode(s.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim());
async function get(url) {
  if (/^https:\/\/(?:t\.me|telegram\.me)\//.test(url)) await new Promise(resolve => setTimeout(resolve, 1100));
  const r = await fetch(url, { signal: AbortSignal.timeout(25000), headers: { 'User-Agent': 'Mozilla/5.0 (public job-channel research)' } });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return { html: await r.text(), finalUrl: r.url };
}
function handleFrom(url) {
  const m = url.match(/(?:t\.me|telegram\.me)\/(?:s\/)?([a-zA-Z][a-zA-Z0-9_]{3,31})(?:[/?#]|$)/i);
  return m ? m[1] : null;
}
async function concurrent(items, limit, fn) {
  let next = 0;
  const result = [];
  await Promise.all(Array.from({ length: limit }, async () => {
    while (next < items.length) {
      const index = next++;
      result[index] = await fn(items[index], index);
    }
  }));
  return result;
}
function meta(html, property) {
  const escaped = property.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return decode(html.match(new RegExp(`<meta[^>]+(?:property|name)=["']${escaped}["'][^>]+content=["']([^"']*)["']`, 'i'))?.[1] || '');
}

if (process.argv[2] === 'harvest') {
  const results = await concurrent(sources, 4, async ([id, url]) => {
    try {
      const { html } = await get(url);
      const entries = [];
      if (url.endsWith('.md')) {
        for (const line of html.split('\n')) {
          for (const m of line.matchAll(/https?:\/\/(?:t\.me|telegram\.me)\/[a-zA-Z][a-zA-Z0-9_]+/g)) {
            entries.push({ handle: handleFrom(m[0]), url: m[0], label: line.trim(), context: line.trim() });
          }
        }
      } else {
        for (const m of html.matchAll(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
          const href = decode(m[1]);
          const handle = handleFrom(href);
          if (handle) entries.push({ handle, url: href, label: clean(m[2]), context: clean(html.slice(Math.max(0, m.index - 180), m.index + m[0].length + 350)) });
        }
        // Some catalogs print @handles without clickable links.
        if (id === 'firstmessage' || id === 'unjobs') {
          const plain = clean(html);
          for (const m of plain.matchAll(/@([a-zA-Z][a-zA-Z0-9_]{3,31})\b/g)) {
            entries.push({ handle: m[1], url: `https://t.me/${m[1]}`, label: '', context: plain.slice(Math.max(0, m.index - 140), m.index + 240) });
          }
        }
      }
      const unique = [...new Map(entries.filter(x => x.handle).map(x => [x.handle.toLowerCase(), x])).values()];
      console.log(`${id}: ${unique.length} links`);
      return { id, url, entries: unique };
    } catch (e) { console.log(`${id}: ${e.message}`); return { id, url, error: e.message, entries: [] }; }
  });
  await fs.writeFile(path.join(root, 'discovery.json'), JSON.stringify(results, null, 2));
  console.log(`Total discovered unique usernames: ${new Set(results.flatMap(x => x.entries.map(e => e.handle.toLowerCase()))).size}`);
} else if (process.argv[2] === 'verify') {
  const candidates = JSON.parse(await fs.readFile(path.join(root, 'candidates.json'), 'utf8'));
  let old = [];
  try { old = JSON.parse(await fs.readFile(path.join(root, 'verified.json'), 'utf8')); } catch {}
  const cached = new Map(old.filter(x => ['channel', 'group', 'bot'].includes(x.kind)).map(x => [x.handle.toLowerCase(), x]));
  const results = await concurrent(candidates, 2, async (c, i) => {
    if (cached.has(c.handle.toLowerCase())) return { ...cached.get(c.handle.toLowerCase()), ...c };
    try {
      const url = `https://t.me/${c.handle}`;
      const { html } = await get(url);
      const extra = clean(html.match(/<div class="tgme_page_extra">([\s\S]*?)<\/div>/)?.[1] || '');
      const title = meta(html, 'og:title');
      const description = clean(html.match(/<div class="tgme_page_description[^"']*">([\s\S]*?)<\/div>/)?.[1] || meta(html, 'og:description'));
      const kind = /subscribers/i.test(extra) ? 'channel' : /members/i.test(extra) ? 'group' : /bot|monthly users/i.test(extra) || /tgme_action_button[^>]*>\s*Start Bot/i.test(html) ? 'bot' : 'unconfirmed';
      const result = { ...c, url, title, description, kind, checked_on: '2026-09-29' };
      if (!title) result.error = 'No usable public preview; cannot infer deletion from this response';
      if (kind === 'channel') {
        try {
          const feed = (await get(`https://t.me/s/${c.handle}`)).html;
          const dates = [...feed.matchAll(/<time\b[^>]*datetime="([^"]+)"/g)].map(m => m[1]).sort();
          const posts = [...feed.matchAll(/data-post="([^"\s]+)"/g)].map(m => m[1]);
          result.latest_visible_post = dates.at(-1)?.slice(0, 10) || null;
          result.latest_post_url = posts.length ? `https://t.me/${posts.at(-1)}` : null;
          result.public_feed = dates.length > 0;
          result.closure_detected = /Канал больше не принимает и не публикует вакансии|канал закрыт и|работа канала остановлена/i.test(clean(feed));
        } catch (e) { result.feed_error = e.message; }
      }
      console.log(`${i + 1}/${candidates.length} ${c.handle}: ${kind} | ${title} | ${result.latest_visible_post || '-'}`);
      return result;
    } catch (e) {
      console.log(`${i + 1}/${candidates.length} ${c.handle}: ERROR ${e.message}`);
      return { ...c, kind: 'error', error: e.message, checked_on: '2026-09-29' };
    }
  });
  await fs.writeFile(path.join(root, 'verified.json'), JSON.stringify(results, null, 2));
  const totals = {};
  for (const r of results) totals[r.kind] = (totals[r.kind] || 0) + 1;
  console.log(JSON.stringify(totals));
} else {
  console.log('Usage: node collect.mjs harvest | verify');
}
