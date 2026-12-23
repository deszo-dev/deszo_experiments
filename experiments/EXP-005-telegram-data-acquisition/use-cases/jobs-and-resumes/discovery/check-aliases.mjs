import fs from 'node:fs/promises';
import path from 'node:path';
import { catalogDir as root } from '../../../scripts/paths.mjs';

await fs.mkdir(root, { recursive: true });
const result = [];
for (const handle of ['young_relocate', 'opento_relocate', 'nodejsjobsfeed', 'nodejs_jobs_feed']) {
  await new Promise(resolve => setTimeout(resolve, 1800));
  try {
    const response = await fetch(`https://t.me/s/${handle}`, { signal: AbortSignal.timeout(25000) });
    const html = await response.text();
    const record = {
      handle,
      username_header: html.match(/tgme_channel_info_header_username[\s\S]{0,140}/)?.[0],
      posts: [...html.matchAll(/data-post="([^"]+)"/g)].map(match => match[1]),
      peer_fields: [...html.matchAll(/(?:data-peer|data-channel|channel_id|peer_id)[^\r\n<]{0,120}/g)].map(match => match[0]),
      telegram_resolve: [...new Set([...html.matchAll(/tg:\/\/resolve\?[^"<]+/g)].map(match => match[0]))],
      dates: [...html.matchAll(/<time[^>]+datetime="([^"]+)"/g)].map(match => match[1]),
      post_texts: [...html.matchAll(/<div class="tgme_widget_message_text[^>]*>([\s\S]*?)<\/div>/g)].map(match => match[1].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0,220)),
    };
    result.push(record);
    console.log(JSON.stringify(record));
  } catch (error) {
    result.push({ handle, error: error.message });
    console.log(`${handle}: ${error.message}`);
  }
}
await fs.writeFile(path.join(root, 'alias-check.json'), JSON.stringify(result, null, 2));
