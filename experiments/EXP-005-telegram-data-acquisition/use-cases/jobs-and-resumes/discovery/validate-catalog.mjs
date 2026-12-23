import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { catalogDir as root } from '../../../scripts/paths.mjs';

await fs.mkdir(root, { recursive: true });
const data = JSON.parse(await fs.readFile(path.join(root, 'telegram_job_channels.json'), 'utf8'));
const summary = data.metadata;
const records = data.records;
const report = await fs.readFile(path.join(root, 'telegram_job_channels.md'), 'utf8');
assert.equal(records.length, summary.candidate_addresses);
assert.equal(new Set(records.map(row => row.handle.toLowerCase())).size, records.length);
assert.equal(Object.values(summary.status_counts).reduce((a,b) => a+b,0), records.length);
assert.equal(summary.job_channels, summary.job_channels_with_recent_visible_posts + summary.job_channels_with_older_visible_posts + summary.job_channels_without_visible_post_date);
assert.equal(summary.category_counts.reduce((n,row) => n+row.channels,0), summary.job_channels);
assert.equal(summary.category_counts.reduce((n,row) => n+row.chats,0), summary.job_chats);
assert(!report.includes('turn35view') && !report.includes('cite'));
assert(!report.includes('](./'), 'Use absolute local artifact links');
for (const record of records) {
  assert(new URL(record.url).hostname === 't.me');
  assert(report.includes('[' + record.username + '](' + record.url + ')'), 'Missing report row: ' + record.handle);
  assert(!record.latest_visible_post || record.latest_visible_post <= summary.checked_on, 'Unexpected future date: ' + record.handle);
  if (record.status === 'recent_visible_posts') {
    assert.equal(record.kind, 'channel');
    assert(record.latest_visible_post >= summary.recent_window_start);
  }
  if (record.status === 'job_chat') assert.equal(record.kind, 'group');
  assert(!Object.hasOwn(record,'description'), 'Do not deliver copied long descriptions');
}
const accepted = new Set(['recent_visible_posts','older_visible_posts','freshness_unknown']);
const tests = [
  ['channels.txt', records.filter(row => row.kind==='channel' && accepted.has(row.status))],
  ['channels_recent.txt', records.filter(row => row.status==='recent_visible_posts')],
  ['channels_older.txt', records.filter(row => row.status==='older_visible_posts')],
  ['job_chats.txt', records.filter(row => row.status==='job_chat')],
  ['career_resources.txt', records.filter(row => row.status==='career_resource')],
];
for (const [file, expected] of tests) {
  const content = await fs.readFile(path.join(root,file),'utf8');
  const actual = content.trim().split('\n').filter(Boolean);
  assert.equal(actual.length,expected.length,file);
  assert.equal(new Set(actual.map(url=>url.toLowerCase())).size,actual.length,file+' duplicate');
  assert.deepEqual(new Set(actual),new Set(expected.map(row=>row.url)),file+' content');
}
const itList = (await fs.readFile(path.join(root,'channels_it_recent.txt'),'utf8')).trim().split('\n');
const recentUrls = new Set(records.filter(row=>row.status==='recent_visible_posts').map(row=>row.url));
assert(itList.every(url=>recentUrls.has(url)));
const aliases = JSON.parse(await fs.readFile(path.join(root,'alias-check.json'),'utf8'));
const a = aliases.find(row=>row.handle==='young_relocate');
const b = aliases.find(row=>row.handle==='opento_relocate');
assert.deepEqual(a.dates,b.dates);
assert.deepEqual(a.post_texts,b.post_texts);
assert.deepEqual(a.posts.map(post=>post.split('/')[1]),b.posts.map(post=>post.split('/')[1]));
console.log(JSON.stringify({
  validation:'PASS', candidate_addresses:records.length, job_channels:summary.job_channels,
  recent_channels:summary.job_channels_with_recent_visible_posts, job_chats:summary.job_chats,
  technical_recent_list:itList.length, report_lines:report.split('\n').length, report_bytes:Buffer.byteLength(report),
},null,2));
