import fs from 'node:fs/promises';
import path from 'node:path';
import { dataRoot } from '../../../scripts/paths.mjs';
import { DatabaseSync } from 'node:sqlite';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const legacy = process.argv.includes('--legacy-only');
const outputDir = path.join(dataRoot, 'generated', legacy ? 'legacy-csv' : 'batch-csv');
const dbPath = path.join(dataRoot, 'databases', legacy ? 'job_vacancies_legacy.sqlite' : 'job_vacancies.sqlite');
const remoteMiddleSenior = process.argv.includes('--remote-middle-senior');
const monthArg = process.argv.find(arg => /^--month=2026-(08|09)$/u.test(arg));
const month = monthArg?.slice('--month='.length);
if (month && !remoteMiddleSenior) throw new Error('Monthly export requires --remote-middle-senior');
const outputPath = path.join(outputDir, month
  ? `react_node_remote_middle_senior_${month}.csv`
  : remoteMiddleSenior
    ? 'react_node_remote_middle_senior_last_7_days_2026-09-30.csv'
    : 'react_node_vacancies_last_7_days_2026-09-30.csv');
const dryRun = process.argv.includes('--dry-run');
// Reuse the previous export's exact seven-day window for a strict subset.
const asOf = month
  ? new Date(Date.UTC(2026, Number(month.slice(5)), 1) - 1)
  : remoteMiddleSenior ? new Date('2026-09-30T08:46:51.477Z') : new Date();
const cutoff = month
  ? new Date(`${month}-01T00:00:00.000Z`)
  : new Date(asOf.getTime() - 7 * 24 * 60 * 60 * 1000);
const cutoffEpoch = Math.floor(cutoff.getTime() / 1000);
const asOfEpoch = Math.floor(asOf.getTime() / 1000);
const cutoffDate = cutoff.toISOString().slice(0, 10);
const asOfDate = asOf.toISOString().slice(0, 10);

const positiveSkills = ['React', 'Next.js', 'Node.js', 'NestJS', 'Express.js'];
const excludedSkills = ['Python', 'PHP', 'C#', 'Java', 'Go'];
const placeholders = values => values.map(() => '?').join(', ');

const db = new DatabaseSync(dbPath, { readOnly: true });
const complete = db.prepare("SELECT value FROM metadata WHERE key='build_complete'").get();
if (complete?.value !== '1') throw new Error('Vacancy database is not complete');

const sql = `
SELECT v.message_id, v.vacancy_published_date, v.original_published_date,
       v.date_source, v.role_title, v.employer, v.seniority, v.work_format,
       v.location, v.salary_raw, v.confidence, m.posted_at, m.post_url,
       m.body, s.handle AS channel_handle, s.title AS channel_title
FROM vacancies AS v
JOIN messages AS m ON m.id = v.message_id
JOIN sources AS s ON s.peer_id = m.source_id
WHERE v.vacancy_published_date BETWEEN ? AND ?
  AND (v.date_source = 'original_text' OR m.posted_at BETWEEN ? AND ?)
  AND (
      EXISTS (
          SELECT 1 FROM vacancy_skills AS vs
          JOIN skills AS sk ON sk.id = vs.skill_id
          WHERE vs.message_id = v.message_id AND sk.name IN (${placeholders(positiveSkills)})
      )
      OR m.body LIKE '%express%'
  )
  AND NOT EXISTS (
      SELECT 1 FROM vacancy_skills AS vs
      JOIN skills AS sk ON sk.id = vs.skill_id
      WHERE vs.message_id = v.message_id AND sk.name IN (${placeholders(excludedSkills)})
  )
${remoteMiddleSenior ? "  AND v.work_format = 'remote'\n  AND v.seniority IN ('middle', 'senior')" : ''}
ORDER BY v.vacancy_published_date DESC, m.posted_at DESC, v.message_id DESC`;
const candidates = db.prepare(sql).all(
  cutoffDate, asOfDate, cutoffEpoch, asOfEpoch,
  ...positiveSkills, ...excludedSkills,
);
const matchingSkillsSql = `
SELECT sk.name FROM vacancy_skills AS vs
JOIN skills AS sk ON sk.id = vs.skill_id
WHERE vs.message_id = ? AND sk.name IN (${placeholders(positiveSkills)})
ORDER BY sk.name`;
const matchingSkillsStmt = db.prepare(matchingSkillsSql);
const expressToken = /(?<![\p{L}\p{N}_])express(?:\.js|js)?(?![\p{L}\p{N}_])/iu;
const expressContext = /node|nest|back[ -]?end|stack|стек|framework|фреймворк|технолог|skills|навыки|api|javascript|typescript|mongodb|react/iu;
const hasBareExpressTech = body => {
  const lines = body.split(/\r?\n/u);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!expressToken.test(line)) continue;
    if (/express(?:\.js|js)/iu.test(line)) return true;
    const context = lines.slice(Math.max(0, i - 1), Math.min(lines.length, i + 2)).join(' ');
    if (expressContext.test(context) || /^[\s*#\-•]*Express\b/u.test(line)) return true;
  }
  return false;
};

// Canonical Go is deliberately conservative in the main database. Catch a
// bare "Go" used as a technology in stack/requirements lines for this export.
const bareGoPatterns = [
  /#go\b/iu,
  /(?<![\p{L}\p{N}_])Go(?=\s*(?:[,/|+()]|(?:developer|engineer|разработчик|lang)\b))/u,
  /(?:стек|stack|skills|навыки|технологии)[^\n]{0,120}(?<![\p{L}\p{N}_])Go(?![\p{L}\p{N}_])/iu,
  // Also catch standalone Go in phrases such as "Rust or Go".
  /(?<![\p{L}\p{N}_])Go(?![\p{L}\p{N}_])/u,
];
const hasBareGo = body => bareGoPatterns.some(pattern => pattern.test(body));
const rows = [];
let excludedBareGo = 0;
let excludedNoPositiveSkill = 0;
for (const row of candidates) {
  const matchedSkills = matchingSkillsStmt.all(row.message_id, ...positiveSkills).map(s => s.name);
  if (hasBareExpressTech(row.body) && !matchedSkills.includes('Express.js')) matchedSkills.push('Express.js');
  if (matchedSkills.length === 0) {
    excludedNoPositiveSkill++;
    continue;
  }
  if (hasBareGo(row.body)) {
    excludedBareGo++;
    continue;
  }
  rows.push({ ...row, matchedSkills: matchedSkills.sort() });
}

console.log(JSON.stringify({
  asOfUtc: asOf.toISOString(),
  cutoffUtc: cutoff.toISOString(),
  candidates: candidates.length,
  excludedNoPositiveSkill,
  excludedBareGo,
  outputRows: rows.length,
  outputPath,
}));
if (dryRun) {
  db.close();
  process.exit(0);
}

const contactStmt = db.prepare(`
SELECT kind, value, priority FROM contacts
WHERE message_id = ?
ORDER BY priority DESC, kind, value`);

const mskParts = new Intl.DateTimeFormat('en-US', {
  timeZone: 'Europe/Moscow', hourCycle: 'h23',
  year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', second: '2-digit',
});
const formatMoscow = epoch => {
  const parts = Object.fromEntries(mskParts.formatToParts(new Date(epoch * 1000)).map(p => [p.type, p.value]));
  return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
};
const safeText = value => {
  if (value == null) return '';
  const text = String(value);
  return /^[\s\uFEFF]*[=+\-@]/u.test(text) ? `'${text}` : text;
};
const contactText = contact => `${contact.kind}: ${contact.value}`;

const headers = [
  'vacancy_id', 'vacancy_date', 'date_source', 'original_vacancy_date',
  'posted_at_utc', 'posted_at_moscow', 'matched_stack', 'role_title',
  'employer', 'seniority', 'work_format', 'location', 'salary_raw',
  'application_contacts', 'other_contacts', 'post_url', 'channel_handle',
  'channel_title', 'confidence', 'vacancy_text',
];
const matrix = [headers];
for (const row of rows) {
  const contacts = contactStmt.all(row.message_id);
  const priorityContacts = contacts.filter(c => c.priority >= 3).map(contactText);
  const otherContacts = contacts.filter(c => c.priority < 3).map(contactText);
  matrix.push([
    row.message_id,
    row.vacancy_published_date ?? '',
    row.date_source,
    row.original_published_date ?? '',
    new Date(row.posted_at * 1000).toISOString(),
    formatMoscow(row.posted_at),
    row.matchedSkills.join(', '),
    safeText(row.role_title),
    safeText(row.employer),
    row.seniority ?? '',
    row.work_format ?? '',
    safeText(row.location),
    safeText(row.salary_raw),
    safeText(priorityContacts.join(' | ')),
    safeText(otherContacts.join(' | ')),
    row.post_url ?? '',
    row.channel_handle ?? '',
    safeText(row.channel_title),
    row.confidence,
    safeText(row.body),
  ]);
}
db.close();

await fs.mkdir(outputDir, {recursive:true});
if (process.argv.includes('--preview-only')) {
  // Optional preview can use an installed package or a runtime supplied via NODE_PATH.
  const entry = createRequire(import.meta.url).resolve('@oai/artifact-tool');
  const { Workbook } = await import(pathToFileURL(entry).href);
  const workbook = Workbook.create();
  const sheet = workbook.worksheets.add('Vacancies');
  for (let start = 0; start < matrix.length; start += 250) {
    const block = matrix.slice(start, start + 250);
    sheet.getRangeByIndexes(start, 0, block.length, headers.length).values = block;
  }
  sheet.getRange('A1:G1').format = {
    fill: '#1F4E78', font: { name: 'Arial', bold: true, color: '#FFFFFF' },
  };
  for (const [column, width] of [
    ['A', 16], ['B', 18], ['C', 19], ['D', 23],
    ['E', 27], ['F', 24], ['G', 20],
  ]) {
    sheet.getRange(`${column}1:${column}${Math.min(matrix.length, 8)}`).format.columnWidth = width;
  }
  if (matrix.length > 1) {
    sheet.getRange(`E2:E${matrix.length}`).setNumberFormat('yyyy-mm-dd hh:mm:ss');
  }

  const preview = await workbook.render({
    sheetName: 'Vacancies', range: 'A1:G8', scale: 1.5, format: 'png',
  });
  const previewPath = path.join(outputDir, 'preview_react_node_vacancies.png');
  await fs.writeFile(previewPath, new Uint8Array(await preview.arrayBuffer()));
  console.log(JSON.stringify({ preview: previewPath }));
  process.exit(0);
}

const csvCell = value => {
  const text = value == null ? '' : value instanceof Date ? value.toISOString() : String(value);
  return /[",\r\n]/u.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
};
const csv = '\uFEFF' + matrix.map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
await fs.writeFile(outputPath, csv, 'utf8');
console.log(JSON.stringify({ saved: outputPath, rows: matrix.length - 1, bytes: Buffer.byteLength(csv, 'utf8') }));
