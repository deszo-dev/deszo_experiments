import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

import { dataRoot as workspace, exportRoot, binary, catalogDir } from './paths.mjs';

const runRoot = path.join(exportRoot, '_bulk_jobs_2026-09-29');
const manifestPath = path.join(runRoot, 'manifest.json');
const settingsPath = path.join(runRoot, 'settings.json');
const catalogPath = path.join(catalogDir, 'telegram_job_channels.json');
const storage = path.join(workspace, 'sessions', 'bulk');
const common = ['--storage', 'type=bolt,path=' + storage, '--ns', 'default', '--limit', '1', '--threads', '1', '--delay', '2s', '--disable-progress-ps'];
const mode = process.argv[2] || 'status';
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const stamp = () => new Date().toISOString();
const terminal = new Set(['completed','same_peer','inaccessible','unavailable','failed']);
const allowedStatuses = new Set(['recent_visible_posts','older_visible_posts','freshness_unknown','job_chat']);
const priority = ['frontend','it','python','backend','java','go','dotnet','cpp','php','mobile','qa','devops','security','data','analytics','gamedev','enterprise','management','junior','companies','remote','regional','web3','design','marketing','writing','freelance','other'];
let state;
let writeTail = Promise.resolve();

function inside(root, target) {
  const base = path.resolve(root);
  const resolved = path.resolve(target);
  if (resolved !== base && !resolved.toLowerCase().startsWith((base + path.sep).toLowerCase())) throw new Error('Path outside intended output directory');
  return resolved;
}
function safeName(value) {
  let result = String(value).replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').trim().replace(/[. ]+$/g, '');
  if (!result) result = 'channel';
  if (/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(result)) result = '_' + result;
  return result.slice(0,72).replace(/[. ]+$/g, '') || 'channel';
}
function decodeJson(text) {
  const clean = text.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '').trim();
  try { return JSON.parse(clean); } catch {}
  const starts = [...clean.matchAll(/[\[{]/g)].map(match => match.index);
  for (const start of starts) {
    try { return JSON.parse(clean.slice(start)); } catch {}
  }
  throw new Error('Command did not return valid JSON');
}
function errorType(text) {
  const value = text.toLowerCase();
  if (/not authorized|auth_key_unregistered|session_revoked|session_expired|auth_key_duplicated/.test(value)) return 'needs_login';
  if (/flood|too many requests/.test(value)) return 'rate_limited';
  if (/channel_private|chat_forbidden|channel invalid|channel_invalid|not accessible|peer_id_invalid|chat_admin_required/.test(value)) return 'inaccessible';
  if (/username_not_occupied|username_invalid|resolve.*not found|no.*username/.test(value)) return 'unavailable';
  return 'failed';
}
function tally() {
  const counts = {};
  for (const item of state.items) counts[item.status] = (counts[item.status] || 0) + 1;
  return {
    run_status: state.status, total: state.items.length, counts,
    messages: state.items.filter(item=>item.status==='completed').reduce((n,item)=>n+(item.messages||0),0),
    exported_bytes: state.items.filter(item=>item.status==='completed').reduce((n,item)=>n+(item.bytes||0),0),
    current: state.items.find(item=>item.status==='running')?.handle || null,
    updated_at: state.updated_at,
  };
}
function report() {
  const result = tally();
  const prefix = '';
  const lines = [
    '# Выгрузка Telegram-источников работы',
    '',
    'Очередь: ' + state.items.length + ' источников (339 каналов и 77 чатов).',
    '',
    'Состояние: ' + state.status + '. Обновлено: ' + state.updated_at + '.',
    '',
    'Скачано: ' + (result.counts.completed||0) + '; тот же Telegram peer уже скачан: ' + (result.counts.same_peer||0) + '; недоступно: ' + ((result.counts.inaccessible||0)+(result.counts.unavailable||0)) + '; ошибки: ' + (result.counts.failed||0) + '; ожидают: ' + (result.counts.queued||0) + '.',
    '',
    'Сообщений в готовых выгрузках: ' + result.messages.toLocaleString('ru-RU') + '.',
    '',
    'История сообщений сохраняется в минимальном JSON-формате tdl. Старые выгрузки не перезаписываются. Если есть прежняя история, к ней добавляется новая с обновлением пересекающегося диапазона ID. Это объединённый локальный архив, а не точная синхронизация удалённых из Telegram сообщений.',
    '',
    'Автоматические подписки, вступления, отправка сообщений и выгрузка участников не выполняются. Недоступные источники остаются в отчёте.',
    '',
    'Вложения: ' + (state.media_mode || 'pending') + '. Параметры: [settings.json](' + prefix + 'settings.json). Минимальный резерв свободного места: 5 GiB.',
    '',
    '[manifest.json](' + prefix + 'manifest.json) содержит статус и путь каждого источника.',
    '',
    '| Источник | Тип | Статус | Сообщений | История |',
    '|---|---|---|---:|---|',
  ];
  for (const item of state.items) {
    const file = item.output_file ? '[JSON](' + path.relative(runRoot, item.output_file).replace(/\\/g,'/') + ')' : '—';
    lines.push('| [@' + item.handle + '](https://t.me/' + item.handle + ') | ' + item.kind + ' | ' + item.status + ' | ' + (item.messages ?? item.progress_messages ?? '—') + ' | ' + file + ' |');
  }
  lines.push('', 'Ошибки и паузы:');
  for (const item of state.items.filter(item=>item.error || item.wait_until)) {
    lines.push('- @' + item.handle + ': ' + (item.error || '') + (item.wait_until ? ' Ожидание до ' + item.wait_until : ''));
  }
  return lines.join('\n') + '\n';
}
async function save() {
  state.updated_at = stamp();
  const snapshot = JSON.stringify(state,null,2) + '\n';
  const markdown = report();
  writeTail = writeTail.then(async () => {
    const partial = inside(runRoot, manifestPath + '.part');
    await fs.writeFile(partial, snapshot);
    await fs.rename(partial, manifestPath);
    await fs.writeFile(inside(runRoot,path.join(runRoot,'progress.md')),markdown);
  });
  await writeTail;
}
async function runCommand(args, { logPath, onProgress, keepAll = false } = {}) {
  return new Promise((resolve,reject) => {
    const child = spawn(binary,[...common,...args],{cwd:workspace,windowsHide:true,stdio:['ignore','pipe','pipe']});
    let tail = '';
    let pendingLog = Promise.resolve();
    const collect = chunk => {
      const text = chunk.toString('utf8');
      tail = keepAll ? tail + text : (tail + text).slice(-18000);
      if (logPath) pendingLog = pendingLog.then(()=>fs.appendFile(inside(runRoot,logPath),chunk));
      const matches = [...text.matchAll(/\[(\d+) in [^\]]+\]/g)];
      if (matches.length && onProgress) onProgress(Number(matches.at(-1)[1]));
    };
    child.stdout.on('data',collect);
    child.stderr.on('data',collect);
    child.on('error',reject);
    child.on('close',async code=>{
      try { await pendingLog; resolve({code,output:tail,pid:child.pid}); } catch(error) {reject(error);}
    });
  });
}
async function capture(args) {
  const result = await runCommand(args,{keepAll:true});
  if (result.code !== 0) {
    const type = errorType(result.output);
    throw new Error(type + ': ' + result.output.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'').slice(-1600));
  }
  return decodeJson(result.output);
}
async function existingPaths() {
  const found = {};
  const entries = await fs.readdir(exportRoot,{withFileTypes:true}).catch(error => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  for (const directory of entries) {
    if (!directory.isDirectory() || directory.name.startsWith('_bulk_')) continue;
    const match = directory.name.match(/__(-?\d+)(?:__|$)/);
    if (!match) continue;
    const file = inside(exportRoot,path.join(exportRoot,directory.name,'tdl-export.json'));
    try {
      const stat = await fs.stat(file);
      const key = match[1].replace(/^-100/,'');
      if (!found[key] || stat.mtimeMs > found[key].mtime_ms) found[key] = {file,bytes:stat.size,mtime_ms:stat.mtimeMs};
    } catch {}
  }
  return found;
}
async function summarizeFile(file) {
  const data = JSON.parse(await fs.readFile(file,'utf8'));
  if (!Array.isArray(data.messages) || !data.id) throw new Error('Not a valid tdl message export');
  let maxId=0, minId=Infinity, minDate=Infinity, maxDate=0;
  for (const message of data.messages) {
    maxId=Math.max(maxId,Number(message.id)||0); minId=Math.min(minId,Number(message.id)||Infinity);
    minDate=Math.min(minDate,Number(message.date)||Infinity); maxDate=Math.max(maxDate,Number(message.date)||0);
  }
  const metadata={peer_id:String(data.id),messages:data.messages.length,max_id:maxId,min_id:Number.isFinite(minId)?minId:null,min_date:Number.isFinite(minDate)?minDate:null,max_date:maxDate||null};
  return metadata;
}
async function selectSources() {
  const catalog = JSON.parse(await fs.readFile(catalogPath, 'utf8'));
  const selected = catalog.records.filter(item => allowedStatuses.has(item.status));
  if (selected.length !== 416) throw new Error('Unexpected selection size for the September jobs catalog');
  return selected;
}

async function prepare() {
  await fs.mkdir(storage, {recursive:true});
  await fs.mkdir(runRoot,{recursive:true});
  try {
    state=JSON.parse(await fs.readFile(manifestPath,'utf8'));
    console.log(JSON.stringify(tally(),null,2)); return;
  } catch(error) { if(error.code!=='ENOENT')throw error; }
  const selected = await selectSources();
  const wanted=new Set(selected.map(item=>item.handle.toLowerCase()));
  const dialogs=await capture(['chat','ls','--output','json']);
  if(!Array.isArray(dialogs))throw new Error('Expected dialogs array');
  const matches=dialogs.filter(item=>item.username && wanted.has(item.username.toLowerCase()));
  const byHandle=new Map(matches.map(item=>[item.username.toLowerCase(),item]));
  const old=await existingPaths();
  const oldMeta={};
  for(const match of matches) {
    const key=String(match.id);
    if(old[key]) {
      const metadata=await summarizeFile(old[key].file);
      oldMeta[key]={...old[key],...metadata};
      if(global.gc)global.gc();
    }
  }
  selected.sort((a,b)=>{
    if(a.kind!==b.kind)return a.kind==='channel'?-1:1;
    const ia=priority.indexOf(a.category),ib=priority.indexOf(b.category);
    return ia-ib || (b.latest_visible_post||'').localeCompare(a.latest_visible_post||'') || a.handle.toLowerCase().localeCompare(b.handle.toLowerCase());
  });
  state={
    schema_version:1,created_at:stamp(),updated_at:stamp(),status:'prepared',
    session_namespace:'default',session_storage:'sessions/bulk',
    media_mode:'pending',no_auto_join:true,min_free_bytes:5*1024**3,
    cache_by_peer:oldMeta,
    items:selected.map(item=>{
      const dialog=byHandle.get(item.handle.toLowerCase());
      const cached=dialog ? oldMeta[String(dialog.id)] : null;
      return {
        handle:item.handle,title:item.title,kind:item.kind,category:item.category,source_url:item.url,status:'queued',
        peer_id:dialog?String(dialog.id):null,previous_file:cached?.file||null,
        previous_max_id:cached?.max_id||null,previous_messages:cached?.messages||null,
        attempts:0,
      };
    }),
  };
  await fs.mkdir(path.join(runRoot,'_work'),{recursive:true});
  await fs.mkdir(path.join(runRoot,'logs'),{recursive:true});
  try{await fs.writeFile(settingsPath,JSON.stringify({media:'pending',pause:false,min_free_gib:5,delay_between_sources_seconds:3},null,2)+'\n',{flag:'wx'});}catch(error){if(error.code!=='EEXIST')throw error;}
  await save();
  console.log(JSON.stringify({prepared:true,...tally(),session_catalog_matches:matches.length,cached_sources:Object.keys(oldMeta).length},null,2));
}
async function loadSettings() {
  const settings=JSON.parse(await fs.readFile(settingsPath,'utf8'));
  if(!['pending','none','pdf','all'].includes(settings.media))throw new Error('Invalid media setting');
  return settings;
}
async function diskFree() {
  try{const info=await fs.statfs(runRoot);return Number(info.bavail)*Number(info.bsize);}catch{return null;}
}
async function publish(item,partial,old) {
  const data=JSON.parse(await fs.readFile(partial,'utf8'));
  if(!Array.isArray(data.messages)||!data.id)throw new Error('Invalid completed export');
  const id=String(data.id);
  const duplicate=state.items.find(other=>other!==item && other.status==='completed' && other.peer_id===id);
  if(duplicate) {
    item.status='same_peer';item.peer_id=id;item.output_file=duplicate.output_file;item.messages=duplicate.messages;item.canonical_handle=duplicate.handle;return;
  }
  const original=old[id]?.file || (item.previous_file && inside(exportRoot,item.previous_file));
  let messages=data.messages;
  let oldCount=0,newCount=messages.length;
  if(original) {
    const previous=JSON.parse(await fs.readFile(original,'utf8'));
    if(String(previous.id)!==id || !Array.isArray(previous.messages))throw new Error('Cached export peer does not match current peer');
    const map=new Map(previous.messages.map(message=>[Number(message.id),message]));
    oldCount=map.size;
    let added=0;
    for(const message of data.messages) {
      if(!map.has(Number(message.id)))added++;
      map.set(Number(message.id),message);
    }
    messages=[...map.values()].sort((a,b)=>Number(b.id)-Number(a.id));
    newCount=added;
    item.archive_mode='previous_plus_update';
  } else {
    item.archive_mode='full_accessible_history';
  }
  const folder=inside(runRoot,path.join(runRoot,safeName(item.title)+'__'+id));
  await fs.mkdir(folder,{recursive:true});
  const output=inside(runRoot,path.join(folder,'tdl-export.json'));
  try{await fs.access(output);throw new Error('Output file already exists; refusing overwrite');}catch(error){if(error.code!=='ENOENT')throw error;}
  const temp=inside(runRoot,output+'.part');
  // This is generated export data, not an authored source file.
  const handle=await fs.open(temp,'wx');
  try {
    let buffer='{"id":'+JSON.stringify(data.id)+',"messages":[\n';
    for(let index=0;index<messages.length;index++) {
      buffer+=(index?',\n':'')+JSON.stringify(messages[index]);
      if(buffer.length>=128*1024){await handle.write(buffer);buffer='';}
    }
    await handle.write(buffer+'\n]}\n');
  } finally {await handle.close();}
  await fs.rename(temp,output);
  item.peer_id=id;item.output_file=output;item.messages=messages.length;
  item.previous_messages=oldCount||item.previous_messages||null;item.new_messages=newCount;
  item.bytes=(await fs.stat(output)).size;item.status='completed';item.completed_at=stamp();item.progress_messages=null;
  item.pdf_candidates=messages.filter(message=>/\.pdf$/i.test(message.file||'')).length;
  item.media_candidates=messages.filter(message=>message.file).length;
  await fs.writeFile(path.join(folder,'source.json'),JSON.stringify({
    username:item.handle,source_url:item.source_url,exported_at:item.completed_at,
    archive_mode:item.archive_mode,previous_file:original||null,messages:item.messages,new_messages:item.new_messages,
    contains_binary_attachments:false,
  },null,2)+'\n');
  if(global.gc)global.gc();
}
async function execute() {
  state=JSON.parse(await fs.readFile(manifestPath,'utf8'));
  const lock=inside(runRoot,path.join(runRoot,'worker.lock'));
  try{const prior=JSON.parse(await fs.readFile(lock,'utf8'));try{process.kill(prior.pid,0);throw new Error('A worker is already running');}catch(error){if(error.code!=='ESRCH')throw error;}await fs.unlink(lock);}catch(error){if(error.code!=='ENOENT')throw error;}
  await fs.writeFile(lock,JSON.stringify({pid:process.pid,started_at:stamp(),script:fileURLToPath(import.meta.url)})+'\n',{flag:'wx'});
  const old=await existingPaths();
  for(const item of state.items)if(item.status==='running')item.status='queued';
  state.status='running';state.worker_pid=process.pid;await save();
  const heartbeat=setInterval(()=>{save().catch(error=>console.error('Heartbeat:',error.message));},15000);
  try {
    for(const item of state.items) {
      if(terminal.has(item.status))continue;
      const settings=await loadSettings();
      state.media_mode=settings.media;
      if(settings.pause){state.status='paused';await save();return;}
      const free=await diskFree();
      if(free!==null && free<Math.max(5,Number(settings.min_free_gib)||5)*1024**3){state.status='paused_low_disk';state.free_bytes=free;await save();return;}
      const partial=inside(runRoot,path.join(runRoot,'_work',item.handle+'.'+Date.now()+'.json.part'));
      const log=inside(runRoot,path.join(runRoot,'logs',item.handle+'.log'));
      item.status='running';item.started_at=stamp();item.attempts++;item.progress_messages=0;delete item.error;
      const args=['chat','export','--chat','@'+item.handle,'--all','--with-content','--output',partial];
      if(item.previous_file && item.previous_max_id) {
        const first=Math.max(1,item.previous_max_id-2000);
        args.push('--type','id','--input',first+',2147483647');item.update_from_id=first;
      }
      await save();
      console.log(stamp()+' START @'+item.handle+(item.update_from_id?' update ID >= '+item.update_from_id:' full'));
      const result=await runCommand(args,{logPath:log,onProgress:count=>{item.progress_messages=count;}});
      if(result.code===0) {
        try{await publish(item,partial,old);console.log(stamp()+' DONE @'+item.handle+' '+item.messages+' messages, '+item.new_messages+' added');}
        catch(error){item.status='failed';item.error='Output validation/publishing failed: '+error.message;}
      } else {
        const type=errorType(result.output);
        item.error=result.output.replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'').slice(-1800);
        if(type==='needs_login'){item.status='queued';state.status='needs_login';await save();return;}
        if(type==='rate_limited') {
          const match=result.output.match(/FLOOD_WAIT[_ ](\d+)|wait of (\d+) seconds|wait (\d+)(?:s| sec)/i);
          const seconds=Number(match?.[1]||match?.[2]||match?.[3])||900;
          item.status='queued';item.wait_until=new Date(Date.now()+(seconds+5)*1000).toISOString();state.status='waiting_telegram';await save();
          console.log(stamp()+' RATE WAIT '+seconds+' seconds');
          if(item.attempts>=3)return;
          await wait((seconds+5)*1000);state.status='running';
          // Leave this item queued for a later pass, rather than bypassing rate limits.
        } else {item.status=type;console.log(stamp()+' '+type.toUpperCase()+' @'+item.handle);}
      }
      await save();
      await wait(Math.max(3,Number(settings.delay_between_sources_seconds)||3)*1000);
    }
    state.status=state.items.some(item=>item.status==='queued')?'retry_needed':'history_completed';
    await save();
    console.log(JSON.stringify(tally(),null,2));
  } finally {
    clearInterval(heartbeat);await writeTail;
    await fs.unlink(lock);
  }
}
if (mode === 'check') {
  // Offline preflight — leave any real queue, sessions and network untouched.
  await fs.access(binary);
  const items = await selectSources();
  console.log(JSON.stringify({mode, sources:items.length, channels:items.filter(i=>i.kind==='channel').length,
    groups:items.filter(i=>i.kind==='group').length, cached_peers:Object.keys(await existingPaths()).length}));
} else if(mode==='plan')await prepare();
else if(mode==='run')await execute();
else if(mode==='status') {
  try {
    state=JSON.parse(await fs.readFile(manifestPath,'utf8'));
    console.log(JSON.stringify(tally(),null,2));
  } catch(error) {
    if(error.code !== 'ENOENT') throw error;
    console.log(JSON.stringify({run_status:'not_prepared'}));
  }
} else if(mode==='mark-user-stop') {
  state=JSON.parse(await fs.readFile(manifestPath,'utf8'));
  const settings=await loadSettings();
  const item=state.items.find(entry=>entry.handle===process.argv[3]);
  if(state.status!=='paused'||!settings.pause||!item||item.kind!=='group'||item.status!=='failed'||item.error) {
    throw new Error('Cannot mark an export as stopped by the user unless the queue is paused and that group was just interrupted.');
  }
  item.status='interrupted_by_user';
  item.stopped_at=stamp();
  item.progress_messages=null;
  delete item.error;
  state.stop_reason='chat_downloads_stopped_by_user';
  await save();
  console.log(JSON.stringify(tally(),null,2));
} else throw new Error('Use check, plan, run, status or mark-user-stop');
