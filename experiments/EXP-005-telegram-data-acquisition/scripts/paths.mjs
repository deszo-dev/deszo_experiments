import path from 'node:path';
import { fileURLToPath } from 'node:url';

const experiment = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const home = process.env.TG_DATA_DIR || path.join(experiment, '.local');
if (!path.isAbsolute(home)) throw new Error('TG_DATA_DIR must be an absolute path');
export const dataRoot = path.resolve(home);
export const catalogDir = path.join(dataRoot, 'research', 'telegram_jobs_2026-09-29');
export const exportRoot = path.join(dataRoot, 'tg_chats');
export const binary = path.join(dataRoot, 'runtime', 'tdl', 'bin', 'tdl.exe');
