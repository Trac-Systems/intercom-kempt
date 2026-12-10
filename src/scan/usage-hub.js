import { short } from '../findings.js';
import { cleanLabel } from './usage-paths.js';

const MAX_APPS = 100;
const MAX_APP_PIDS = 128;
const MAX_PID_SEEDS = 4096;
const pid = value => Number.isSafeInteger(value) && value > 0 && value <= 2 ** 31;
const measurement = row => ({ measuring: row.measuring === true, partial: row.partial === true,
  bytes: Number.isSafeInteger(row.bytes) ? row.bytes : null,
  installBytes: Number.isSafeInteger(row.installBytes) ? row.installBytes : null,
  dataBytes: Number.isSafeInteger(row.dataBytes) ? row.dataBytes : null,
  measuredAt: typeof row.measuredAt === 'string' ? row.measuredAt.slice(0, 40) : Number.isSafeInteger(row.measuredAt) ? row.measuredAt : null });
const hubAppPrefix = 'hub-app:';
export const hubProgram = { id: 'agenthub', name: 'AgentHub' };

function appProgram(app) {
  if (typeof app?.id !== 'string' || !/^[\w.-]{1,100}$/u.test(app.id)) return null;
  const label = cleanLabel(app.name) || cleanLabel(app.id);
  if (!label) return null;
  return { id: hubAppPrefix + short(app.id), name: label + ' (AgentHub)' };
}

export async function readHubUsage(hub, source) {
  const row = { area: 'AgentHub apps', source };
  try {
    const data = hub?.available === false ? null : await hub?.apps();
    if (data == null) return { catalog: null, coverage: { ...row, state: 'unsupported',
      note: 'Shown when Kempt runs inside AgentHub 0.2.43 or newer.' } };
    if (data.hub && Array.isArray(data.apps)) {
      let remaining = MAX_PID_SEEDS - 1;
      const appsTotal = Math.max(data.apps.length, Number.isSafeInteger(data.total) ? data.total : 0);
      let partial = appsTotal > MAX_APPS;
      const apps = data.apps.slice(0, MAX_APPS).flatMap(app => {
        const program = appProgram(app);
        if (!program) return [];
        const supplied = Array.isArray(app.pids) ? app.pids : [];
        const pids = [...new Set(supplied.slice(0, MAX_APP_PIDS).filter(pid).slice(0, remaining))];
        remaining -= pids.length;
        partial ||= pids.length < supplied.length;
        return [{ app: { ...measurement(app), pids }, program }];
      });
      return { catalog: { hub: { ...measurement(data.hub), pid: pid(data.hub.pid) ? data.hub.pid : undefined }, apps, appsTotal },
        coverage: { ...row, state: partial ? 'skipped' : 'ok',
          note: partial ? 'Some apps or process IDs exceeded the AgentHub inventory limits.' : '' } };
    }
  } catch { /* A hub failure must leave local program measurements available. */ }
  return { catalog: null, coverage: { ...row, state: 'no-access', note: 'AgentHub could not provide its app list.' } };
}

export function withoutHubPrograms(inventory) {
  if (!Array.isArray(inventory?.programs)) return inventory;
  const programs = inventory.programs.filter(row => typeof row?.id === 'string' &&
    row.id !== hubProgram.id && !row.id.startsWith(hubAppPrefix));
  return programs.length === inventory.programs.length ? inventory :
    { ...inventory, programs, total: inventory.total - (inventory.programs.length - programs.length) };
}
