import { short } from '../findings.js';
import { cleanLabel } from './usage-paths.js';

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
      const apps = data.apps.flatMap(app => {
        const program = appProgram(app);
        return program ? [{ app, program }] : [];
      });
      return { catalog: { hub: data.hub, apps }, coverage: { ...row, state: 'ok', note: '' } };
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
