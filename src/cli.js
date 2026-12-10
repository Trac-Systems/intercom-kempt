import { listPage, namedPage } from './list-page.js';
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { homedir } from 'node:os';
import { join, resolve, win32 } from 'node:path';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { startApp, version } from './app.js';
import { client } from './client.js';
import { serveMcp } from './mcp.js';
import { INSTRUCTIONS } from './workflow-instructions.js';
import { workflowPrompts } from './workflow-prompts.js';
import { serve } from './server.js';
import { findingsPage, TOOLS } from './tools.js';
import { bytesLabel } from './finding-text.js';
import { windowsNodeProblem } from './private-file.js';

const help = `kempt start [--data DIR] [--port PORT]
kempt stop | status | health | open [--json --for agent-hub] | mcp [--for agent-hub] | verify | version
kempt check-in --agent NAME [--data DIR]
kempt scan [CHECK] [--data DIR] [--limit N] [--findings-cursor N] [--coverage-cursor N]
     one-off scan without the app running (prints findings and coverage as JSON)`;

function port(v) {
  if (v === undefined) return;
  const n = Number(v);
  if (!/^\d{1,5}$/u.test(v) || n < 0 || n > 65535) throw new Error('Invalid port');
  return n;
}

export async function openBrowser(url) {
  if (!/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/#ticket=[a-zA-Z0-9_-]{43}$/u.test(url)) throw new Error('Invalid dashboard URL');
  const windows = process.platform === 'win32';
  const [file, ...args] = windows
    ? [win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe'), '/d', '/v:off', '/c', 'start', '""', '"' + url + '"']
    : process.platform === 'darwin' ? ['/usr/bin/open', url] : ['xdg-open', url];
  await new Promise((done, fail) => {
    const child = spawn(file, args, windows ? { stdio: 'ignore', windowsHide: true, windowsVerbatimArguments: true } : { stdio: 'ignore', detached: true });
    child.once('error', fail);
    if (windows) child.once('exit', code => (code === 0 ? done() : fail(new Error('Could not open the browser'))));
    else child.once('spawn', () => { child.unref(); done(); });
  });
}

export function scanOutput(app, findingsArgs, coverageArgs = {}) {
  const { findings, total: findingsTotal, next: findingsNext, counts, truncated } = findingsPage(app.store, findingsArgs);
  const limit = coverageArgs.limit ?? 50;
  const runs = Object.fromEntries(Object.entries(app.runs).map(([id, run]) => [id, {
    ...run, coverage: run.coverage.slice(0, limit), coverageTruncated: run.coverageTotal > limit,
  }]));
  const allCoverage = app.coverage();
  const coverage = namedPage('coverage', listPage(allCoverage, coverageArgs));
  const coverageTotal = app.coverageSummary().total;
  return { findings, findingsTotal, findingsNext, counts, findingsTruncated: Boolean(truncated),
    ...coverage, coverageTotal, coverageTruncated: coverageTotal > allCoverage.length, runs };
}

export async function main(argv) {
  const { positionals: [command, arg], values } = parseArgs({ args: argv, allowPositionals: true, options: {
    data: { type: 'string' }, port: { type: 'string' }, for: { type: 'string' }, agent: { type: 'string' }, limit: { type: 'string' },
    'findings-cursor': { type: 'string' }, 'coverage-cursor': { type: 'string' }, help: { type: 'boolean' }, json: { type: 'boolean' } } });
  if (!command || values.help) { console.log(help); return; }
  const dataDir = resolve(values.data ?? process.env.KEMPT_DATA ?? join(homedir(), '.intercom-kempt'));
  const out = v => console.log(JSON.stringify(v));
  switch (command) {
    case 'start': {
      const problem = windowsNodeProblem(); if (problem) throw new Error(problem);
      const app = await startApp({ dataDir });
      let http;
      const stop = async () => { await http?.close(); await app.close(); process.exit(0); };
      http = await serve(app, { port: port(values.port) ?? 7461, dataDir, stop });
      process.once('SIGINT', stop); process.once('SIGTERM', stop);
      out({ running: true, port: http.port, version });
      return;
    }
    case 'scan': {
      const number = name => {
        if (values[name] === undefined) return;
        if (!/^\d+$/u.test(values[name])) throw new Error('Invalid --' + name);
        return Number(values[name]);
      };
      const findingsArgs = { limit: number('limit'), cursor: number('findings-cursor') };
      const coverageArgs = { limit: findingsArgs.limit, cursor: number('coverage-cursor') };
      listPage([], findingsArgs);
      listPage([], coverageArgs);
      const app = await startApp({ dataDir, noSchedule: true, scanners: arg ? [arg] : undefined });
      try {
        if (arg) await app.scan(arg); else await app.scanAll();
        out(scanOutput(app, findingsArgs, coverageArgs));
      } finally { await app.close(); }
      return;
    }
    case 'check-in': {
      const agent = values.agent?.trim();
      if (!agent || !/^[a-z0-9][a-z0-9 ._-]{0,59}$/iu.test(agent) || arg) throw new Error('Use kempt check-in --agent NAME');
      const request = client(dataDir);
      let recorded = false, status;
      try {
        await request('POST', 'tools/check_in', { name: agent, client: 'session-start', pid: process.ppid, workdir: process.cwd() });
        recorded = true;
        status = await request('GET', 'status');
      } catch { /* a missing local app must not interrupt the agent session */ }
      const counts = status?.counts;
      const lines = [
        recorded ? 'Kempt recorded a check-in for ' + agent + '.' : 'Kempt could not record a check-in for ' + agent + '.',
        status ? 'Machine check — ' + (status.verdict === 'ok' ? 'looks good' : 'needs attention') : 'Machine check unavailable.',
        counts ? 'Findings — ' + counts.alarm + ' alarms, ' + counts.warn + ' warnings' : 'Findings unavailable.',
        status ? 'Space available to set aside — ' + bytesLabel(status.reclaimable) : 'Set-aside estimate unavailable.',
        status ? 'Open agent tasks — ' + status.openTasks : 'Agent tasks unavailable.',
      ];
      console.log(lines.join('\n'));
      return;
    }
    case 'status': case 'health': {
      try { out({ ...(await client(dataDir)('GET', 'status')), running: true }); }
      catch { out({ running: false }); if (command === 'health') process.exitCode = 1; }
      return;
    }
    case 'stop': out(await client(dataDir, { kind: 'stop' })('POST', 'stop', {})); return;
    case 'open': {
      if (values.json ? values.for !== 'agent-hub' : values.for !== undefined) throw new Error('Use open --json --for agent-hub');
      const ticket = await client(dataDir, { kind: 'owner' })('POST', 'ticket', {});
      if (values.json) out(ticket); else { await openBrowser(ticket.url); console.log('Opened Kempt in your browser.'); }
      return;
    }
    case 'mcp': {
      if (values.for !== undefined && values.for !== 'agent-hub') throw new Error('Use mcp --for agent-hub');
      const scope = randomBytes(32).toString('base64url');
      const request = client(dataDir, { scope });
      const sessions = new Map();
      const tools = TOOLS.filter(t => t.who === 'all').map(t => ({
        name: values.for === 'agent-hub' ? t.name : 'kempt_' + t.name, description: t.description, inputSchema: t.inputSchema,
        async call(args) {
          try {
            const checkIn = t.name === 'check_in';
            const body = checkIn ? { ...args, pid: args.pid ?? process.pid } : args;
            const data = await request('POST', 'tools/' + t.name, body);
            if (checkIn && data.ended) sessions.delete(data.ended);
            if (checkIn && data.session && sessions.size < 1000) sessions.set(data.session, args.name);
            return { value: { ok: true, data } };
          } catch (error) {
            return { value: { ok: false, error: { code: error.code ?? 'unavailable', message: error.message } }, isError: true };
          }
        },
      }));
      await serveMcp({ tools, prompts: workflowPrompts({ forHub: values.for === 'agent-hub' }), info: { name: 'intercom-kempt', version }, instructions: INSTRUCTIONS });
      // Ordinary stand-alone disconnects finish sessions even if the agent skipped its closing prompt.
      // Shared Hub transports can serve more than one agent session, so those must explicitly check out.
      if (values.for !== 'agent-hub' && sessions.size) {
        const close = client(dataDir, { scope, timeout: 1000 });
        for (const [session, name] of sessions) {
          if (sessions.size > 4) break; // Process identity also lets Kempt detect a disconnected client.
          await close('POST', 'tools/check_in', { name, endedSession: session }).catch(() => {});
        }
      }
      return;
    }
    case 'verify': {
      const m = JSON.parse(readFileSync(new URL('../agenthub.json', import.meta.url), 'utf8'));
      if (m.spec !== 1 || m.id !== 'intercom-kempt' || m.version !== version || m.toolPrefix !== 'kempt') throw new Error('Inconsistent runtime manifest');
      const problem = windowsNodeProblem(); if (problem) throw new Error(problem);
      out({ verified: true, version });
      return;
    }
    case 'version': out({ version }); return;
    default: throw new Error(help);
  }
}
