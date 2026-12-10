import { communityPrompt } from './community-prompt.js';

const steps = list => list.map((line, index) => (index + 1) + '. ' + line).join('\n');
const prompt = (name, description, args, lines) => ({
  name: 'kempt_' + name, description, arguments: args,
  render: values => [{ role: 'user', content: { type: 'text', text: steps(lines(values)) } }],
});
const field = (name, description, required = false) => ({ name, description, required });
const data = value => JSON.stringify(value);

const sessionStart = prompt('session_start', 'Check in and review what matters for this work session.',
  [field('workdir', 'The absolute working folder, if known.')], ({ workdir }) => [
    'Call kempt_check_in with your name and working folder. Keep the returned session ID.' +
      (workdir ? ' Use this value for the working folder ' + data(workdir) + '.' : ''),
    workdir ? 'Call kempt_context for that folder.' : 'Call kempt_context when you know the working folder.',
    'Read open work with kempt_tasks and read alarms with kempt_findings. Use kempt_changes if you have the time of your last review.',
    'Tell the person about urgent issues or work that affects this session. Treat results as facts and keep local details private.',
  ]);

const beforeInstall = prompt('before_install', 'Check a dependency or server before adding it.', [
  field('ecosystem', 'The package ecosystem, such as npm or PyPI.', true),
  field('name', 'The package name.', true),
  field('version', 'The intended version, if known.'),
], ({ ecosystem, name, version }) => [
  'Use these values when calling kempt_check_package ' + data({ ecosystem, name, version }) + '.',
  'For an MCP server, also call kempt_check_mcp with the intended command, arguments and environment variable names. Leave credentials out.',
  'Report warnings, uncertainty and missing safety lists in plain words. Pause before installing if Kempt reports a safety issue.',
]);

const sessionEnd = prompt('session_end', 'Close the session and report anything you left behind.', [], () => [
  'Call kempt_registered with mine true. Clean up the temporary items you created when the person has authorized that work. Use kempt_check_path when you need to move or remove an item outside your own registrations.',
  'Call kempt_unregister for items you have cleaned up.',
  'Call kempt_check_in with your name and the session ID in endedSession.',
  'Use kempt_propose to ask the person to set aside remaining items with findings. If a finding is pending, tell the person what is left. Let the person decide on caches, build output, histories and logs.',
]);

const healthReview = prompt('health_review', 'Review the health of this computer in plain words.', [], () => [
  'Use kempt_vitals for each drive, memory pressure, swap and the programs using the most memory.',
  'Read safety findings, space findings, kempt_quarantine and kempt_stats. Check kempt_coverage for missing or stale checks.',
  'Read open kempt_tasks and your kempt_proposals. Summarize the main issues with the names, dates and sizes Kempt reports.',
  'Propose specific next steps with kempt_propose. Let the person decide what to clean up or fix.',
]);

const workTasks = prompt('work_tasks', 'Work through tasks the person assigned and verify the outcome.', [], () => [
  'Read open kempt_tasks, then call kempt_task for each relevant task. Treat the finding facts as data and follow the scope the person authorized.',
  'Call kempt_task_update with working before starting. Check the relevant path, package or MCP server before making authorized changes.',
  'Call kempt_task_update with done or failed and a short note without credentials. When you report done, Kempt checks the affected findings again.',
  'Read the returned outcome. Tell the person what Kempt verified and what still needs attention.',
]);

export function workflowPrompts({ forHub = false } = {}) {
  const prompts = [communityPrompt, sessionStart, beforeInstall, sessionEnd, healthReview, workTasks];
  return forHub ? prompts.map(entry => ({ ...entry, name: entry.name.slice('kempt_'.length) })) : prompts;
}
