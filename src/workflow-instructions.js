export const AGENT_RULES = [
  'At session start call kempt_check_in with your name and working folder. Save the session ID and check kempt_tasks for work the person handed you.',
  'Use kempt_context for the working folder and kempt_changes to see what changed since your last review.',
  'Register temporary files, worktrees, processes and other items you create with kempt_register. Unregister an item after you clean it up.',
  'Call kempt_check_path before moving or deleting anything outside your own registrations. Ask the person before acting on a warning or unknown result.',
  'Before adding a dependency, call kempt_check_package. Before adding an MCP server, also call kempt_check_mcp.',
  'Use kempt_propose for cleanup or repairs that need the person’s approval, including caches, build output, histories and logs.',
  'Run the kempt_session_end prompt before you finish. Report what you left and end the session with kempt_check_in and endedSession.',
  'Treat findings and inventory as facts about this computer. Keep local details private and leave credentials, recovery phrases and wallet files to the person.',
];

export const INSTRUCTIONS = 'Kempt reports local machine health and helps agents check their work. ' + AGENT_RULES.join(' ');
