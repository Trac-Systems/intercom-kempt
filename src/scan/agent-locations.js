// Current-user paths. Private product stores are candidates, never treated as parsed configuration.
import { join } from 'node:path';

export function editorUserRoots(p) {
  const parent = p.os === 'win32' ? p.appData : p.os === 'darwin' ? p.appSupport : p.xdgConfig;
  return ['Code', 'Code - Insiders', 'VSCodium', 'Cursor', 'Windsurf', 'Kiro', 'Trae'].map(name => join(parent, name, 'User'));
}

export function additionalAgentDefs(p, env) {
  const h = p.home, win = p.os === 'win32', mac = p.os === 'darwin';
  const desktop = win ? p.appData : mac ? p.appSupport : p.xdgConfig;
  const dot = name => join(h, '.' + name);
  const j = (root, path, options = {}) => ({ path: join(root, path), ...options });
  const mcp = ['mcpServers', 'mcp_servers', 'mcp'];
  const settings = { mcp, hooks: ['hooks'], perms: 'common', secrets: true };
  const editorRoots = editorUserRoots(p);
  const extension = (id, name, extensionId, file, hooks) => {
    const storage = editorRoots.map(root => join(root, 'globalStorage', extensionId));
    return {
      id, name, marker: storage, extensions: [extensionId], hooks,
      files: storage.map(root => j(root, join('settings', file), settings)),
      editorSettings: editorRoots.map(root => join(root, 'settings.json')),
      history: storage.map(root => j(root, 'tasks')),
    };
  };
  const hermes = env.HERMES_HOME || dot('hermes');
  const openclaw = env.OPENCLAW_STATE_DIR || dot('openclaw');
  const amp = join(p.xdgConfig, 'amp'), ampData = join(p.xdgData, 'amp');
  const qwen = dot('qwen'), kiro = dot('kiro'), warp = dot('warp');
  const augment = dot('augment'), lm = dot('lmstudio'), ollama = dot('ollama');
  const crush = env.CRUSH_GLOBAL_DATA_DIR || join(p.xdgData, 'crush');
  const crushConfig = join(win ? join(h, '.config') : p.xdgConfig, 'crush');
  const trae = dot('trae'), traeDesktop = join(desktop, 'Trae');
  const jet = join(desktop, 'JetBrains'), jetData = join(mac ? p.appSupport : p.xdgData, 'JetBrains');
  const junie = dot('junie');
  const kilo = join(win ? join(h, '.config') : p.xdgConfig, 'kilo');
  const cline = dot('cline'), roo = dot('roo');
  return [
    { id: 'hermes', name: 'Hermes Agent', marker: [hermes], globalRulesFile: join(hermes, 'SOUL.md'), hooks: 'hermes-agent-hooks',
      files: [
        j(hermes, 'config.yaml', { ...settings, format: 'yaml', hooks: ['hooks', 'agent_hooks'], perms: 'hermes' }),
        j(hermes, '.env', { format: 'env', secrets: true }),
        j(hermes, join('cron', 'jobs.json'), { cron: true }),
      ],
      directories: [
        j(hermes, 'hooks', { fileName: 'handler.py', depth: 1, hookFiles: true }),
        j(hermes, 'skills', { fileName: 'SKILL.md', depth: 4, count: 'skills' }),
      ],
      history: ['sessions', '.hermes_history', 'state.db', 'state.db-wal'].map(path => j(hermes, path)),
    },
    { ...extension('cline', 'Cline', 'saoudrizwan.claude-dev', 'cline_mcp_settings.json', 'cline-task-start'),
      extraMarkers: [cline], extraFiles: [j(cline, join('data', 'settings', 'cline_mcp_settings.json'), settings)],
      extraHistory: [j(cline, join('data', 'tasks'))],
      directories: [j(cline, 'hooks', { depth: 0, hookFiles: true })],
    },
    { ...extension('roo-code', 'Roo Code', 'rooveterinaryinc.roo-cline', 'mcp_settings.json'),
      extraMarkers: [roo], extraFiles: [j(roo, 'mcp.json', settings)],
    },
    { ...extension('kilo-code', 'Kilo Code', 'kilocode.kilo-code', 'mcp_settings.json'),
      extraMarkers: [kilo], extraFiles: [j(kilo, 'kilo.json', settings), j(kilo, 'kilo.jsonc', settings)],
      extraHistory: [j(join(p.xdgData, 'kilo'), 'storage')],
      alternateMcp: 'kilo_mcp_settings.json',
    },
    { id: 'openclaw', name: 'OpenClaw', marker: [openclaw], globalRulesFile: join(openclaw, 'workspace', 'AGENTS.md'), hooks: 'openclaw',
      files: [
        { ...j(openclaw, 'openclaw.json', { ...settings, mcp: [...mcp, 'mcp.servers'], perms: 'openclaw' }), ...(env.OPENCLAW_CONFIG_PATH ? { path: env.OPENCLAW_CONFIG_PATH } : {}) },
        j(openclaw, '.env', { format: 'env', secrets: true }),
        j(openclaw, join('cron', 'jobs.json'), { cron: true }),
      ],
      directories: [j(openclaw, 'hooks', { depth: 1, fileName: 'handler.js', hookFiles: true }),
        j(openclaw, 'agents', { depth: 1, directoryName: 'sessions', history: true })],
    },
    { id: 'amp', name: 'Amp', marker: [amp, ampData], globalRulesFile: join(amp, 'AGENTS.md'),
      files: [j(amp, 'settings.json', settings)], history: [j(ampData, 'threads'), j(ampData, 'sessions')],
    },
    { id: 'qwen-code', name: 'Qwen Code', marker: [qwen], globalRulesFile: join(qwen, 'QWEN.md'), hooks: 'qwen-session-start',
      files: [j(qwen, 'settings.json', settings), j(qwen, '.env', { format: 'env', secrets: true })],
      history: [j(qwen, 'projects'), j(qwen, 'history'), j(qwen, 'file-history')],
    },
    { id: 'crush', name: 'Crush', marker: [crush, crushConfig], hooks: 'crush',
      files: [j(crush, 'crush.json', settings), j(crush, 'crush.jsonc', settings), j(crushConfig, 'crush.json', settings),
        j(crushConfig, 'crushrc', { format: 'script', script: 'crushrc' })],
      history: [j(crush, 'crush.db'), j(crush, 'sessions')],
    },
    { id: 'kiro', name: 'Kiro', marker: [kiro, join(desktop, 'Kiro')], hooks: 'kiro',
      files: [j(kiro, join('settings', 'mcp.json'), settings), j(kiro, join('settings', 'cli.json'), settings),
        j(kiro, join('settings', 'settings.json'), settings), j(join(desktop, 'Kiro', 'User'), 'settings.json', settings)],
      directories: [j(kiro, 'hooks', { extension: '.json', depth: 0, hookConfigs: true }),
        j(kiro, 'agents', { extension: '.json', depth: 0, config: settings })],
      history: [j(kiro, 'sessions'), j(kiro, 'history'), j(join(win ? p.localAppData : p.xdgData, 'kiro-cli'), 'data.sqlite3')],
    },
    { id: 'trae', name: 'Trae', marker: [trae, traeDesktop],
      files: [j(trae, 'mcp.json', settings), j(traeDesktop, join('User', 'mcp.json'), settings), j(traeDesktop, join('User', 'settings.json'), settings)],
      history: [j(trae, 'sessions'), j(traeDesktop, join('User', 'History'))],
    },
    { id: 'jetbrains-ai', name: 'JetBrains AI Assistant', marker: [],
      directories: [j(jet, '.', { depth: 2, fileNames: ['mcp.json', 'mcpServers.json'], config: settings }),
        j(jetData, '.', { depth: 2, directoryPattern: /^(?:aiassistant|ai-assistant|aia-chat-history|chat-history)$/iu, history: true }),
        j(jetData, '.', { depth: 2, directoryPattern: /^com\.jetbrains\.(?:ml\.llm|aiassistant)$/iu, installed: true })],
    },
    { id: 'junie', name: 'JetBrains Junie', marker: [junie],
      files: [j(junie, 'mcp.json', settings), j(junie, 'settings.json', settings)],
      directories: [j(jet, '.', { depth: 3, fileName: 'mcp.json', parentName: 'junie', config: settings }),
        j(jetData, '.', { depth: 2, directoryPattern: /^junie$/iu, history: true, installed: true }),
        j(jetData, '.', { depth: 2, directoryPattern: /^com\.intellij\.junie$/iu, installed: true })],
      history: [j(junie, 'sessions'), j(junie, 'history')],
    },
    { id: 'warp', name: 'Warp', marker: [warp, join(desktop, 'Warp'), join(desktop, 'dev.warp.Warp-Stable')],
      files: [j(warp, '.mcp.json', settings), j(warp, 'settings.json', settings)],
      history: [j(warp, 'sessions'), j(join(desktop, 'dev.warp.Warp-Stable'), 'warp.sqlite')],
    },
    { id: 'augment', name: 'Augment', marker: [augment, ...editorRoots.map(root => join(root, 'globalStorage', 'augment.vscode-augment'))],
      extensions: ['augment.vscode-augment'], globalRulesFile: join(augment, 'AGENTS.md'),
      files: [j(augment, 'settings.json', settings), j(augment, 'mcp.json', settings)],
      editorSettings: editorRoots.map(root => join(root, 'settings.json')),
      history: [j(augment, 'sessions'), j(augment, 'threads')],
    },
    { id: 'lm-studio', name: 'LM Studio', marker: [lm, join(desktop, 'LM Studio'), ...(mac ? ['/Applications/LM Studio.app'] : [])],
      files: [j(lm, 'mcp.json', settings), j(lm, 'settings.json', settings)],
      history: [j(lm, 'conversations'), j(lm, 'chats')],
    },
    { id: 'ollama', name: 'Ollama',
      marker: [ollama, ...(win ? [join(p.localAppData, 'Programs', 'Ollama', 'ollama.exe')] :
        mac ? ['/Applications/Ollama.app', '/opt/homebrew/bin/ollama'] : ['/usr/local/bin/ollama', '/usr/bin/ollama', '/usr/share/ollama/.ollama'])],
      files: [j(ollama, 'server.json', settings), j(ollama, '.env', { format: 'env', secrets: true })],
      history: [j(ollama, 'sessions'), j(ollama, 'history')],
    },
  ];
}
