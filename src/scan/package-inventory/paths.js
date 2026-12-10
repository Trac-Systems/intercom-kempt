import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

const unique = paths => [...new Set(paths.filter(path => typeof path === 'string' && isAbsolute(path)).map(path => resolve(path)))];

export function pathRules(os, neverTouch = []) {
  const key = path => os === 'win32' ? resolve(path).toLowerCase() : resolve(path);
  const inside = (parent, child) => {
    const protectionKey = path => os === 'darwin' ? key(path).toLowerCase() : key(path);
    const rest = relative(protectionKey(parent), protectionKey(child));
    return rest === '' || (rest !== '..' && !rest.startsWith('..' + sep) && !isAbsolute(rest));
  };
  return { key, excluded: path => neverTouch.some(parent => inside(parent, path)) };
}

export function inventoryPaths(platform, { env = {}, system = true, execPath } = {}) {
  const { os, home } = platform;
  const atHome = (...parts) => join(home, ...parts);
  const local = platform.localAppData ?? atHome('AppData', 'Local');
  const appData = platform.appData ?? atHome('AppData', 'Roaming');
  const data = platform.xdgData ?? atHome('.local', 'share');
  const volta = env.VOLTA_HOME || atHome('.volta');
  const npm = [];
  const npmManagers = [join(volta, 'tools', 'image', 'packages'), join(volta, 'tools', 'image', 'node')];
  const prefixes = unique([env.NPM_CONFIG_PREFIX, env.npm_config_prefix, env.PREFIX]);
  const python = [
    atHome('.pyenv', 'versions'), atHome('.conda', 'envs'),
    atHome('miniconda3'), atHome('anaconda3'), atHome('miniforge3'), atHome('mambaforge'),
    join(data, 'pipx', 'venvs'), env.CONDA_PREFIX, env.VIRTUAL_ENV,
  ];
  if (env.PYENV_ROOT) python.push(join(env.PYENV_ROOT, 'versions'));
  if (env.PYTHONUSERBASE) python.push(env.PYTHONUSERBASE);

  if (os === 'win32') {
    npm.push(join(appData, 'npm', 'node_modules'), ...prefixes.map(prefix => join(prefix, 'node_modules')));
    npmManagers.push(join(appData, 'nvm'), env.NVM_HOME, env.NVM_SYMLINK,
      join(local, 'fnm', 'node-versions'), join(appData, 'fnm', 'node-versions'));
    python.push(join(appData, 'Python'), join(local, 'Programs', 'Python'), atHome('.pyenv', 'pyenv-win', 'versions'),
      join(local, 'pypoetry', 'Cache', 'virtualenvs'), join(local, 'pipx', 'pipx', 'venvs'));
  } else {
    prefixes.push(atHome('.npm-global'), atHome('.local'), atHome('npm'));
    if (system) prefixes.push('/usr/local', '/usr');
    if (system && os === 'darwin') prefixes.push('/opt/homebrew', '/opt/local');
    if (execPath) prefixes.push(dirname(dirname(execPath)));
    npm.push(...unique(prefixes).map(prefix => join(prefix, 'lib', 'node_modules')));
    npmManagers.push(join(env.NVM_DIR || atHome('.nvm'), 'versions', 'node'),
      join(data, 'fnm', 'node-versions'), atHome('.fnm', 'node-versions'));
    python.push(atHome('.local', 'lib'), env.PYENV_VIRTUALENV_ROOT);
    if (os === 'darwin') {
      npmManagers.push(atHome('Library', 'Application Support', 'fnm', 'node-versions'));
      python.push(atHome('Library', 'Python'), atHome('Library', 'Caches', 'pypoetry', 'virtualenvs'),
        atHome('Library', 'Application Support', 'pipx', 'venvs'));
    } else {
      python.push(join(platform.xdgCache ?? atHome('.cache'), 'pypoetry', 'virtualenvs'));
    }
  }
  if (env.FNM_DIR) npmManagers.push(join(env.FNM_DIR, 'node-versions'));
  return {
    npm: unique(npm), npmManagers: unique(npmManagers), python: unique(python),
    cargo: unique([atHome('.cargo', '.crates2.json'), env.CARGO_HOME && join(env.CARGO_HOME, '.crates2.json')]),
  };
}
