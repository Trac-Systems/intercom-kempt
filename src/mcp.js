import { hasPrivateText } from './agent-read.js';

// Newest first. A client asking for an older revision gets that revision back (the tool surface is the same).
export const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const MAX_LINE = 1024 * 1024;
const MAX_IN_FLIGHT = 16;
const MAX_REPLY = 4 * 1024 * 1024;
const rpcId = id => typeof id === 'string' || Number.isSafeInteger(id) ? id : null;

/** @typedef {{name:string, description:string, inputSchema:object,
 *   call:(args:object)=>Promise<{value:unknown, isError?:boolean}>}} Tool */

const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id: rpcId(id), error: { code, message } });

/** Answer one decoded JSON-RPC message. Returns the response, or null for notifications.
 * @param {{tools:Tool[], info:{name:string, version:string}, instructions?:string, prompts?:object[]}} server */
export async function handleRpc(server, msg) {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return rpcError(msg?.id ?? null, -32600, 'Invalid request');
  }
  const { id, method, params = {} } = msg;
  const notification = id === undefined;
  if (notification) return null;
  if (typeof id !== 'string' && !Number.isSafeInteger(id)) return rpcError(null, -32600, 'Invalid request id');
  const ok = result => ({ jsonrpc: '2.0', id, result });
  switch (method) {
    case 'initialize': {
      const asked = params?.protocolVersion;
      return ok({
        protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
        capabilities: { tools: { listChanged: false }, ...(server.prompts?.length ? { prompts: { listChanged: false } } : {}) },
        serverInfo: server.info,
        ...(server.instructions ? { instructions: server.instructions } : {}),
      });
    }
    case 'ping': return ok({});
    case 'prompts/list':
      return ok({ prompts: (server.prompts ?? []).map(({ name, description, arguments: args }) => ({ name, description, arguments: args })) });
    case 'prompts/get': {
      const prompt = server.prompts?.find(p => p.name === params?.name);
      if (!prompt) return rpcError(id, -32602, 'Unknown prompt');
      const args = params.arguments === undefined ? {} : params.arguments;
      const declared = prompt.arguments ?? [];
      if (args === null || typeof args !== 'object' || Array.isArray(args) ||
          Object.entries(args).some(([key, value]) => !declared.some(arg => arg.name === key) ||
            typeof value !== 'string' || value.length > 1024 || /[\x00-\x1f\x7f]/u.test(value) || hasPrivateText(value)) ||
          declared.some(arg => arg.required && (!Object.hasOwn(args, arg.name) || !args[arg.name].trim()))) {
        return rpcError(id, -32602, 'Provide the prompt arguments without credentials.');
      }
      return ok({ description: prompt.description, messages: prompt.render?.(args) ?? prompt.messages });
    }
    case 'tools/list':
      return ok({ tools: server.tools.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) });
    case 'tools/call': {
      const tool = server.tools.find(t => t.name === params?.name);
      if (!tool) return rpcError(id, -32602, 'Unknown tool');
      const args = params.arguments ?? {};
      try {
        const { value, isError } = await tool.call(args);
        return ok({ content: [{ type: 'text', text: JSON.stringify(value, null, 2) }], ...(isError ? { isError: true } : {}) });
      } catch (error) {
        // Tool failures are results the agent can read, not protocol errors.
        return ok({ content: [{ type: 'text', text: JSON.stringify({ error: String(error?.message ?? error) }) }], isError: true });
      }
    }
    default: return rpcError(id, -32601, 'Method not found');
  }
}

// Consume lines only as capacity becomes available. Discard oversized lines incrementally.
async function* readLines(input) {
  let buffer = Buffer.alloc(8192), length = 0;
  for await (const chunk of input) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let at = 0;
    while (at < bytes.length) {
      const newline = bytes.indexOf(10, at);
      const end = newline === -1 ? bytes.length : newline;
      const next = Math.min(MAX_LINE + 1, length + end - at);
      if (next <= MAX_LINE) {
        if (next > buffer.length) {
          const grown = Buffer.alloc(Math.min(MAX_LINE, Math.max(buffer.length * 2, next)));
          buffer.copy(grown, 0, 0, length);
          buffer = grown;
        }
        bytes.copy(buffer, length, at, end);
      }
      length = next;
      if (newline !== -1) {
        yield length <= MAX_LINE ? buffer.toString('utf8', 0, length) : null;
        length = 0;
      }
      at = end + 1;
    }
  }
  if (length) yield length <= MAX_LINE ? buffer.toString('utf8', 0, length) : null;
}

/** Serve newline-delimited JSON-RPC with bounded in-flight calls and one pending stream write. */
export async function serveMcp({ tools, info, instructions, prompts, input = process.stdin, output = process.stdout }) {
  const server = { tools, info, instructions, prompts };
  let writing = Promise.resolve();
  let outputError;
  const write = value => {
    if (!value) return;
    let line = JSON.stringify(value) + '\n';
    if (Buffer.byteLength(line) > MAX_REPLY) line = JSON.stringify(rpcError(value.id, -32001, 'Response too large. Request fewer results.')) + '\n';
    writing = writing.then(() => {
      if (outputError) return;
      return new Promise(done => output.write(line, error => { outputError ??= error; done(); }));
    });
    return writing;
  };
  const failed = error => { outputError ??= error; };
  output.on('error', failed);
  const running = new Set();
  try {
    for await (const line of readLines(input)) {
      if (outputError) throw outputError;
      if (line === null) { await write(rpcError(null, -32600, 'Message too large')); continue; }
      if (!line.trim()) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { await write(rpcError(null, -32700, 'Parse error')); continue; }
      if (Array.isArray(msg)) { await write(rpcError(null, -32600, 'Batches are not supported')); continue; }
      const job = handleRpc(server, msg).then(write, () => write(rpcError(msg?.id, -32603, 'Internal error')))
        .finally(() => running.delete(job));
      running.add(job);
      if (running.size >= MAX_IN_FLIGHT) await Promise.race(running);
    }
    await Promise.all(running);
    if (outputError) throw outputError;
  } finally { output.off('error', failed); }
}
