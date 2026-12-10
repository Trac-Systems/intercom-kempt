import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { createSetAsideRetries } from '../src/act/set-aside-retries.js';

test('set-aside retries survive restart and stop after the 10, 30 and 60 minute checks', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'kempt-retry-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const minute = 60_000;
  let now = 0, timer, checks = 0;
  const results = [];
  const recent = () => Object.assign(new Error('npm cache (~/npm): Files changed recently.'), { code: 'conflict', newest: now, expected: [{ path: '/home/example/npm', dev: '1', ino: '2' }] });
  const options = { file: join(dir, 'retries.json'), now: () => now,
    setTimer: (fn, delay) => { timer = { fn, delay }; }, clearTimer: () => { timer = null; },
    move: async () => { checks++; throw recent(); },
    settled: (waiting, result, failure) => results.push({ waiting, result, failure }),
    log: message => assert.fail(message),
  };
  let queue = createSetAsideRetries(options);
  const finding = { id: 'cache', title: 'npm cache', paths: ['/home/example/npm'], bytes: 42 };
  assert.equal(queue.add(finding, recent()).retryAt, 10 * minute);
  await queue.close();
  queue = createSetAsideRetries(options);
  t.after(() => queue.close());
  for (const wait of [10, 30, 60]) {
    assert.equal(timer.delay, wait * minute);
    now += timer.delay;
    timer.fn();
    await setImmediate();
  }
  assert.equal(checks, 3);
  assert.match(results[2].failure, /stopped retrying/u);
  assert.equal(queue.get('cache'), null);
});
