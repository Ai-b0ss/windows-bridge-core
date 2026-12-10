import test from 'node:test';
import assert from 'node:assert/strict';
import {
  normProxyName,
  chooseEuPoolNodes,
  shouldRefreshLastGoodCache,
} from './eu-pool-selector.mjs';
import { createHeartbeatGuard } from './heartbeat-guard.mjs';

test('normProxyName strips zero-width chars and collapses whitespace', () => {
  assert.equal(normProxyName(' 🇬🇧 ⚡  Великобритания\u200B '), '🇬🇧 ⚡ Великобритания');
});

test('chooseEuPoolNodes selects fresh Hysteria 2 + EU fast VLESS without Gre-* and excludes RU/BY', () => {
  const cfg = {
    proxies: [
      { name: '🇳🇱 Hysteria 2 | Нидерланды', type: 'hysteria2' },
      { name: '🇩🇪 Hysteria 2 | Германия', type: 'hysteria2' },
      { name: '🇵🇱 Hysteria 2 | Польша', type: 'hysteria2' },
      { name: ' 🇵🇱 ⚡ Польша', type: 'vless' },
      { name: '🇫🇮 ⚡ Финляндия', type: 'vless' },
      { name: '🇬🇧 ⚡  Великобритания', type: 'vless' },
      { name: '🇳🇱 ⚡ Нидерланды', type: 'vless' },
      { name: '🇸🇪 ⚡ Швеция', type: 'vless' },
      { name: ' 🇩🇪 ⚡ Германия', type: 'vless' },
      { name: '🇩🇪 ⚡ Германия WS', type: 'vless' },
      { name: '🇧🇾 ⚡ Беларусь', type: 'vless' },
      { name: '🇷🇺  ⚡ Россия Москва ', type: 'vless' },
      { name: '🇩🇪 Германия Torrent ', type: 'vless' },
      { name: 'Hy2-RU', type: 'hysteria2' },
    ],
  };

  const nodes = chooseEuPoolNodes(cfg);
  assert.equal(nodes.length, 11);
  assert.equal(nodes[0], '🇳🇱 Hysteria 2 | Нидерланды');
  assert.equal(nodes[1], '🇩🇪 Hysteria 2 | Германия');
  assert.equal(nodes[2], '🇵🇱 Hysteria 2 | Польша');
  assert.equal(nodes[nodes.length - 1], 'Hy2-RU');
  assert.ok(!nodes.some((n) => n.includes('Беларусь') || n.includes('Россия') || n.endsWith(' WS')));
  assert.equal(shouldRefreshLastGoodCache('current', nodes), true);
  assert.equal(shouldRefreshLastGoodCache('last-good', nodes), false);
});

test('chooseEuPoolNodes stays backward-compatible with legacy Gre-* profiles', () => {
  const cfg = {
    proxies: [
      { name: '🇵🇱 Hysteria 2 | Польша', type: 'hysteria2' },
      { name: '🌐 Gre-DE-3 landvps | Германия', type: 'vless' },
      { name: '🌐 Gre-NL-1 goodtec | Нидерланды', type: 'vless' },
    ],
  };
  const nodes = chooseEuPoolNodes(cfg);
  assert.deepEqual(nodes, [
    '🇵🇱 Hysteria 2 | Польша',
    '🌐 Gre-NL-1 goodtec | Нидерланды',
    '🌐 Gre-DE-3 landvps | Германия',
  ]);
  assert.equal(shouldRefreshLastGoodCache('current', nodes), false);
});

test('heartbeat guard tolerates one missed pong and terminates on two consecutive misses', () => {
  let pings = 0;
  let timeouts = 0;
  const terminated = [];
  const guard = createHeartbeatGuard({
    intervalMs: 15000,
    maxMissedPongs: 2,
    isOpen: () => true,
    sendPing: () => { pings += 1; },
    onTimeout: () => { timeouts += 1; },
    onTerminate: (reason) => { terminated.push(reason); },
  });

  // Tick 1: sends ping (missedPongs -> 1)
  assert.equal(guard.tick(), 'ping');
  assert.equal(pings, 1);
  assert.equal(terminated.length, 0);

  // Tick 2: no pong yet, tolerates 1 miss and sends second ping (missedPongs -> 2)
  assert.equal(guard.tick(), 'ping');
  assert.equal(pings, 2);
  assert.equal(terminated.length, 0);

  // Pong or message arrives -> resets counter
  guard.markAlive();
  assert.equal(guard.getMissedPongs(), 0);
  assert.equal(guard.tick(), 'ping');
  assert.equal(guard.tick(), 'ping');

  // Tick 3 without pong -> 2 consecutive misses -> timeout + terminate
  assert.equal(guard.tick(), 'timeout');
  assert.equal(timeouts, 1);
  assert.deepEqual(terminated, ['heartbeat_timeout']);
});
