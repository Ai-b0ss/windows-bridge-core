export function createHeartbeatGuard({
  intervalMs = 15000,
  maxMissedPongs = 2,
  isOpen,
  sendPing,
  onTimeout,
  onTerminate,
  setIntervalFn = setInterval,
  clearIntervalFn = clearInterval,
} = {}) {
  let missedPongs = 0;
  let timer = null;

  function markAlive() {
    missedPongs = 0;
  }

  function tick() {
    if (typeof isOpen === 'function' && !isOpen()) {
      try {
        onTerminate?.('not_open');
      } catch {}
      return 'not_open';
    }
    if (missedPongs >= maxMissedPongs) {
      try {
        onTimeout?.({ missedPongs });
      } catch {}
      try {
        onTerminate?.('heartbeat_timeout');
      } catch {}
      return 'timeout';
    }
    missedPongs += 1;
    try {
      sendPing?.();
      return 'ping';
    } catch {
      try {
        onTerminate?.('ping_error');
      } catch {}
      return 'ping_error';
    }
  }

  function start() {
    stop();
    missedPongs = 0;
    timer = setIntervalFn(tick, intervalMs);
    return timer;
  }

  function stop() {
    if (timer !== null) {
      clearIntervalFn(timer);
      timer = null;
    }
  }

  return {
    start,
    stop,
    tick,
    markAlive,
    getMissedPongs: () => missedPongs,
  };
}
