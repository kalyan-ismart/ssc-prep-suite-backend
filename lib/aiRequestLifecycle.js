function abortError() {
  const error = new Error('AI request stopped.');
  error.name = 'AbortError';
  error.status = 503;
  return error;
}

function startLeaseHeartbeat({ manager, lease, onLost, now = Date.now, schedule = setTimeout, cancel = clearTimeout }) {
  let stopped = false, renewalTimer = null, expiryTimer = null;
  const margin = Math.max(100, Math.floor(manager.leaseMs / 5));
  function stop() {
    if (stopped) return;
    stopped = true;
    if (renewalTimer != null) cancel(renewalTimer);
    if (expiryTimer != null) cancel(expiryTimer);
  }
  function lost() { if (!stopped) { stop(); onLost(); } }
  function arm(currentLease) {
    const remaining = currentLease.expiresAt.getTime() - now();
    if (remaining <= margin) return lost();
    expiryTimer = schedule(lost, remaining - margin);
    renewalTimer = schedule(async () => {
      try {
        const renewed = await manager.renew(currentLease);
        if (stopped) return;
        if (!renewed) return lost();
        cancel(expiryTimer);
        arm(renewed);
      } catch (_) { lost(); }
    }, Math.min(Math.floor(manager.leaseMs / 3), Math.max(1, remaining - margin - 1)));
  }
  arm(lease);
  return stop;
}

function providerSignal(signal, timeoutMs) {
  return signal ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs);
}

function abortableDelay(ms, signal) {
  if (signal?.aborted) return Promise.reject(abortError());
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
    function onAbort() { clearTimeout(timer); reject(abortError()); }
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

module.exports = { abortError, abortableDelay, providerSignal, startLeaseHeartbeat };
