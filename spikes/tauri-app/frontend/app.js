const { invoke } = window.__TAURI__.core;
const out = document.getElementById('out');

async function timed(label, cmd) {
  const t0 = performance.now();
  const text = await invoke(cmd);
  const ms = (performance.now() - t0).toFixed(1);
  return { label, text, ms };
}

async function runTests() {
  out.className = '';
  out.textContent = 'Running…';
  const info = await invoke('host_info');
  const rt = await timed('OpenMLS round-trip', 'mls_roundtrip');
  const sc = await timed('OpenMLS multi-device scenario', 'mls_scenario');
  const passed = rt.text.startsWith('PASS') && sc.text.startsWith('ALL PASS');
  const report =
    `${info}\nwebview: ${navigator.userAgent}\n\n` +
    `== ${rt.label} (${rt.ms} ms)\n${rt.text}\n\n` +
    `== ${sc.label} (${sc.ms} ms)\n${sc.text}\n\n` +
    (passed ? 'RESULT: ALL TESTS PASSED' : 'RESULT: SOME TESTS FAILED');
  out.textContent = report;
  out.className = passed ? 'ok' : 'bad';
  return { passed, report };
}

document.getElementById('run').addEventListener('click', runTests);

// Automated check: run immediately, report back to Rust, and exit.
(async () => {
  if (await invoke('is_autotest')) {
    const { passed, report } = await runTests();
    await invoke('report_autotest', { passed, report });
  }
})();
