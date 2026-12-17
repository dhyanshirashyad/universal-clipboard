function refresh() {
  chrome.runtime.sendMessage({ type: 'get_ui_state' }, (state) => {
    if (!state) return;
    document.getElementById('status').textContent = state.status;
    const peerInfo = document.getElementById('peer-info');
    const pairBox = document.getElementById('pair-box');
    const sasBox = document.getElementById('sas-box');
    const forgetBtn = document.getElementById('forget-btn');

    if (state.pendingPairing) {
      pairBox.style.display = 'none';
      sasBox.style.display = 'block';
      document.getElementById('sas-code').textContent = state.pendingPairing.sas;
    } else if (state.peer) {
      pairBox.style.display = 'none';
      sasBox.style.display = 'none';
      forgetBtn.style.display = 'block';
      peerInfo.textContent = `Paired: ${state.peer.name} (${state.peer.host}:${state.peer.port})`;
    } else {
      pairBox.style.display = 'block';
      sasBox.style.display = 'none';
      forgetBtn.style.display = 'none';
      peerInfo.textContent = 'Pair with Windows or Linux (--enable-ws-bridge).';
    }
    document.getElementById('pause-btn').textContent = state.paused ? 'Resume Sync' : 'Pause Sync';
    document.getElementById('private-btn').textContent = `Private Copy Mode: ${state.privateMode ? 'On' : 'Off'}`;
  });
}

document.getElementById('pair-btn').addEventListener('click', () => {
  const host = document.getElementById('host').value.trim();
  const port = Number(document.getElementById('port').value.trim());
  const pin = document.getElementById('pin').value.trim();
  chrome.runtime.sendMessage({ type: 'pair_start', host, port, pin }, (res) => {
    if (!res || !res.ok) document.getElementById('status').textContent = res?.error || 'Pairing failed';
    refresh();
  });
});

document.getElementById('confirm-btn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'pair_confirm' }, refresh);
});
document.getElementById('cancel-pair-btn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'pair_cancel' }, refresh);
});
document.getElementById('pause-btn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'toggle_pause' }, refresh);
});
document.getElementById('private-btn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'toggle_private' }, refresh);
});
document.getElementById('forget-btn').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'forget_peer' }, refresh);
});

refresh();
