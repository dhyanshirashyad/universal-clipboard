const bufferEl = document.getElementById('clipboard-buffer');
let lastText = null;
let lastDigest = null;
let ownWriteDigest = null;
let ownWriteUntil = 0;
let pollTimer = null;
let baselineEstablished = false;

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function readViaExecCommand() {
  bufferEl.value = '';
  bufferEl.focus();
  const ok = document.execCommand('paste');
  return ok ? bufferEl.value : null;
}

async function readClipboardText() {
  try {
    if (navigator.clipboard && navigator.clipboard.readText) {
      return await navigator.clipboard.readText();
    }
  } catch {
    // Fallback to offscreen textarea paste when document lacks direct focus.
  }
  return readViaExecCommand();
}

async function writeClipboardText(text) {
  const digest = await sha256Hex(text);
  ownWriteDigest = digest;
  lastDigest = digest;
  ownWriteUntil = Date.now() + 2500;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback to offscreen textarea copy.
  }
  bufferEl.value = text;
  bufferEl.select();
  return document.execCommand('copy');
}

async function pollOnce() {
  const text = await readClipboardText();
  if (!text || text.includes('\0') || new TextEncoder().encode(text).length > 96 * 1024) {
    baselineEstablished = true;
    return;
  }
  if (baselineEstablished && text === lastText) {
    return;
  }
  const digest = await sha256Hex(text);
  if (!baselineEstablished) {
    // Establish initial/reconnect baseline without replaying pre-existing clipboard text.
    lastText = text;
    lastDigest = digest;
    baselineEstablished = true;
    return;
  }
  if (ownWriteDigest === digest && Date.now() < ownWriteUntil) {
    lastText = text;
    lastDigest = digest;
    return;
  }
  if (digest !== lastDigest) {
    lastText = text;
    lastDigest = digest;
    chrome.runtime.sendMessage({ type: 'local_clipboard_changed', text });
  }
}

function startPolling() {
  if (pollTimer) return;
  baselineEstablished = false;
  pollTimer = setInterval(pollOnce, 500);
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  baselineEstablished = false;
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.target !== 'offscreen') return;
  if (msg.type === 'write_clipboard') {
    writeClipboardText(msg.text).then((ok) => sendResponse({ ok }));
    return true;
  }
  if (msg.type === 'start_polling') {
    startPolling();
    sendResponse({ ok: true });
  } else if (msg.type === 'stop_polling') {
    stopPolling();
    sendResponse({ ok: true });
  }
});

startPolling();
