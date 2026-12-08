const $ = (id) => document.getElementById(id);

let pollTimer = null;
let refreshing = false;

function schedulePoll(active) {
  if (!active) {
    clearTimeout(pollTimer);
    pollTimer = null;
    return;
  }
  clearTimeout(pollTimer);
  pollTimer = setTimeout(refreshState, 1500);
}

async function refreshState() {
  if (refreshing) return;
  refreshing = true;
  try {
    const st = await chrome.runtime.sendMessage({ type: "getState" });
    const lines = [];
    lines.push(st.capturing
      ? `● Recording tab ${st.tabId}`
      : "○ Not recording");
    lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed}`);
    $("status").textContent = lines.join("\n");
    $("error").textContent = st.lastError || "";
    schedulePoll(st.capturing || st.queued > 0);
  } finally {
    refreshing = false;
  }
}

$("save").addEventListener("click", async () => {
  await chrome.storage.local.set({
    serverUrl: $("serverUrl").value.trim(),
    token: $("token").value.trim(),
  });
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
});

$("start").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({ type: "start" });
  if (out && out.ok === false) $("error").textContent = out.error || "failed to start";
  void refreshState();
});

$("stop").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "stop" });
  void refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  void refreshState();
});

(async () => {
  const { serverUrl = "", token = "" } = await chrome.storage.local.get(["serverUrl", "token"]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  void refreshState();
})();
