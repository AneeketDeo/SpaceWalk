const statusBadge = document.getElementById("statusBadge") as HTMLSpanElement;
const extIdBadge = document.getElementById("extIdBadge") as HTMLSpanElement;
const stopBtn = document.getElementById("stopBtn") as HTMLButtonElement;
const resumeBtn = document.getElementById("resumeBtn") as HTMLButtonElement;
const allowlistEl = document.getElementById("allowlist") as HTMLTextAreaElement;
const blocklistEl = document.getElementById("blocklist") as HTMLTextAreaElement;
const saveBtn = document.getElementById("saveBtn") as HTMLButtonElement;

async function init(): Promise<void> {
  extIdBadge.textContent = `ID: ${chrome.runtime.id.slice(0, 8)}...`;
  const [session, local] = await Promise.all([
    chrome.storage.session.get(["agentActive", "halted"]),
    chrome.storage.local.get(["siteAllowlist", "siteBlocklist"]),
  ]);

  if (session.halted) {
    statusBadge.textContent = "Status: HALTED";
  } else if (session.agentActive) {
    statusBadge.textContent = "Status: Agent Active";
  } else {
    statusBadge.textContent = "Status: Idle";
  }

  allowlistEl.value = Array.isArray(local.siteAllowlist) ? local.siteAllowlist.join("\n") : "";
  blocklistEl.value = Array.isArray(local.siteBlocklist) ? local.siteBlocklist.join("\n") : "";
}

stopBtn.addEventListener("click", () => {
  void chrome.runtime.sendMessage({ type: "SPACEWALK_STOP" }).then(() => {
    statusBadge.textContent = "Status: HALTED";
  });
});

resumeBtn.addEventListener("click", () => {
  void chrome.runtime.sendMessage({ type: "SPACEWALK_RESUME" }).then(() => {
    statusBadge.textContent = "Status: Idle";
  });
});

saveBtn.addEventListener("click", () => {
  const siteAllowlist = allowlistEl.value
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  const siteBlocklist = blocklistEl.value
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  void chrome.storage.local.set({ siteAllowlist, siteBlocklist }).then(() => {
    saveBtn.textContent = "Saved!";
    setTimeout(() => {
      saveBtn.textContent = "Save Site Rules";
    }, 1200);
  });
});

void init();
