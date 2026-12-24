/**
 * Spacewalk Manifest V3 Service Worker:
 * - Connects to com.spacewalk.native_host via Native Messaging
 * - Enforces restricted URLs & per-site allow/block list
 * - Executes all 17 browser tools (using chrome.debugger only where content scripts cannot)
 * - Coordinates visible "Agent Active" banner and Stop button -> KillSwitch
 */

import { uploadFileViaDebugger } from "./debugger.js";
import {
  AgentCommand,
  AgentResponse,
  SitePolicy,
  isRestrictedUrl,
  isSitePermitted,
} from "../shared/types.js";

const NATIVE_HOST_NAME = "com.spacewalk.native_host";

let nativePort: chrome.runtime.Port | null = null;

async function getSitePolicy(): Promise<SitePolicy> {
  const stored = await chrome.storage.local.get(["siteAllowlist", "siteBlocklist"]);
  return {
    allowlist: Array.isArray(stored.siteAllowlist) ? stored.siteAllowlist : [],
    blocklist: Array.isArray(stored.siteBlocklist) ? stored.siteBlocklist : [],
  };
}

async function setAgentActive(active: boolean, tabId?: number): Promise<void> {
  await chrome.storage.session.set({ agentActive: active, activeTabId: tabId ?? null });
  if (tabId !== undefined) {
    try {
      await chrome.tabs.sendMessage(tabId, { type: "SPACEWALK_INDICATOR", active });
    } catch {
      // Content script may not be injected on restricted pages
    }
  }
}

function ensureNativePort(): chrome.runtime.Port {
  if (nativePort) return nativePort;
  const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
  port.onMessage.addListener((msg: AgentCommand) => {
    if (!msg || !msg.tool) return;
    void handleCommand(msg).then((resp) => {
      try {
        port.postMessage({ type: "command_result", ...resp });
      } catch {
        // Port closed
      }
    });
  });
  port.onDisconnect.addListener(() => {
    nativePort = null;
    void chrome.storage.session.set({ nativeConnected: false });
    // Auto-reconnect when Spacewalk desktop app restarts
    setTimeout(() => {
      try {
        ensureNativePort();
      } catch {
        // ignore
      }
    }, 2500);
  });
  nativePort = port;
  void chrome.storage.session.set({ nativeConnected: true });
  try {
    port.postMessage({ type: "ping" });
  } catch {
    // ignore
  }
  return port;
}

async function findYoutubeTab(preferredTabId?: number): Promise<chrome.tabs.Tab | null> {
  if (preferredTabId !== undefined && Number.isFinite(preferredTabId)) {
    try {
      const t = await chrome.tabs.get(preferredTabId);
      if (t.url?.includes("youtube.com")) return t;
    } catch {
      // fall through
    }
  }
  const activeTabs = await chrome.tabs.query({ active: true, currentWindow: true });
  if (activeTabs[0]?.url?.includes("youtube.com")) return activeTabs[0];
  const allTabs = await chrome.tabs.query({});
  return allTabs.find((t) => Boolean(t.url?.includes("youtube.com"))) ?? null;
}

async function resolveTabId(rawTabId: unknown): Promise<number> {
  const num = rawTabId !== undefined && rawTabId !== null ? Number(rawTabId) : NaN;
  if (Number.isFinite(num) && num > 0) {
    try {
      const existing = await chrome.tabs.get(num);
      if (existing.id !== undefined) return existing.id;
    } catch {
      // Tab ID doesn't exist (e.g. model guessed tab_id=1) -> fall back to active tab
    }
  }
  const active = await chrome.tabs.query({ active: true, currentWindow: true });
  if (active[0]?.id !== undefined) return active[0].id;
  const anyActive = await chrome.tabs.query({ active: true });
  if (anyActive[0]?.id !== undefined) return anyActive[0].id;
  throw new Error("No active browser tab found.");
}

async function assertTabPermitted(tabId: number): Promise<chrome.tabs.Tab> {
  const tab = await chrome.tabs.get(tabId);
  const policy = await getSitePolicy();
  const verdict = isSitePermitted(tab.url, policy);
  if (!verdict.ok) {
    throw new Error(verdict.reason ?? "Site blocked by Spacewalk policy");
  }
  return tab;
}

async function sendToContent(tabId: number, payload: Record<string, unknown>): Promise<unknown> {
  await assertTabPermitted(tabId);
  await setAgentActive(true, tabId);
  return chrome.tabs.sendMessage(tabId, payload);
}

async function handleCommand(cmd: AgentCommand): Promise<AgentResponse> {
  const { id, tool, args } = cmd;
  try {
    const state = await chrome.storage.session.get(["halted"]);
    if (state.halted) {
      return { id, ok: false, code: "HALTED", error: "Spacewalk Stop button is engaged." };
    }

    const policy = await getSitePolicy();

    switch (tool) {
      case "list_tabs": {
        const tabs = await chrome.tabs.query({});
        return {
          id,
          ok: true,
          result: {
            tabs: tabs.map((t) => ({
              tab_id: t.id ?? -1,
              title: t.title ?? "",
              url: t.url ?? "",
              active: Boolean(t.active),
              restricted: Boolean(isRestrictedUrl(t.url)),
            })),
          },
        };
      }

      case "open_tab": {
        const url = String(args.url ?? "");
        const check = isSitePermitted(url, policy);
        if (!check.ok) return { id, ok: false, code: "SITE_BLOCKED", error: check.reason };
        const tab = await chrome.tabs.create({ url });
        return { id, ok: true, result: { tab_id: tab.id, url: tab.pendingUrl ?? tab.url } };
      }

      case "close_tab": {
        const tabId = Number(args.tab_id);
        await chrome.tabs.remove(tabId);
        return { id, ok: true, result: { closed_tab_id: tabId } };
      }

      case "close_current_tab": {
        const active = await chrome.tabs.query({ active: true, currentWindow: true });
        const tabId = active[0]?.id;
        if (tabId === undefined) {
          return { id, ok: false, error: "No active tab found to close." };
        }
        await chrome.tabs.remove(tabId);
        return { id, ok: true, result: { closed_tab_id: tabId, title: active[0]?.title ?? "" } };
      }

      case "reload_tab": {
        const tabId = await resolveTabId(args.tab_id);
        await chrome.tabs.reload(tabId);
        return { id, ok: true, result: { reloaded_tab_id: tabId } };
      }

      case "go_back": {
        const tabId = await resolveTabId(args.tab_id);
        await chrome.tabs.goBack(tabId);
        return { id, ok: true, result: { tab_id: tabId, direction: "back" } };
      }

      case "go_forward": {
        const tabId = await resolveTabId(args.tab_id);
        await chrome.tabs.goForward(tabId);
        return { id, ok: true, result: { tab_id: tabId, direction: "forward" } };
      }

      case "duplicate_tab": {
        const tabId = await resolveTabId(args.tab_id);
        const dup = await chrome.tabs.duplicate(tabId);
        return { id, ok: true, result: { duplicated_tab_id: dup?.id ?? null } };
      }

      case "mute_tab": {
        const tabId = await resolveTabId(args.tab_id);
        const tab = await chrome.tabs.get(tabId);
        const muted = !Boolean(tab.mutedInfo?.muted);
        await chrome.tabs.update(tabId, { muted });
        return { id, ok: true, result: { tab_id: tabId, muted } };
      }

      case "youtube_list_videos": {
        const ytTab = await findYoutubeTab(args.tab_id !== undefined ? Number(args.tab_id) : undefined);
        if (!ytTab?.id) {
          return { id, ok: false, error: "No YouTube tab is open. Call youtube_search or open_tab first." };
        }
        const res = await sendToContent(ytTab.id, {
          type: "SPACEWALK_TOOL",
          tool: "youtube_list_videos",
          args: { max_results: Number(args.max_results ?? 12) },
        });
        return { id, ok: true, result: res };
      }

      case "youtube_search": {
        const query = String(args.query ?? "").trim();
        const url = `https://www.youtube.com/results?search_query=${encodeURIComponent(query)}`;
        const check = isSitePermitted(url, policy);
        if (!check.ok) return { id, ok: false, code: "SITE_BLOCKED", error: check.reason };
        const existing = await findYoutubeTab(args.tab_id !== undefined ? Number(args.tab_id) : undefined);
        let tab: chrome.tabs.Tab;
        if (existing?.id !== undefined) {
          tab = (await chrome.tabs.update(existing.id, { url, active: true })) ?? existing;
        } else {
          tab = await chrome.tabs.create({ url, active: true });
        }
        return { id, ok: true, result: { tab_id: tab.id, url, query } };
      }

      case "youtube_play_video": {
        const ytTab = await findYoutubeTab(args.tab_id !== undefined ? Number(args.tab_id) : undefined);
        if (!ytTab?.id) {
          return { id, ok: false, error: "No YouTube tab is open. Call youtube_search or open_tab first." };
        }
        await chrome.tabs.update(ytTab.id, { active: true });
        const res = await sendToContent(ytTab.id, {
          type: "SPACEWALK_TOOL",
          tool: "youtube_play_video",
          args: {
            index: args.index !== undefined && args.index !== null ? Number(args.index) : null,
            title_query: args.title_query ? String(args.title_query) : null,
          },
        });
        return { id, ok: true, result: res };
      }

      case "youtube_control": {
        const action = String(args.action ?? "play_pause");
        const ytTab = await findYoutubeTab(args.tab_id !== undefined ? Number(args.tab_id) : undefined);
        if (!ytTab?.id) {
          return { id, ok: false, error: "No YouTube tab is open." };
        }
        const res = await sendToContent(ytTab.id, {
          type: "SPACEWALK_TOOL",
          tool: "youtube_control",
          args: { action },
        });
        return { id, ok: true, result: res };
      }

      case "switch_tab": {
        const tabId = Number(args.tab_id);
        const tab = await chrome.tabs.update(tabId, { active: true });
        return { id, ok: true, result: { active_tab_id: tab?.id ?? tabId } };
      }

      case "navigate": {
        const tabId = await resolveTabId(args.tab_id);
        const url = String(args.url ?? "");
        const check = isSitePermitted(url, policy);
        if (!check.ok) return { id, ok: false, code: "SITE_BLOCKED", error: check.reason };
        await chrome.tabs.update(tabId, { url });
        return { id, ok: true, result: { tab_id: tabId, url } };
      }

      case "read_page":
      case "find_elements":
      case "click":
      case "type_text":
      case "select_option":
      case "press_key":
      case "scroll": {
        const tabId = await resolveTabId(args.tab_id);
        const res = await sendToContent(tabId, { type: "SPACEWALK_TOOL", tool, args });
        return { id, ok: true, result: res };
      }

      case "wait": {
        const ms = Math.min(30_000, Math.max(100, Number(args.seconds ?? 1) * 1000));
        await new Promise((r) => setTimeout(r, ms));
        return { id, ok: true, result: { waited_ms: ms } };
      }

      case "screenshot": {
        const tabId = Number(args.tab_id);
        const tab = await assertTabPermitted(tabId);
        const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, {
          format: "jpeg",
          quality: 75,
        });
        return { id, ok: true, result: { tab_id: tabId, data_url: dataUrl } };
      }

      case "downloads": {
        const url = String(args.url ?? "");
        const check = isSitePermitted(url, policy);
        if (!check.ok) return { id, ok: false, code: "SITE_BLOCKED", error: check.reason };
        const downloadId = await chrome.downloads.download({
          url,
          filename: args.filename ? String(args.filename) : undefined,
        });
        return { id, ok: true, result: { download_id: downloadId } };
      }

      case "uploads": {
        const tabId = Number(args.tab_id);
        await assertTabPermitted(tabId);
        const selector = String(args.element_id ?? "");
        const filePath = String(args.file_path ?? "");
        const res = await uploadFileViaDebugger(tabId, selector, filePath);
        return { id, ok: true, result: res };
      }

      case "bookmarks": {
        const query = String(args.query ?? "");
        const nodes = query ? await chrome.bookmarks.search(query) : await chrome.bookmarks.getRecent(20);
        return {
          id,
          ok: true,
          result: {
            bookmarks: nodes.map((b) => ({ id: b.id, title: b.title, url: b.url ?? "" })),
          },
        };
      }

      case "history_search": {
        const query = String(args.query ?? "");
        const maxResults = Math.min(100, Math.max(1, Number(args.max_results ?? 20)));
        const items = await chrome.history.search({ text: query, maxResults });
        return {
          id,
          ok: true,
          result: {
            history: items.map((h) => ({
              id: h.id,
              title: h.title ?? "",
              url: h.url ?? "",
              last_visit_time: h.lastVisitTime ?? 0,
            })),
          },
        };
      }

      default:
        return { id, ok: false, code: "UNKNOWN_TOOL", error: `Unsupported tool '${tool}'` };
    }
  } catch (err) {
    return {
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// Handle Stop button & popup messages
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "SPACEWALK_STOP") {
    void (async () => {
      await chrome.storage.session.set({ halted: true, agentActive: false });
      const tabs = await chrome.tabs.query({});
      for (const tab of tabs) {
        if (tab.id !== undefined) {
          try {
            await chrome.tabs.sendMessage(tab.id, { type: "SPACEWALK_INDICATOR", active: false });
          } catch {
            // ignore
          }
        }
      }
      if (nativePort) {
        try {
          nativePort.postMessage({ type: "kill_switch", reason: "extension_stop_button" });
        } catch {
          // ignore
        }
      }
      sendResponse({ ok: true, halted: true });
    })();
    return true;
  }

  if (message?.type === "SPACEWALK_RESUME") {
    void chrome.storage.session.set({ halted: false }).then(() => {
      ensureNativePort();
      sendResponse({ ok: true, halted: false });
    });
    return true;
  }

  return false;
});

const KEEPALIVE_ALARM = "spacewalk-native-keepalive";

function scheduleKeepalive(): void {
  chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== KEEPALIVE_ALARM) return;
  try {
    const port = ensureNativePort();
    port.postMessage({ type: "ping" });
  } catch {
    // ignore
  }
});

chrome.runtime.onInstalled.addListener(() => {
  scheduleKeepalive();
  try {
    ensureNativePort();
  } catch {
    // Host may not be registered yet
  }
});

chrome.runtime.onStartup.addListener(() => {
  scheduleKeepalive();
  try {
    ensureNativePort();
  } catch {
    // Host may not be registered yet
  }
});

// Connect immediately when the MV3 service worker wakes up
scheduleKeepalive();
try {
  ensureNativePort();
} catch {
  // Host may not be registered yet
}
