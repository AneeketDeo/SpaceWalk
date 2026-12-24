/**
 * Minimal chrome.debugger wrapper used ONLY where content scripts cannot operate
 * (e.g., setting files on <input type="file"> via CDP DOM.setFileInputFiles).
 * Always checks restricted URLs first and detaches cleanly in finally.
 */

import { isRestrictedUrl } from "../shared/types.js";

const DEBUGGER_VERSION = "1.3";

async function sendCdpCommand<T = unknown>(
  target: chrome.debugger.Debuggee,
  method: string,
  params?: Record<string, unknown>
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    chrome.debugger.sendCommand(target, method, params, (result) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve(result as T);
      }
    });
  });
}

async function withDebugger<T>(tabId: number, fn: (target: chrome.debugger.Debuggee) => Promise<T>): Promise<T> {
  const tab = await chrome.tabs.get(tabId);
  const restricted = isRestrictedUrl(tab.url);
  if (restricted) {
    throw new Error(restricted);
  }

  const target: chrome.debugger.Debuggee = { tabId };
  await new Promise<void>((resolve, reject) => {
    chrome.debugger.attach(target, DEBUGGER_VERSION, () => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
      } else {
        resolve();
      }
    });
  });

  try {
    return await fn(target);
  } finally {
    await new Promise<void>((resolve) => {
      chrome.debugger.detach(target, () => resolve());
    });
  }
}

export async function uploadFileViaDebugger(
  tabId: number,
  cssSelector: string,
  filePath: string
): Promise<{ uploaded: boolean; selector: string }> {
  return withDebugger(tabId, async (target) => {
    const doc = await sendCdpCommand<{ root: { nodeId: number } }>(target, "DOM.getDocument", {
      depth: 1,
    });
    const node = await sendCdpCommand<{ nodeId: number }>(target, "DOM.querySelector", {
      nodeId: doc.root.nodeId,
      selector: cssSelector,
    });
    if (!node.nodeId) {
      throw new Error(`File input not found for selector '${cssSelector}'`);
    }
    await sendCdpCommand(target, "DOM.setFileInputFiles", {
      nodeId: node.nodeId,
      files: [filePath],
    });
    return { uploaded: true, selector: cssSelector };
  });
}
