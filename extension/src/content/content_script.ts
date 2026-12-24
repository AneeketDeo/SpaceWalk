/**
 * Spacewalk Content Script:
 * - Renders an isolated Shadow DOM "Spacewalk Active" indicator with a Stop button
 * - Reads structured DOM/accessibility elements & executes click/type/select/scroll
 * - Defense-in-depth: refuses typing into <input type="password"> fields
 */

const BANNER_HOST_ID = "__spacewalk_active_banner__";

function setActiveBanner(active: boolean): void {
  const existing = document.getElementById(BANNER_HOST_ID);
  if (!active) {
    existing?.remove();
    return;
  }
  if (existing) return;

  const host = document.createElement("div");
  host.id = BANNER_HOST_ID;
  host.style.cssText =
    "position:fixed;top:10px;right:10px;z-index:2147483647;font-family:Segoe UI,system-ui,sans-serif;";
  const shadow = host.attachShadow({ mode: "closed" });

  const box = document.createElement("div");
  box.style.cssText =
    "display:flex;align-items:center;gap:10px;background:#111827;color:#f9fafb;" +
    "border:2px solid #2563eb;border-radius:8px;padding:6px 12px;box-shadow:0 4px 16px rgba(0,0,0,0.35);" +
    "font-size:13px;font-weight:600;";

  const dot = document.createElement("span");
  dot.style.cssText = "width:10px;height:10px;border-radius:50%;background:#22c55e;display:inline-block;";

  const label = document.createElement("span");
  label.textContent = "Spacewalk Active";

  const stopBtn = document.createElement("button");
  stopBtn.textContent = "STOP";
  stopBtn.style.cssText =
    "background:#dc2626;color:#fff;border:none;border-radius:5px;padding:4px 10px;" +
    "font-weight:700;cursor:pointer;font-size:12px;";
  stopBtn.addEventListener("click", () => {
    void chrome.runtime.sendMessage({ type: "SPACEWALK_STOP" });
    host.remove();
  });

  box.append(dot, label, stopBtn);
  shadow.appendChild(box);
  document.documentElement.appendChild(host);
}

function getElementId(el: Element, idx: number): string {
  const existing = el.getAttribute("data-spacewalk-id") || el.id;
  if (existing) {
    el.setAttribute("data-spacewalk-id", existing);
    return existing;
  }
  const assigned = `sw-el-${idx}`;
  el.setAttribute("data-spacewalk-id", assigned);
  return assigned;
}

function fingerprintElement(el: Element, idx: number) {
  const rect = el.getBoundingClientRect();
  const inputEl = el as HTMLInputElement;
  const inputType = (inputEl.type || "").toLowerCase();
  const isPassword = el.tagName === "INPUT" && inputType === "password";
  return {
    element_id: getElementId(el, idx),
    role: el.getAttribute("role") || el.tagName.toLowerCase(),
    text: (el.textContent || el.getAttribute("aria-label") || inputEl.placeholder || "").trim().slice(0, 120),
    type: inputType || el.tagName.toLowerCase(),
    is_password: isPassword,
    bbox: {
      x: Math.round(rect.left),
      y: Math.round(rect.top),
      width: Math.round(rect.width),
      height: Math.round(rect.height),
    },
  };
}

function locateElement(elementId: string): HTMLElement {
  const el =
    document.querySelector(`[data-spacewalk-id="${CSS.escape(elementId)}"]`) ||
    document.getElementById(elementId) ||
    document.querySelector(elementId);
  if (!el || !(el instanceof HTMLElement)) {
    throw new Error(`Element '${elementId}' not found on page`);
  }
  return el;
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "SPACEWALK_INDICATOR") {
    setActiveBanner(Boolean(message.active));
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type !== "SPACEWALK_TOOL") {
    return false;
  }

  try {
    const { tool, args } = message as { tool: string; args: Record<string, unknown> };
    switch (tool) {
      case "read_page": {
        const maxChars = Math.min(50_000, Math.max(100, Number(args.max_chars ?? 12_000)));
        const interactive = Array.from(
          document.querySelectorAll("a,button,input,select,textarea,[role='button'],[role='link']")
        );
        const elements = interactive.slice(0, 120).map((el, i) => fingerprintElement(el, i + 1));
        sendResponse({
          title: document.title,
          url: window.location.href,
          text: (document.body?.innerText || "").slice(0, maxChars),
          elements,
        });
        break;
      }

      case "find_elements": {
        const query = String(args.query ?? "").toLowerCase();
        const roleFilter = args.role ? String(args.role).toLowerCase() : null;
        const candidates = Array.from(
          document.querySelectorAll("a,button,input,select,textarea,[role]")
        );
        const matches = candidates
          .map((el, i) => fingerprintElement(el, i + 1))
          .filter((fp) => {
            const matchesText =
              fp.text.toLowerCase().includes(query) || fp.element_id.toLowerCase().includes(query);
            const matchesRole = !roleFilter || fp.role.toLowerCase() === roleFilter;
            return matchesText && matchesRole;
          })
          .slice(0, 30);
        sendResponse({ matches });
        break;
      }

      case "click": {
        const el = locateElement(String(args.element_id ?? ""));
        el.scrollIntoView({ block: "center", behavior: "instant" });
        el.click();
        sendResponse({ clicked: String(args.element_id), fingerprint: fingerprintElement(el, 0) });
        break;
      }

      case "type_text": {
        const el = locateElement(String(args.element_id ?? ""));
        if (el instanceof HTMLInputElement && el.type.toLowerCase() === "password") {
          throw new Error("Blocked by content script: typing into password fields is forbidden.");
        }
        if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
          el.focus();
          if (args.clear_first) el.value = "";
          el.value = args.clear_first ? String(args.text ?? "") : el.value + String(args.text ?? "");
          el.dispatchEvent(new Event("input", { bubbles: true }));
          el.dispatchEvent(new Event("change", { bubbles: true }));
        } else {
          throw new Error("Target element is not a text input or textarea");
        }
        sendResponse({ typed_len: String(args.text ?? "").length });
        break;
      }

      case "select_option": {
        const el = locateElement(String(args.element_id ?? ""));
        if (!(el instanceof HTMLSelectElement)) {
          throw new Error("Target element is not a <select>");
        }
        el.value = String(args.value ?? "");
        el.dispatchEvent(new Event("change", { bubbles: true }));
        sendResponse({ selected: el.value });
        break;
      }

      case "scroll": {
        const dir = String(args.direction ?? "down");
        const amount = Number(args.amount_px ?? 400);
        const dx = dir === "left" ? -amount : dir === "right" ? amount : 0;
        const dy = dir === "up" ? -amount : dir === "down" ? amount : 0;
        window.scrollBy(dx, dy);
        sendResponse({ scrollX: window.scrollX, scrollY: window.scrollY });
        break;
      }

      case "press_key": {
        const key = String(args.key ?? "Enter");
        const target = (document.activeElement as HTMLElement) || document.body;
        target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
        target.dispatchEvent(new KeyboardEvent("keyup", { key, bubbles: true, cancelable: true }));
        sendResponse({ pressed: key });
        break;
      }

      case "youtube_list_videos":
      case "youtube_play_video": {
        // Filter out ads, Shorts shelves, and hidden renderers so 1..N matches real visible videos!
        const cards = Array.from(
          document.querySelectorAll(
            "ytd-rich-item-renderer, ytd-video-renderer, ytd-compact-video-renderer, ytd-grid-video-renderer"
          )
        );
        const videos: { link: HTMLAnchorElement; title: string }[] = [];
        const seenHrefs = new Set<string>();
        for (const card of cards) {
          if (
            card.querySelector("ytd-ad-slot-renderer, ytd-in-feed-ad-layout-renderer, ytd-reel-item-renderer") ||
            card.closest("ytd-reel-shelf-renderer, ytd-rich-shelf-renderer")
          ) {
            continue;
          }
          const rect = card.getBoundingClientRect();
          if (rect.width === 0 || rect.height === 0) continue;
          const link = card.querySelector<HTMLAnchorElement>(
            "a#video-title-link[href*='/watch'], a#video-title[href*='/watch'], a#thumbnail[href*='/watch']"
          );
          if (!link || !link.href || seenHrefs.has(link.href)) continue;
          const title = (
            card.querySelector("#video-title")?.textContent ||
            link.getAttribute("title") ||
            link.textContent ||
            ""
          ).trim();
          if (!title) continue;
          seenHrefs.add(link.href);
          videos.push({ link, title });
        }

        if (tool === "youtube_list_videos") {
          const maxRes = Math.min(30, Math.max(1, Number(args.max_results ?? 12)));
          sendResponse({
            videos: videos.slice(0, maxRes).map((v, i) => ({
              index: i + 1,
              title: v.title,
              url: v.link.href,
            })),
            total_visible: videos.length,
          });
          break;
        }

        let chosen: { link: HTMLAnchorElement; title: string } | undefined;
        let chosenIndex = 0;
        const titleQuery = args.title_query ? String(args.title_query).toLowerCase().trim() : "";
        if (titleQuery) {
          const idx = videos.findIndex((v) => v.title.toLowerCase().includes(titleQuery));
          if (idx >= 0) {
            chosen = videos[idx];
            chosenIndex = idx + 1;
          }
        }
        if (!chosen && args.index !== undefined && args.index !== null) {
          const index = Math.max(1, Number(args.index));
          if (videos.length >= index) {
            chosen = videos[index - 1];
            chosenIndex = index;
          }
        }
        if (!chosen) {
          throw new Error(
            `Could not find matching YouTube video (visible count=${videos.length}). Try youtube_list_videos first.`
          );
        }
        chosen.link.scrollIntoView({ block: "center", behavior: "instant" });
        chosen.link.click();
        sendResponse({
          played_index: chosenIndex,
          title: chosen.title,
          url: chosen.link.href,
          total_visible: videos.length,
        });
        break;
      }

      case "youtube_control": {
        const action = String(args.action ?? "play_pause");
        const video = document.querySelector<HTMLVideoElement>("video");
        if (!video) {
          throw new Error("No active HTML5 <video> player found on this page.");
        }
        if (action === "play_pause") {
          if (video.paused) void video.play();
          else video.pause();
          sendResponse({ action, paused: video.paused });
        } else if (action === "mute") {
          video.muted = !video.muted;
          sendResponse({ action, muted: video.muted });
        } else if (action === "seek_forward") {
          video.currentTime = Math.min(video.duration || video.currentTime + 10, video.currentTime + 10);
          sendResponse({ action, current_time: Math.round(video.currentTime) });
        } else if (action === "seek_backward") {
          video.currentTime = Math.max(0, video.currentTime - 10);
          sendResponse({ action, current_time: Math.round(video.currentTime) });
        } else if (action === "next") {
          const nextBtn = document.querySelector<HTMLElement>("a.ytp-next-button");
          if (!nextBtn) throw new Error("YouTube Next button not found.");
          nextBtn.click();
          sendResponse({ action, clicked: "ytp-next-button" });
        } else if (action === "fullscreen") {
          const fsBtn = document.querySelector<HTMLElement>("button.ytp-fullscreen-button");
          if (fsBtn) fsBtn.click();
          else void video.requestFullscreen?.();
          sendResponse({ action, toggled: true });
        } else {
          throw new Error(`Unsupported youtube_control action '${action}'`);
        }
        break;
      }

      default:
        sendResponse({ error: `Unsupported content tool '${tool}'` });
    }
  } catch (err) {
    sendResponse({ error: err instanceof Error ? err.message : String(err) });
  }
  return false;
});
