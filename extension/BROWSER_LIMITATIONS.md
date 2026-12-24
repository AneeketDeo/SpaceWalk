# Browser Security Boundaries & Limitations (Manifest V3)

Spacewalk **documents and respects** browser-enforced boundaries rather than attempting to work around them:

1. **Restricted Internal Pages:** Chrome and Edge strictly forbid content scripts and `chrome.debugger` on `chrome://`, `edge://`, `about:`, `devtools://`, `chrome-extension://`, the Chrome Web Store (`https://chromewebstore.google.com`), and Edge Add-ons (`https://microsoftedge.microsoft.com/addons`). Spacewalk detects these URLs upfront and returns a clean `RESTRICTED_URL` refusal.
2. **Enterprise Policies:** Hosts blocked via enterprise `ExtensionSettings` (`runtime_blocked_hosts`) cannot be scripted or debugged.
3. **Local `file://` URLs:** Disabled unless the user explicitly enables *"Allow access to file URLs"* in the browser's extension settings.
4. **Native Messaging Message Cap:** Chrome/Edge enforce a **1 MB maximum** message size from native host → extension. Oversized responses are rejected cleanly rather than crashing the port.
5. **`chrome.debugger` Infobar:** Attaching `chrome.debugger` displays a visible browser infobar. Spacewalk only attaches it where content scripts cannot operate (e.g., `uploads` via CDP `DOM.setFileInputFiles`) and detaches immediately afterward.
6. **No Cookie or Credential Access:** The extension manifest deliberately omits the `cookies` permission, and both the content script and Python policy engine refuse typing into `<input type="password">` fields.
