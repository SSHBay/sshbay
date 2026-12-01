import { startSshbayUi } from "./app";
import { startDetachedApp } from "./detached-app";
import { isDetachedWindowUrl } from "./detached-pane";
import type { UiExtension } from "./ui-extensions";

const mount = document.getElementById("app");
if (mount) {
  // AR-02 embedder/test seam (requires strict CSP / trusted host injection only).
  const bootExtensions = (window as unknown as { __SSHBAY_UI_EXTENSIONS__?: UiExtension[] }).__SSHBAY_UI_EXTENSIONS__;
  const list = Array.isArray(bootExtensions) ? bootExtensions : [];
  void (isDetachedWindowUrl() ? startDetachedApp(mount) : startSshbayUi(mount, list));
}
