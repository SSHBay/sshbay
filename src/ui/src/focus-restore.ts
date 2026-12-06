/**
 * Post-render focus and scroll restoration (`SH-06` / `WP-B0`).
 * Captures `[data-focus-key]` focus state (plus text selection & direction for inputs) and
 * `[data-scroll-key]` scroll offsets across `replaceChildren()` re-renders.
 */

export interface RenderFocusSnapshot {
  focusKey: string | null;
  selectionStart: number | null;
  selectionEnd: number | null;
  selectionDirection: "forward" | "backward" | "none" | null;
  scrollTops: Map<string, number>;
  scrollLefts: Map<string, number>;
}

function isDistinctInteractiveControl(el: HTMLElement): boolean {
  const tag = el.tagName;
  if (tag === "BUTTON" || tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA") return true;
  if (tag === "A" && el.hasAttribute("href")) return true;
  return el.hasAttribute("tabindex");
}

export function captureRenderSnapshot(root: HTMLElement): RenderFocusSnapshot {
  const scrollTops = new Map<string, number>();
  const scrollLefts = new Map<string, number>();
  const scrollers = root.querySelectorAll<HTMLElement>("[data-scroll-key]");
  for (const el of scrollers) {
    const key = el.getAttribute("data-scroll-key");
    if (!key) continue;
    scrollTops.set(key, el.scrollTop);
    scrollLefts.set(key, el.scrollLeft);
  }

  let focusKey: string | null = null;
  let selectionStart: number | null = null;
  let selectionEnd: number | null = null;
  let selectionDirection: "forward" | "backward" | "none" | null = null;
  const active = document.activeElement;
  if (active instanceof HTMLElement && root.contains(active)) {
    const directKey = active.getAttribute("data-focus-key");
    const keyed = directKey
      ? active
      : isDistinctInteractiveControl(active)
        ? null
        : active.closest<HTMLElement>("[data-focus-key]");
    if (keyed && root.contains(keyed)) {
      focusKey = keyed.getAttribute("data-focus-key");
      if (active === keyed && (active instanceof HTMLInputElement || active instanceof HTMLTextAreaElement)) {
        try {
          selectionStart = active.selectionStart;
          selectionEnd = active.selectionEnd;
          selectionDirection = active.selectionDirection;
        } catch {
          selectionStart = null;
          selectionEnd = null;
          selectionDirection = null;
        }
      }
    }
  }

  return { focusKey, selectionStart, selectionEnd, selectionDirection, scrollTops, scrollLefts };
}

export function restoreScrollPositions(root: HTMLElement, snap: RenderFocusSnapshot): void {
  for (const [key, top] of snap.scrollTops) {
    const el = findByDataAttr(root, "data-scroll-key", key);
    if (el) {
      el.scrollTop = top;
      const left = snap.scrollLefts.get(key);
      if (left !== undefined) el.scrollLeft = left;
    }
  }
}

export function restoreFocusedKey(root: HTMLElement, snap: RenderFocusSnapshot): boolean {
  if (!snap.focusKey) return false;
  const target = findByDataAttr(root, "data-focus-key", snap.focusKey);
  if (!target) return false;
  target.focus({ preventScroll: true });
  if (
    snap.selectionStart !== null &&
    snap.selectionEnd !== null &&
    (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement)
  ) {
    try {
      target.setSelectionRange(snap.selectionStart, snap.selectionEnd, snap.selectionDirection ?? undefined);
    } catch { /* input type may not support selection range */ }
  }
  return document.activeElement === target;
}

export function restoreRenderSnapshot(root: HTMLElement, snap: RenderFocusSnapshot): boolean {
  restoreScrollPositions(root, snap);
  return restoreFocusedKey(root, snap);
}

function findByDataAttr(root: HTMLElement, attr: string, value: string): HTMLElement | null {
  const candidates = root.querySelectorAll<HTMLElement>(`[${attr}]`);
  for (const node of candidates) {
    if (node.getAttribute(attr) === value) return node;
  }
  return null;
}
