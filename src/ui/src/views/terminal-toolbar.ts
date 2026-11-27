import type { Terminal } from "@xterm/xterm";
import { el } from "../dom";

export interface SearchStripHandle {
  element: HTMLElement;
  toggle: () => void;
  close: () => void;
}

interface TermMatch {
  line: number;
  col: number;
}

export function exportTerminalTranscript(term: Terminal, alias: string): void {
  const buf = term.buffer.active;
  const lines: string[] = [];
  for (let i = 0; i < buf.length; i++) {
    const line = buf.getLine(i);
    if (line) lines.push(line.translateToString(true));
  }
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const safeAlias = alias.replace(/[^A-Za-z0-9._-]+/g, "_") || "terminal";
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  const blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${safeAlias}-${stamp}.log.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function createSearchStrip(getTarget: () => Terminal | null): SearchStripHandle {
  const countLabel = el("span", { className: "muted" }, "0 matches");
  const queryIn = el("input", {
    type: "search",
    className: "input",
    placeholder: "Find in terminal scrollback...",
    "aria-label": "Find in terminal scrollback",
    style: "flex:1;min-width:180px;",
  });

  let matches: TermMatch[] = [];
  let cursor = -1;

  const findMatches = (term: Terminal, raw: string): TermMatch[] => {
    const q = raw.toLowerCase();
    if (!q) return [];
    const found: TermMatch[] = [];
    const buf = term.buffer.active;
    for (let y = 0; y < buf.length; y++) {
      const text = buf.getLine(y)?.translateToString(true);
      if (!text) continue;
      const lower = text.toLowerCase();
      let idx = lower.indexOf(q);
      while (idx !== -1) {
        found.push({ line: y, col: idx });
        idx = lower.indexOf(q, idx + Math.max(1, q.length));
      }
    }
    return found;
  };

  const jump = (delta: number): void => {
    const term = getTarget();
    const query = queryIn.value;
    if (!term || !query) {
      matches = [];
      cursor = -1;
      countLabel.textContent = "0 matches";
      return;
    }
    matches = findMatches(term, query);
    if (matches.length === 0) {
      cursor = -1;
      term.clearSelection();
      countLabel.textContent = "0 matches";
      return;
    }
    cursor = cursor < 0
      ? (delta < 0 ? matches.length - 1 : 0)
      : (cursor + delta + matches.length) % matches.length;
    const hit = matches[cursor]!;
    term.scrollToLine(Math.max(0, hit.line - 4));
    term.select(hit.col, hit.line, query.length);
    countLabel.textContent = `${cursor + 1} / ${matches.length}`;
  };

  queryIn.addEventListener("input", () => { cursor = -1; jump(0); });
  queryIn.addEventListener("keydown", (ev: KeyboardEvent) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      jump(ev.shiftKey ? -1 : 1);
    } else if (ev.key === "Escape") {
      ev.preventDefault();
      close();
    }
  });

  const strip = el(
    "div",
    { className: "terminal-search-bar", role: "search", "aria-label": "Search terminal scrollback", hidden: true },
    queryIn,
    countLabel,
    el("button", { type: "button", className: "btn sm", onClick: () => jump(-1) }, "Prev"),
    el("button", { type: "button", className: "btn sm", onClick: () => jump(1) }, "Next"),
    el("button", { type: "button", className: "btn ghost sm", onClick: () => close() }, "Close"),
  );

  function close(): void {
    strip.hidden = true;
    getTarget()?.focus();
  }

  function toggle(): void {
    strip.hidden = !strip.hidden;
    if (!strip.hidden) {
      queryIn.focus();
      queryIn.select();
    } else {
      getTarget()?.focus();
    }
  }

  return { element: strip, toggle, close };
}
