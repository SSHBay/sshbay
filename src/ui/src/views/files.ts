import type { CommanderHost } from "../commander-ops";
import { renderCommanderView } from "./commander";

export function renderFilesView(host: CommanderHost, extraActions?: HTMLElement | null): HTMLElement {
  return renderCommanderView(host, extraActions);
}
