import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

// Complementa o ESLint: nenhum ficheiro de código do painel usa sinks de XSS ou
// guarda dados em armazenamento acessível a scripts.
const FORBIDDEN = [
  "dangerouslySetInnerHTML",
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "document.write",
  "eval(",
  "new Function",
  "localStorage",
  "sessionStorage",
  "indexedDB",
  "document.cookie",
];

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return files(path);
    return /\.(ts|tsx)$/.test(name) && !name.endsWith(".test.ts") && !name.endsWith(".test.tsx")
      ? [path]
      : [];
  });
}

describe("código do painel", () => {
  it("não usa sinks de XSS nem armazenamento no browser", () => {
    const sources = files(join(import.meta.dirname));
    expect(sources.length).toBeGreaterThan(5);
    for (const path of sources) {
      const text = readFileSync(path, "utf8");
      for (const token of FORBIDDEN) {
        expect(text.includes(token), `${path}: ${token}`).toBe(false);
      }
    }
  });
});
