// @vitest-environment node
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// As fontes do painel são as oficiais, sem alterações (ADR 0022 e 0032).
const PINNED: Record<string, string> = {
  "IBMPlexSans-Regular.woff2": "78efbe80177406a1b80d5925e706e3366290bf0d5309d7b0bd2d7f0d607f3c4c",
  "IBMPlexSans-Medium.woff2": "0497fab52b9c10f9efbec00be509b16d449a1e277098f03af929ef1e7cbddb54",
  "IBMPlexSans-SemiBold.woff2": "0fe2655c3c88b0b4c578b0046333fde7fb60d18419b9d07b4a1e115ac893e7f6",
  "IBMPlexSerif-SemiBold.woff2": "030d808e82f99ebe5c21d50745bd06e5ce16ad9e94b360f5adcc19362beb5344",
  "IBMPlexMono-Regular.woff2": "ba204497f16b6d334cee9d1e963a831b73e3a56e1d6300a8489d18df7214b350",
};

const dir = new URL("./assets/fonts/", import.meta.url);

describe("fontes do painel", () => {
  it.each(Object.entries(PINNED))("%s tem o SHA-256 fixado", (name, digest) => {
    const data = readFileSync(new URL(name, dir));
    expect(createHash("sha256").update(data).digest("hex")).toBe(digest);
  });

  it("vêm com a licença OFL", () => {
    expect(readFileSync(new URL("OFL-IBMPlex.txt", dir), "utf-8")).toContain(
      "SIL OPEN FONT LICENSE Version 1.1",
    );
  });

  it("o CSS só carrega fontes locais", () => {
    const css = readFileSync(new URL("./styles.css", import.meta.url), "utf-8");
    const urls = [...css.matchAll(/url\("([^"]+)"\)/g)].map((m) => m[1] ?? "");
    expect(urls).toHaveLength(Object.keys(PINNED).length);
    expect(urls.every((u) => u.startsWith("./assets/fonts/") && u.endsWith(".woff2"))).toBe(true);
    expect(css).not.toMatch(/@import|https?:/);
  });
});
