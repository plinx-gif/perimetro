import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, api, exportUrls, parseHostnames, safeId, safeLogoutUrl } from "./api";

const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("safeId", () => {
  it("aceita só UUID", () => {
    expect(safeId(ORG)).toBe(ORG);
    for (const bad of [
      "../admin",
      `${ORG}/../x`,
      `../${ORG}`,
      `x/${ORG}`,
      "",
      "abc",
      `${ORG}?x=1`,
      `${ORG}\n`,
      ORG.toUpperCase(),
    ]) {
      expect(() => safeId(bad)).toThrow(ApiError);
    }
  });

  it("protege os URL de exportação", () => {
    expect(exportUrls(ORG).csv).toBe(`/api/v1/orgs/${ORG}/findings.csv`);
    expect(exportUrls(ORG).executive).toBe(`/api/v1/orgs/${ORG}/report-executivo.pdf`);
    expect(() => exportUrls("../../auth/logout")).toThrow(ApiError);
  });
});

describe("safeLogoutUrl", () => {
  const origin = "https://perimetro.exemplo.pt";
  it("aceita https e a própria origem", () => {
    expect(safeLogoutUrl("https://idp.exemplo.pt/logout?x=1", origin)).toBe(
      "https://idp.exemplo.pt/logout?x=1",
    );
    expect(safeLogoutUrl("/", origin)).toBe(`${origin}/`);
  });
  it("recusa esquemas perigosos", () => {
    for (const bad of [
      "javascript:alert(1)",
      "JAVASCRIPT:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "http://idp.exemplo.pt/logout",
      "vbscript:x",
    ]) {
      expect(safeLogoutUrl(bad, origin)).toBe("/");
    }
  });
});

describe("parseHostnames", () => {
  it("separa, normaliza e remove repetidos", () => {
    expect(parseHostnames(" WWW.exemplo.pt,api.exemplo.pt\nwww.exemplo.pt ;  ")).toEqual([
      "www.exemplo.pt",
      "api.exemplo.pt",
    ]);
    expect(parseHostnames("")).toEqual([]);
    expect(parseHostnames(Array.from({ length: 300 }, (_, i) => `h${String(i)}.pt`).join(" ")))
      .toHaveLength(256);
  });
});

describe("pedidos", () => {
  it("envia o cabeçalho anti-CSRF, só cookies da mesma origem e sem redirecionamentos", async () => {
    const fetchMock = vi.fn(() =>
      Promise.resolve(new Response(JSON.stringify({ id: ORG }), { status: 201 })),
    );
    vi.stubGlobal("fetch", fetchMock);
    await api.addDomain(ORG, "exemplo.pt");
    const [path, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(path).toBe(`/api/v1/orgs/${ORG}/domains`);
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    expect(init.redirect).toBe("error");
    expect(init.headers).toMatchObject({
      "X-Perimetro-Csrf": "1",
      "Content-Type": "application/json",
    });
    expect(init.body).toBe(JSON.stringify({ name: "exemplo.pt" }));
  });

  it("converte erros em ApiError com a mensagem da API", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(new Response(JSON.stringify({ detail: "papel insuficiente" }), { status: 403 })),
      ),
    );
    await expect(api.scans(ORG)).rejects.toMatchObject({ status: 403, message: "papel insuficiente" });
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response("<html>", { status: 502 }))));
    await expect(api.scans(ORG)).rejects.toMatchObject({ status: 502, message: "erro 502" });
  });
});
