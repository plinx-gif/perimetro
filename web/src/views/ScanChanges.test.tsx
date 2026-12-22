import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ScanChanges } from "./ScanChanges";

const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const SCAN = "1c9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6b";
const XSS = '<img src=x onerror="window.pwned=1">';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function serve(status: number, body: unknown) {
  const fetch = vi.fn(() => Promise.resolve(new Response(JSON.stringify(body), { status })));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

describe("ScanChanges", () => {
  it("mostra os totais e as alterações como texto", async () => {
    const fetch = serve(200, {
      scan_id: SCAN,
      novos: 1,
      corrigidos: 2,
      reabertos: 0,
      changes: [
        {
          kind: "corrigido",
          finding_id: "f1",
          cve: null,
          rule: XSS,
          tier: "P1",
          hostname: "www.exemplo.pt",
          port: 443,
        },
      ],
    });
    render(<ScanChanges org={ORG} scan={SCAN} onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    expect(await screen.findByText("1 novos · 2 corrigidos · 0 reabertos")).toBeTruthy();
    expect(screen.getByText("Corrigido")).toBeTruthy();
    expect(screen.getByText(XSS)).toBeTruthy(); // texto, não HTML
    expect(document.querySelector("img")).toBeNull();
    expect(fetch).toHaveBeenCalledWith(
      `/api/v1/orgs/${ORG}/scans/${SCAN}/changes`,
      expect.objectContaining({ credentials: "same-origin", redirect: "error" }),
    );
  });

  it("recusa identificadores que mudariam a rota", async () => {
    const fetch = serve(200, {});
    render(<ScanChanges org={ORG} scan="../../admin" onUnauthorized={() => undefined} onNavigate={() => undefined} />);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(fetch).not.toHaveBeenCalled();
  });
});
