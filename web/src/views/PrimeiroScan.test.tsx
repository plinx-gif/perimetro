import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Domain, Organization, Scan } from "../api";
import { PrimeiroScan, currentStep } from "./PrimeiroScan";

const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const DOM = "1c9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const admin: Organization = { id: ORG, name: "Org", role: "admin" };

const domain = (status: string): Domain => ({
  id: DOM,
  name: "empresa.pt",
  status,
  txt_record_name: "_perimetro.empresa.pt",
  txt_record_value: "perimetro-verificacao=abc",
});
const scan = (status: string, reason = ""): Scan => ({
  id: "2c9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a",
  domain_id: DOM,
  status,
  reason,
  hostnames: ["empresa.pt"],
  steps: [],
});

function mockApi(domains: Domain[], scans: Scan[]) {
  const calls: { path: string; method: string; body: unknown }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init: RequestInit) => {
      const method = init.method ?? "GET";
      calls.push({ path, method, body: typeof init.body === "string" ? JSON.parse(init.body) : null });
      let body: unknown = { detail: "?" };
      if (path.endsWith("/domains")) body = method === "GET" ? domains : domain("pending");
      if (path.endsWith("/scans")) body = method === "GET" ? scans : scan("queued");
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
    }),
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("currentStep", () => {
  it("segue domínio, TXT, scan, a correr e relatório", () => {
    expect(currentStep([], [])).toBe("dominio");
    expect(currentStep([domain("pending")], [])).toBe("txt");
    expect(currentStep([domain("verified")], [])).toBe("scan");
    expect(currentStep([domain("verified")], [scan("failed")])).toBe("scan");
    expect(currentStep([domain("verified")], [scan("running")])).toBe("a-correr");
    expect(currentStep([domain("verified")], [scan("done")])).toBe("relatorio");
  });
});

describe("PrimeiroScan", () => {
  it("mostra o registo TXT como texto", async () => {
    mockApi([{ ...domain("pending"), txt_record_value: '<img src=x onerror="1">' }], []);
    const { container } = render(
      <PrimeiroScan org={admin} onUnauthorized={() => undefined} onDone={() => undefined} />,
    );
    expect(await screen.findByText('<img src=x onerror="1">')).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByRole("button", { name: "Verificar agora" })).toBeTruthy();
  });

  it("pede o scan com o domínio e o www por omissão", async () => {
    const calls = mockApi([domain("verified")], []);
    render(<PrimeiroScan org={admin} onUnauthorized={() => undefined} onDone={() => undefined} />);
    fireEvent.click(await screen.findByRole("button", { name: "Começar o scan" }));
    await vi.waitFor(() => {
      expect(calls.some((c) => c.method === "POST" && c.path.endsWith("/scans"))).toBe(true);
    });
    const post = calls.find((c) => c.method === "POST");
    expect(post?.body).toEqual({ domain_id: DOM, hostnames: ["empresa.pt", "www.empresa.pt"] });
  });

  it("mostra o motivo do último scan falhado", async () => {
    mockApi([domain("verified")], [scan("failed", "nenhum alvo autorizado")]);
    render(<PrimeiroScan org={admin} onUnauthorized={() => undefined} onDone={() => undefined} />);
    expect((await screen.findByRole("alert")).textContent).toContain("nenhum alvo autorizado");
  });

  it("no fim liga ao relatório executivo", async () => {
    mockApi([domain("verified")], [scan("done")]);
    render(<PrimeiroScan org={admin} onUnauthorized={() => undefined} onDone={() => undefined} />);
    const link = await screen.findByRole("link", { name: "Relatório executivo (PDF)" });
    expect(link.getAttribute("href")).toBe(`/api/v1/orgs/${ORG}/report-executivo.pdf`);
  });

  it("viewer não vê formulários", async () => {
    mockApi([], []);
    render(
      <PrimeiroScan
        org={{ ...admin, role: "viewer" }}
        onUnauthorized={() => undefined}
        onDone={() => undefined}
      />,
    );
    expect(await screen.findByText(/Um administrador tem de registar/)).toBeTruthy();
    expect(screen.queryByRole("textbox")).toBeNull();
  });
});
