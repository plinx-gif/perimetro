import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "./App";

const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const XSS = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>';

type Routes = Record<string, { status?: number; body: unknown }>;

function mockFetch(routes: Routes) {
  const calls: { path: string; init: RequestInit }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init: RequestInit) => {
      calls.push({ path, init });
      const route = routes[`${init.method ?? "GET"} ${path}`];
      if (route === undefined) {
        return Promise.resolve(new Response(JSON.stringify({ detail: "?" }), { status: 404 }));
      }
      return Promise.resolve(
        new Response(JSON.stringify(route.body), { status: route.status ?? 200 }),
      );
    }),
  );
  return calls;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

const signedIn: Routes = {
  "GET /auth/session": { body: { autenticado: true } },
  "GET /api/v1/me": {
    body: { email: "ana@exemplo.pt", organizations: [{ id: ORG, name: XSS, role: "viewer" }] },
  },
  [`GET /api/v1/orgs/${ORG}/findings?limit=500`]: {
    body: [
      {
        id: "f1",
        cve: null,
        rule: XSS,
        tier: "P1",
        score: 97.5,
        confidence: "validado",
        status: "aberto",
        hostname: XSS,
        port: 443,
        aberto_desde: "2026-12-01T10:00:00Z",
        prazo: "2026-12-04T10:00:00Z",
        prazo_ultrapassado: true,
      },
    ],
  },
};

describe("App", () => {
  it("mostra o botão de entrar sem sessão", async () => {
    mockFetch({ "GET /auth/session": { body: { autenticado: false } } });
    render(<App />);
    const link = await screen.findByRole("link", { name: "Entrar" });
    expect(link.getAttribute("href")).toBe("/auth/login");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("pede para entrar outra vez quando falta o segundo fator", async () => {
    window.history.replaceState(null, "", "/?erro=mfa");
    mockFetch({ "GET /auth/session": { body: { autenticado: false } } });
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toContain("segundo fator");
    const link = screen.getByRole("link", { name: "Entrar" });
    expect(link.getAttribute("href")).toBe("/auth/login?novamente=1");
  });

  it("abre no assistente enquanto não houver um scan concluído", async () => {
    mockFetch({
      ...signedIn,
      [`GET /api/v1/orgs/${ORG}/scans`]: { body: [] },
      [`GET /api/v1/orgs/${ORG}/domains`]: { body: [] },
    });
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Primeiro scan" })).toBeTruthy();
  });

  it("indica falha de login", async () => {
    window.history.replaceState(null, "", "/?erro=login");
    mockFetch({ "GET /auth/session": { body: { autenticado: false } } });
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveProperty(
      "textContent",
      "O início de sessão falhou. Tente de novo.",
    );
  });

  it("mostra dados da API como texto, nunca como HTML", async () => {
    mockFetch(signedIn);
    const { container } = render(<App />);
    await screen.findByText("97,5");
    expect(screen.getAllByText(XSS).length).toBeGreaterThanOrEqual(2);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect((window as unknown as { pwned?: number }).pwned).toBeUndefined();
  });

  it("viewer vê exportações mas não formulários de alteração", async () => {
    mockFetch({
      ...signedIn,
      [`GET /api/v1/orgs/${ORG}/domains`]: { body: [] },
      [`GET /api/v1/orgs/${ORG}/scans`]: { body: [] },
    });
    render(<App />);
    await screen.findByRole("heading", { name: "Primeiro scan" });
    fireEvent.click(screen.getByRole("button", { name: "Achados" }));
    const csv = await screen.findByRole("link", { name: "Exportar CSV" });
    expect(csv.getAttribute("href")).toBe(`/api/v1/orgs/${ORG}/findings.csv`);
    fireEvent.click(screen.getByRole("button", { name: "Domínios" }));
    await screen.findByText("Sem domínios registados.");
    expect(screen.queryByRole("button", { name: "Registar" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Scans" }));
    await screen.findByText("Sem scans.");
    expect(screen.queryByRole("button", { name: "Pedir scan" })).toBeNull();
  });

  it("volta ao ecrã de entrada quando a sessão expira", async () => {
    mockFetch({
      ...signedIn,
      [`GET /api/v1/orgs/${ORG}/findings?limit=500`]: { status: 401, body: { detail: "x" } },
    });
    render(<App />);
    await screen.findByRole("link", { name: "Entrar" });
  });

  it("logout recusa URL perigoso devolvido pelo servidor", async () => {
    const calls = mockFetch({
      ...signedIn,
      "POST /auth/logout": { body: { logout_url: "javascript:window.pwned=1" } },
    });
    const assign = vi.fn();
    vi.stubGlobal("location", { origin: window.location.origin, search: "", assign });
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "Terminar sessão" }));
    await waitFor(() => {
      expect(assign).toHaveBeenCalledWith("/");
    });
    const logout = calls.find((c) => c.path === "/auth/logout");
    expect(logout?.init.headers).toMatchObject({ "X-Perimetro-Csrf": "1" });
  });
});

describe("Separador de alertas", () => {
  it("só aparece a administradores", async () => {
    mockFetch(signedIn);
    render(<App />);
    await screen.findByRole("button", { name: "Achados" });
    expect(screen.queryByRole("button", { name: "Alertas" })).toBeNull();
    cleanup();
    mockFetch({
      ...signedIn,
      "GET /api/v1/me": {
        body: { email: null, organizations: [{ id: ORG, name: "Org", role: "admin" }] },
      },
    });
    render(<App />);
    expect(await screen.findByRole("button", { name: "Alertas" })).toBeTruthy();
  });
});
