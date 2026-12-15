import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { Organization } from "../api";
import { Alerts } from "./Alerts";

const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const CH = "3c9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6d";
const BASE = `/api/v1/orgs/${ORG}`;

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const existing = {
  id: CH,
  kind: "webhook",
  target: "https://hooks.exemplo.pt/x",
  min_tier: "P2",
  enabled: true,
  last_status: "pendente",
  last_error: "o recetor respondeu 500",
};

function serve(post: { status: number; body: unknown }) {
  const calls: { path: string; init: RequestInit }[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init: RequestInit) => {
      calls.push({ path, init });
      const key = `${init.method ?? "GET"} ${path}`;
      if (key === `GET ${BASE}/alerts`) {
        return Promise.resolve(new Response(JSON.stringify([existing])));
      }
      if (key === `POST ${BASE}/alerts`) {
        return Promise.resolve(
          new Response(JSON.stringify(post.body), { status: post.status }),
        );
      }
      if (key === `DELETE ${BASE}/alerts/${CH}`) {
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return Promise.resolve(new Response("{}", { status: 404 }));
    }),
  );
  return calls;
}

const org: Organization = { id: ORG, name: "Org", role: "admin" };

describe("Alerts", () => {
  it("lista canais com o último estado e mostra o segredo só na criação", async () => {
    const calls = serve({
      status: 201,
      body: {
        ...existing,
        id: CH,
        target: "https://novo.exemplo.pt/h",
        segredo: "s3gr3do",
      },
    });
    render(<Alerts org={org} onUnauthorized={() => undefined} />);
    const row = (await screen.findByText("https://hooks.exemplo.pt/x")).closest(
      "tr",
    );
    expect(row).not.toBeNull();
    expect(
      within(row as HTMLElement).getByText(/a tentar de novo/),
    ).toBeTruthy();
    expect(within(row as HTMLElement).getByText(/respondeu 500/)).toBeTruthy();
    expect(screen.queryByTestId("segredo")).toBeNull();

    fireEvent.change(screen.getByLabelText("Destino"), {
      target: { value: "  https://novo.exemplo.pt/h  " },
    });
    fireEvent.change(screen.getByLabelText("Prioridades"), {
      target: { value: "P4" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Adicionar" }));
    expect((await screen.findByTestId("segredo")).textContent).toBe("s3gr3do");
    const post = calls.find((c) => c.init.method === "POST");
    expect(JSON.parse(post?.init.body as string)).toEqual({
      kind: "webhook",
      target: "https://novo.exemplo.pt/h",
      min_tier: "P4",
    });
    expect(
      (post?.init.headers as Record<string, string>)["X-Perimetro-Csrf"],
    ).toBe("1");
  });

  it("mostra a recusa da API (destino inseguro) sem segredo", async () => {
    serve({ status: 422, body: { detail: "o webhook tem de usar https" } });
    render(<Alerts org={org} onUnauthorized={() => undefined} />);
    await screen.findByText("https://hooks.exemplo.pt/x");
    fireEvent.change(screen.getByLabelText("Destino"), {
      target: { value: "http://x.pt/" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Adicionar" }));
    await screen.findByText("o webhook tem de usar https");
    expect(screen.queryByTestId("segredo")).toBeNull();
  });

  it("remove um canal", async () => {
    const calls = serve({ status: 201, body: existing });
    render(<Alerts org={org} onUnauthorized={() => undefined} />);
    await screen.findByText("https://hooks.exemplo.pt/x");
    fireEvent.click(screen.getByRole("button", { name: "Remover" }));
    await screen.findByText("Canal removido.");
    expect(
      calls.some(
        (c) => c.init.method === "DELETE" && c.path === `${BASE}/alerts/${CH}`,
      ),
    ).toBe(true);
  });

  it("textos de destino são texto, nunca HTML", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve(
          new Response(
            JSON.stringify([
              { ...existing, target: "<img src=x onerror=alert(1)>" },
            ]),
          ),
        ),
      ),
    );
    const { container } = render(
      <Alerts org={org} onUnauthorized={() => undefined} />,
    );
    await screen.findByText("<img src=x onerror=alert(1)>");
    expect(container.querySelector("img")).toBeNull();
  });
});
