import { useCallback, useEffect, useState } from "react";

import { ApiError, api, safeLogoutUrl, type Me, type Organization } from "./api";
import { Marca } from "./Marca";
import { Alerts } from "./views/Alerts";
import { Ativos } from "./views/Ativos";
import { Domains } from "./views/Domains";
import { Findings } from "./views/Findings";
import { PrimeiroScan } from "./views/PrimeiroScan";
import { Scans } from "./views/Scans";

type Tab = "inicio" | "dominios" | "scans" | "achados" | "ativos" | "alertas";

const TABS: { id: Tab; label: string; adminOnly?: boolean }[] = [
  { id: "inicio", label: "Início" },
  { id: "dominios", label: "Domínios" },
  { id: "scans", label: "Scans" },
  { id: "achados", label: "Achados" },
  { id: "ativos", label: "Ativos" },
  { id: "alertas", label: "Alertas", adminOnly: true },
];

type LoginError = "login" | "mfa" | null;

function loginErrorFromUrl(): LoginError {
  const value = new URLSearchParams(window.location.search).get("erro");
  return value === "login" || value === "mfa" ? value : null;
}

type State =
  | { kind: "a-carregar" }
  | { kind: "anonimo"; loginError: LoginError }
  | { kind: "autenticado"; me: Me }
  | { kind: "erro"; message: string };

export function App() {
  const [state, setState] = useState<State>({ kind: "a-carregar" });
  const [orgId, setOrgId] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("achados");

  const onUnauthorized = useCallback(() => {
    setState({ kind: "anonimo", loginError: null });
  }, []);

  useEffect(() => {
    const loginError = loginErrorFromUrl();
    const ctl = { active: true };
    (async () => {
      const session = await api.session();
      if (!session.autenticado) {
        if (ctl.active) setState({ kind: "anonimo", loginError });
        return;
      }
      const me = await api.me();
      if (!ctl.active) return;
      setState({ kind: "autenticado", me });
      const first = me.organizations.at(0);
      setOrgId(first?.id ?? null);
      // Sem nenhum scan concluído, o painel abre no assistente do primeiro scan.
      if (first !== undefined) {
        const scans = await api.scans(first.id).catch(() => null);
        if (scans !== null && !scans.some((s) => s.status === "done")) {
          setTab("inicio");
        }
      }
    })().catch((err: unknown) => {
      if (!ctl.active) return;
      if (err instanceof ApiError && err.status === 401) {
        setState({ kind: "anonimo", loginError });
      } else {
        setState({ kind: "erro", message: "Não foi possível contactar o servidor." });
      }
    });
    return () => {
      ctl.active = false;
    };
  }, []);

  const logout = async () => {
    try {
      const { logout_url } = await api.logout();
      window.location.assign(safeLogoutUrl(logout_url, window.location.origin));
    } catch {
      window.location.assign("/");
    }
  };

  if (state.kind === "a-carregar") {
    return <main className="centro">A carregar…</main>;
  }
  if (state.kind === "erro") {
    return (
      <main className="centro" role="alert">
        {state.message}
      </main>
    );
  }
  if (state.kind === "anonimo") {
    return (
      <main className="centro">
        <Marca />
        <h1>O que a internet vê da sua organização</h1>
        <p className="discreto">
          Domínios, serviços expostos e vulnerabilidades, por ordem de urgência.
        </p>
        {state.loginError === "login" && (
          <p className="erro" role="alert">
            O início de sessão falhou. Tente de novo.
          </p>
        )}
        {state.loginError === "mfa" && (
          <p className="erro" role="alert">
            Falta o segundo fator nesta sessão. Se acabou de configurar a aplicação de
            autenticação, entre outra vez com o código que ela mostra.
          </p>
        )}
        <a
          className="botao principal"
          href={state.loginError === "mfa" ? "/auth/login?novamente=1" : "/auth/login"}
        >
          Entrar
        </a>
      </main>
    );
  }

  const org: Organization | undefined = state.me.organizations.find((o) => o.id === orgId);
  return (
    <div className="painel">
      <header>
        <Marca />
        {state.me.organizations.length > 1 && (
          <label className="org">
            Organização{" "}
            <select
              value={orgId ?? ""}
              onChange={(e) => {
                setOrgId(e.target.value);
              }}
            >
              {state.me.organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </select>
          </label>
        )}
        {org && state.me.organizations.length === 1 && <span className="org">{org.name}</span>}
        <span className="espaco" />
        {state.me.email && <span className="discreto">{state.me.email}</span>}
        <button type="button" className="texto" onClick={() => void logout()}>
          Terminar sessão
        </button>
      </header>
      {org === undefined ? (
        <main>
          <p>Ainda não pertence a nenhuma organização. Peça acesso a um administrador.</p>
        </main>
      ) : (
        <main>
          <nav aria-label="Secções">
            {TABS.filter((t) => !t.adminOnly || org.role === "admin").map((t) => (
              <button
                key={t.id}
                type="button"
                className={t.id === tab ? "ativo" : ""}
                aria-current={t.id === tab ? "page" : undefined}
                onClick={() => {
                  setTab(t.id);
                }}
              >
                {t.label}
              </button>
            ))}
          </nav>
          {tab === "inicio" && (
            <PrimeiroScan
              org={org}
              onUnauthorized={onUnauthorized}
              onDone={() => {
                setTab("achados");
              }}
            />
          )}
          {tab === "dominios" && (
            <Domains org={org} onUnauthorized={onUnauthorized} />
          )}
          {tab === "scans" && <Scans org={org} onUnauthorized={onUnauthorized} />}
          {tab === "achados" && <Findings org={org} onUnauthorized={onUnauthorized} />}
          {tab === "ativos" && <Ativos org={org} onUnauthorized={onUnauthorized} />}
          {tab === "alertas" && org.role === "admin" && (
            <Alerts org={org} onUnauthorized={onUnauthorized} />
          )}
        </main>
      )}
    </div>
  );
}
