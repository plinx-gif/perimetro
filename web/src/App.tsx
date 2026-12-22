import { Fragment, useCallback, useEffect, useState } from "react";

import { ApiError, api, safeLogoutUrl, type Me, type Organization, type Role } from "./api";
import { Marca } from "./Marca";
import { formatRoute, parseRoute, type Route, type Tab } from "./route";
import { Alerts } from "./views/Alerts";
import { Ativos } from "./views/Ativos";
import { Conformidade } from "./views/Conformidade";
import { Domains } from "./views/Domains";
import { Findings } from "./views/Findings";
import { Overview } from "./views/Overview";
import { Scans } from "./views/Scans";

/** Navegação por finalidade: o que está exposto, como se opera, o que se configura. */
const GROUPS: { label: string; tabs: { id: Tab; label: string; adminOnly?: boolean }[] }[] = [
  {
    label: "Exposição",
    tabs: [
      { id: "visao", label: "Visão geral" },
      { id: "achados", label: "Achados" },
      { id: "ativos", label: "Ativos" },
      { id: "conformidade", label: "Conformidade" },
    ],
  },
  {
    label: "Operação",
    tabs: [
      { id: "scans", label: "Scans" },
      { id: "dominios", label: "Domínios" },
    ],
  },
  {
    label: "Configuração",
    tabs: [{ id: "alertas", label: "Alertas", adminOnly: true }],
  },
];

const ROLE: Record<Role, string> = {
  viewer: "Leitura",
  analyst: "Analista",
  admin: "Administrador",
};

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

function SignIn({ loginError }: { loginError: LoginError }) {
  return (
    <div className="entrada">
      <header className="entrada-marca">
        <Marca />
        <h1>O que a internet vê da sua organização</h1>
        <dl className="pilares">
          <div>
            <dt>Só o que é seu</dt>
            <dd>Analisa apenas domínios com posse provada por registo TXT.</dd>
          </div>
          <div>
            <dt>Por ordem de urgência</dt>
            <dd>Exploração confirmada (KEV), depois probabilidade (EPSS) e gravidade (CVSS).</dd>
          </div>
          <div>
            <dt>Com prova e correção</dt>
            <dd>Cada achado traz o prazo, a evidência e a configuração a aplicar.</dd>
          </div>
        </dl>
      </header>
      <main className="entrada-form">
        <div>
          <h2>Entrar no Perímetro</h2>
          <p className="discreto">
            A sessão usa o fornecedor de identidade da sua organização, com segundo fator.
          </p>
          {loginError === "login" && (
            <p className="aviso erro" role="alert">
              O início de sessão falhou. Tente de novo.
            </p>
          )}
          {loginError === "mfa" && (
            <p className="aviso erro" role="alert">
              Falta o segundo fator nesta sessão. Se acabou de configurar a aplicação de
              autenticação, entre outra vez com o código que ela mostra.
            </p>
          )}
          <a
            className="botao principal"
            href={loginError === "mfa" ? "/auth/login?novamente=1" : "/auth/login"}
          >
            Entrar
          </a>
          <p className="rodape">Acesso restrito a membros autorizados da organização.</p>
        </div>
      </main>
    </div>
  );
}

export function App() {
  const [state, setState] = useState<State>({ kind: "a-carregar" });
  const [orgId, setOrgId] = useState<string | null>(null);
  const [route, setRoute] = useState<Route>(() => parseRoute(new URL(document.URL).hash));
  // Cada navegação monta a página de novo, com o achado e a pesquisa do endereço.
  const [visit, setVisit] = useState(0);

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
      setOrgId(me.organizations.at(0)?.id ?? null);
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

  // Recuar e avançar no browser, ou mudar o endereço à mão.
  useEffect(() => {
    const onHash = () => {
      setRoute(parseRoute(new URL(document.URL).hash));
      setVisit((v) => v + 1);
    };
    window.addEventListener("popstate", onHash);
    return () => {
      window.removeEventListener("popstate", onHash);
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
    return (
      <main className="centro" role="status">
        A carregar…
      </main>
    );
  }
  if (state.kind === "erro") {
    return (
      <main className="centro">
        <p className="aviso erro" role="alert">
          {state.message}
        </p>
      </main>
    );
  }
  if (state.kind === "anonimo") {
    return <SignIn loginError={state.loginError} />;
  }

  const org: Organization | undefined = state.me.organizations.find((o) => o.id === orgId);
  const { tab } = route;
  const go = (t: Tab, target: { item?: string; query?: string } = {}) => {
    const next = { tab: t, item: target.item ?? null, query: target.query ?? "" };
    window.history.pushState(null, "", formatRoute(next.tab, next.item, next.query));
    setRoute(next);
    setVisit((v) => v + 1);
    window.scrollTo(0, 0);
  };
  return (
    <div className="app">
      <a
        className="saltar"
        href="#conteudo"
        onClick={(e) => {
          // Sem mudar o endereço, que guarda a página em que se está.
          e.preventDefault();
          document.getElementById("conteudo")?.focus();
        }}
      >
        Saltar para o conteúdo
      </a>
      <aside className="rail">
        <Marca />
        {state.me.organizations.length > 1 ? (
          <label className="rail-org">
            <span className="rotulo">Organização</span>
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
            {org && <span className="papel">{ROLE[org.role]}</span>}
          </label>
        ) : (
          org && (
            <div className="rail-org">
              <span className="rotulo">Organização</span>
              <span className="nome">{org.name}</span>
              <span className="papel">{ROLE[org.role]}</span>
            </div>
          )
        )}
        {org && (
          <nav aria-label="Secções">
            {GROUPS.map((g) => {
              const tabs = g.tabs.filter((t) => !t.adminOnly || org.role === "admin");
              if (tabs.length === 0) return null;
              return (
                <div key={g.label} role="group" aria-label={g.label}>
                  <div className="grupo" aria-hidden="true">
                    {g.label}
                  </div>
                  {tabs.map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      aria-current={t.id === tab ? "page" : undefined}
                      onClick={() => {
                        go(t.id);
                      }}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
              );
            })}
          </nav>
        )}
        <div className="rail-pe">
          {state.me.email && <span className="email">{state.me.email}</span>}
          <button type="button" className="texto" onClick={() => void logout()}>
            Terminar sessão
          </button>
        </div>
      </aside>
      <main className="conteudo" id="conteudo" tabIndex={-1}>
        {org === undefined ? (
          <div className="bloco vazio">
            <strong>Ainda não pertence a nenhuma organização.</strong>
            Peça acesso a um administrador.
          </div>
        ) : (
          <Fragment key={`${org.id}-${String(visit)}`}>
            {tab === "visao" && (
              <Overview org={org} onUnauthorized={onUnauthorized} onNavigate={go} />
            )}
            {tab === "achados" && (
              <Findings
                org={org}
                onUnauthorized={onUnauthorized}
                initialSelected={route.item}
                initialQuery={route.query}
                onSelect={(id) => {
                  window.history.replaceState(null, "", formatRoute("achados", id, route.query));
                }}
              />
            )}
            {tab === "ativos" && <Ativos org={org} onUnauthorized={onUnauthorized} onNavigate={go} />}
            {tab === "conformidade" && <Conformidade org={org} onUnauthorized={onUnauthorized} />}
            {tab === "scans" && <Scans org={org} onUnauthorized={onUnauthorized} onNavigate={go} />}
            {tab === "dominios" && <Domains org={org} onUnauthorized={onUnauthorized} onNavigate={go} />}
            {tab === "alertas" &&
              (org.role === "admin" ? (
                <Alerts org={org} onUnauthorized={onUnauthorized} />
              ) : (
                <div className="bloco vazio">
                  <strong>Só os administradores configuram alertas.</strong>
                </div>
              ))}
          </Fragment>
        )}
      </main>
    </div>
  );
}
