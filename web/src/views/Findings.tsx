import { Fragment, type SyntheticEvent, useCallback, useMemo, useState } from "react";

import {
  ApiError,
  api,
  exportUrls,
  type Correction,
  type DecisionKind,
  type Finding,
  type Organization,
  type Retest,
} from "../api";
import { TableScroll, CopyButton, DistBar, Loading, Notice, PageHeader, Prio, TIERS, decimal, plural } from "../ui";
import { errorMessage, useLoad } from "./useLoad";

const ABERTOS = new Set(["aberto", "reaberto"]);

const dia = new Intl.DateTimeFormat("pt-PT", { day: "numeric", month: "short", timeZone: "UTC" });

/** Prazo em texto: a data, e quantos dias de atraso quando já passou. */
export function prazoTexto(f: Finding, agora: number): string {
  if (f.prazo === null) {
    return "—";
  }
  const limite = new Date(f.prazo);
  if (!f.prazo_ultrapassado) {
    return `até ${dia.format(limite)}`;
  }
  const dias = Math.max(1, Math.floor((agora - limite.getTime()) / 86_400_000));
  return `${String(dias)} ${dias === 1 ? "dia" : "dias"} de atraso`;
}

const diaAno = new Intl.DateTimeFormat("pt-PT", {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});

/** Data ISO (aaaa-mm-dd) a N dias de hoje, para os limites do campo de prazo. */
export function isoDate(agora: number, dias: number): string {
  return new Date(agora + dias * 86_400_000).toISOString().slice(0, 10);
}

/** Porque é que a prioridade difere da do motor (criticidade do ativo, ADR 0045). */
function contexto(f: Finding): string | null {
  if (f.tier_base === undefined || f.tier_base === f.tier) {
    return null;
  }
  const subiu = f.tier < f.tier_base;
  return `${subiu ? "Subiu" : "Desceu"} de ${f.tier_base}: ativo de criticidade ${f.criticidade ?? "?"}`;
}

/** Decisão em vigor em texto curto: tipo, prazo e quem aprovou. */
function decisaoTexto(f: Finding): string | null {
  const d = f.decisao;
  if (!d) {
    return null;
  }
  const prazo = d.expira_em === null ? "" : ` até ${diaAno.format(new Date(d.expira_em))}`;
  const quem = d.decidido_por === null ? "" : ` · ${d.decidido_por}`;
  return `${d.tipo === "risco_aceite" ? "aceite" : "falso positivo"}${prazo}${quem}`;
}

/** Número de achados em aberto e a distribuição por prioridade (barra segmentada). */
function Resumo({ findings }: { findings: Finding[] }) {
  const open = findings.filter((f) => ABERTOS.has(f.status));
  const counts = TIERS.map((t) => ({ ...t, n: open.filter((f) => f.tier === t.id).length }));
  const label = counts.map((c) => `${c.id} ${c.name}: ${String(c.n)}`).join(", ");
  const atrasados = open.filter((f) => f.prazo_ultrapassado).length;
  return (
    <div className="resumo">
      <div className="total">
        <strong>{open.length}</strong>
        <span>{open.length === 1 ? "achado em aberto" : "achados em aberto"}</span>
        {atrasados > 0 && (
          <span className="atraso">{atrasados === 1 ? "1 fora do prazo" : `${String(atrasados)} fora do prazo`}</span>
        )}
      </div>
      <div className="resumo-barra">
        <DistBar counts={counts} label={`Por prioridade: ${label}`} />
        <ul className="distribuicao" aria-hidden="true">
          {counts.map((c) => (
            <li key={c.id}>
              <span className={`prio prio-${c.id.toLowerCase()}`}>
                {c.id}
                <span className="nome">{c.name}</span>
              </span>
              <span className="valor">{c.n}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

const RESULTADO: Record<Retest["resultado"], string> = {
  em_curso: "re-teste em curso",
  corrigido: "re-teste: corrigido",
  continua: "re-teste: continua",
  inconclusivo: "re-teste inconclusivo",
};

const PLATAFORMA: Record<Correction["receitas"][number]["plataforma"], string> = {
  caddy: "Caddy",
  nginx: "nginx",
  apache: "Apache",
  dns: "DNS (zona)",
  geral: "Passos",
};

const ESTADO: Record<string, string> = {
  aberto: "aberto",
  reaberto: "reaberto",
  corrigido: "corrigido",
  risco_aceite: "risco aceite",
  falso_positivo: "falso positivo",
};

/** A correção pronta: o que fazer e a configuração por servidor, para copiar. */
export function Correcao({ correction, onClose }: { correction: Correction | null; onClose: () => void }) {
  if (correction === null) {
    return (
      <div className="correcao">
        <p>Ainda não há receita para este achado: veja a evidência no relatório técnico.</p>
        <button type="button" className="texto" onClick={onClose}>
          Fechar
        </button>
      </div>
    );
  }
  return (
    <div className="correcao">
      <h3>{correction.titulo}</h3>
      {correction.receitas.map((r) => (
        <div className="receita" key={r.plataforma}>
          <p className="linha">
            <strong>{PLATAFORMA[r.plataforma]}</strong>
            <span className="tipo">{r.comando ? "comandos" : r.plataforma === "geral" ? "" : "configuração"}</span>
            <span className="espaco" />
            {r.plataforma !== "geral" && <CopyButton text={r.texto} />}
          </p>
          {r.plataforma === "geral" ? <p className="passos-texto">{r.texto}</p> : <pre>{r.texto}</pre>}
        </div>
      ))}
      {correction.nota && <p className="nota-final">{correction.nota}</p>}
      <button type="button" className="texto" onClick={onClose}>
        Fechar
      </button>
    </div>
  );
}

interface DecisionFormProps {
  finding: Finding;
  agora: number;
  onSubmit: (tipo: DecisionKind, justificacao: string, expiraEm: string | null) => Promise<void>;
  onCancel: () => void;
}

/** Aceitar o risco (com prazo, até 1 ano) ou marcar falso positivo, sempre com justificação. */
export function DecisionForm({ finding, agora, onSubmit, onCancel }: DecisionFormProps) {
  const [tipo, setTipo] = useState<DecisionKind>("risco_aceite");
  const [justificacao, setJustificacao] = useState("");
  const [expira, setExpira] = useState(() => isoDate(agora, 90));
  const [busy, setBusy] = useState(false);

  async function submit(e: SyntheticEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await onSubmit(tipo, justificacao.trim(), tipo === "risco_aceite" ? expira : null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="decisao" onSubmit={(e) => void submit(e)} aria-label={`Decisão sobre ${finding.cve ?? finding.rule ?? "achado"}`}>
      <fieldset className="linha">
        <legend>Decisão</legend>
        <label>
          <input type="radio" name="tipo" checked={tipo === "risco_aceite"} onChange={() => { setTipo("risco_aceite"); }} />
          Aceitar o risco
        </label>
        <label>
          <input type="radio" name="tipo" checked={tipo === "falso_positivo"} onChange={() => { setTipo("falso_positivo"); }} />
          Falso positivo
        </label>
        {tipo === "risco_aceite" && (
          <label className="linha">
            Volta a abrir em
            <input
              type="date"
              required
              min={isoDate(agora, 1)}
              max={isoDate(agora, 365)}
              value={expira}
              onChange={(e) => { setExpira(e.target.value); }}
            />
          </label>
        )}
      </fieldset>
      <label className="campo">
        Justificação (fica no registo de auditoria)
        <textarea
          required
          minLength={10}
          maxLength={2000}
          rows={3}
          value={justificacao}
          onChange={(e) => { setJustificacao(e.target.value); }}
        />
      </label>
      <div className="linha">
        <button type="submit" disabled={busy || justificacao.trim().length < 10}>
          Registar decisão
        </button>
        <button type="button" className="texto" onClick={onCancel}>
          Cancelar
        </button>
      </div>
    </form>
  );
}

type StatusFilter = "todos" | "abertos" | "decididos" | "corrigidos";

const STATUS_FILTERS: { id: StatusFilter; label: string; test: (f: Finding) => boolean }[] = [
  { id: "todos", label: "Todos", test: () => true },
  { id: "abertos", label: "Em aberto", test: (f) => ABERTOS.has(f.status) },
  { id: "decididos", label: "Com decisão", test: (f) => Boolean(f.decisao) || f.status === "risco_aceite" || f.status === "falso_positivo" },
  { id: "corrigidos", label: "Corrigidos", test: (f) => f.status === "corrigido" },
];

function matches(f: Finding, query: string): boolean {
  if (query === "") return true;
  const hay = [f.cve, f.rule, f.hostname, f.dono, f.port === null ? null : String(f.port)]
    .filter((v): v is string => typeof v === "string")
    .join(" ")
    .toLowerCase();
  return query
    .toLowerCase()
    .split(/\s+/)
    .every((part) => hay.includes(part));
}

/** Sinais de exploração por baixo da pontuação, quando a API os devolve. */
function signals(f: Finding): string | null {
  const parts: string[] = [];
  if (typeof f.epss === "number") parts.push(`EPSS ${decimal.format(f.epss * 100)} %`);
  if (typeof f.cvss === "number") parts.push(`CVSS ${decimal.format(f.cvss)}`);
  return parts.length > 0 ? parts.join(" · ") : null;
}

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

export function Findings({ org, onUnauthorized }: Props) {
  const load = useCallback(() => api.findings(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  const urls = exportUrls(org.id);
  const canRetest = org.role === "analyst" || org.role === "admin";
  const canDecide = org.role === "admin";
  const [deciding, setDeciding] = useState<string | null>(null);
  const [fix, setFix] = useState<{ id: string; correction: Correction | null } | null>(null);
  const [agora] = useState(() => Date.now());
  const [message, setMessage] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<StatusFilter>("todos");
  const [tier, setTier] = useState<string | null>(null);
  const [lateOnly, setLateOnly] = useState(false);

  const shown = useMemo(() => {
    const test = STATUS_FILTERS.find((s) => s.id === status)?.test ?? (() => true);
    const q = query.trim();
    return (data ?? []).filter(
      (f) => test(f) && (tier === null || f.tier === tier) && (!lateOnly || f.prazo_ultrapassado) && matches(f, q),
    );
  }, [data, status, tier, lateOnly, query]);

  async function retest(f: Finding) {
    setMessage(null);
    setFailure(null);
    try {
      const scan = await api.retest(org.id, f.id);
      setMessage(`Re-teste pedido para ${scan.hostnames.join(", ")}. O resultado aparece aqui quando o scan acabar.`);
      reload();
    } catch (e) {
      handle(e);
    }
  }

  function handle(e: unknown) {
    if (e instanceof ApiError && e.status === 401) {
      onUnauthorized();
      return;
    }
    setFailure(errorMessage(e));
  }

  async function decide(f: Finding, tipo: DecisionKind, justificacao: string, expiraEm: string | null) {
    setMessage(null);
    setFailure(null);
    try {
      await api.decide(org.id, f.id, tipo, justificacao, expiraEm);
      setDeciding(null);
      setMessage(tipo === "risco_aceite" ? "Risco aceite e registado." : "Marcado como falso positivo.");
      reload();
    } catch (e) {
      handle(e);
    }
  }

  async function showFix(f: Finding) {
    setFailure(null);
    if (fix?.id === f.id) {
      setFix(null);
      return;
    }
    try {
      const detail = await api.finding(org.id, f.id);
      setFix({ id: f.id, correction: detail.correcao });
    } catch (e) {
      handle(e);
    }
  }

  async function revoke(f: Finding) {
    setMessage(null);
    setFailure(null);
    try {
      await api.revokeDecision(org.id, f.id);
      setMessage("Decisão revogada: o achado voltou a estar em aberto.");
      reload();
    } catch (e) {
      handle(e);
    }
  }

  const colunas = 7;
  const all = data ?? [];
  const tierCount = (id: string) => all.filter((f) => f.tier === id && (STATUS_FILTERS.find((s) => s.id === status)?.test(f) ?? true)).length;
  const filtered = status !== "todos" || tier !== null || lateOnly || query.trim() !== "";

  return (
    <section aria-labelledby="titulo-achados">
      <PageHeader
        id="titulo-achados"
        context="Exposição externa"
        title="Achados"
        description="Ordenados por prioridade: primeiro o que está na lista KEV da CISA, depois a probabilidade de exploração (EPSS) e a gravidade (CVSS)."
        actions={
          <>
            <button type="button" onClick={reload}>
              Recarregar
            </button>
            <a className="botao" href={urls.csv} download>
              Exportar CSV
            </a>
            <a className="botao" href={urls.pdf} download>
              Relatório técnico (PDF)
            </a>
            <a className="botao" href={urls.executive} download>
              Relatório executivo (PDF)
            </a>
          </>
        }
      />
      {message && <Notice kind="info">{message}</Notice>}
      {(error ?? failure) && <Notice kind="erro">{error ?? failure}</Notice>}
      {data && data.length > 0 && <Resumo findings={data} />}
      <div className="bloco">
        <div className="filtros" role="search" aria-label="Filtrar achados">
          <input
            type="search"
            aria-label="Procurar por CVE, regra, nome, porta ou dono"
            placeholder="CVE, regra, nome ou dono"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
            }}
            spellCheck={false}
          />
          <div className="segmentos" role="group" aria-label="Estado">
            {STATUS_FILTERS.map((s) => (
              <button
                key={s.id}
                type="button"
                aria-pressed={status === s.id}
                onClick={() => {
                  setStatus(s.id);
                }}
              >
                {s.label}
              </button>
            ))}
          </div>
          <div className="segmentos" role="group" aria-label="Prioridade">
            <button type="button" aria-pressed={tier === null} onClick={() => { setTier(null); }}>
              Todas
            </button>
            {TIERS.map((t) => (
              <button
                key={t.id}
                type="button"
                aria-pressed={tier === t.id}
                title={t.name}
                onClick={() => {
                  setTier(tier === t.id ? null : t.id);
                }}
              >
                {t.id} <span className="n">{tierCount(t.id)}</span>
              </button>
            ))}
          </div>
          <label className="caixa">
            <input
              type="checkbox"
              checked={lateOnly}
              onChange={(e) => {
                setLateOnly(e.target.checked);
              }}
            />
            Só fora do prazo
          </label>
          <span className="espaco" />
          <span className="contagem" aria-live="polite">
            {data ? `${plural(shown.length, "achado", "achados")}${filtered ? ` de ${String(all.length)}` : ""}` : ""}
          </span>
        </div>
        {data === null && !error ? (
          <Loading what="os achados" />
        ) : (
          <TableScroll label="Lista de achados">
            <table className="t-achados">
              <thead>
                <tr>
                  <th>Prioridade</th>
                  <th>Achado</th>
                  <th>Onde</th>
                  <th className="num">Pontuação</th>
                  <th>Estado</th>
                  <th>Prazo</th>
                  <th>
                    <span className="sr">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((f) => {
                  const ctx = contexto(f);
                  const sig = signals(f);
                  const expanded = fix?.id === f.id || deciding === f.id;
                  return (
                    <Fragment key={f.id}>
                      <tr className={expanded ? "aberta" : undefined}>
                        <td>
                          <Prio tier={f.tier} />
                          {ctx && (
                            <span className="discreto contexto" title={ctx}>
                              {" "}
                              {f.tier < (f.tier_base ?? f.tier) ? "↑" : "↓"}
                              <span className="sr">{ctx}</span>
                            </span>
                          )}
                        </td>
                        <td>
                          <span className="linha-ident">{f.cve ?? f.rule ?? "—"}</span>
                          {f.kev && (
                            <>
                              {" "}
                              <span className="kev" title="Na lista KEV da CISA: exploração confirmada">
                                KEV
                              </span>
                            </>
                          )}
                          <span className="sub">confiança {f.confidence}</span>
                        </td>
                        <td>
                          <span className="mono">{f.port === null ? f.hostname : `${f.hostname}:${String(f.port)}`}</span>
                          {f.dono && <span className="sub">{f.dono}</span>}
                        </td>
                        <td className="num">
                          <span className="mono">{decimal.format(f.score)}</span>
                          {sig && <span className="sub">{sig}</span>}
                        </td>
                        <td>
                          {ESTADO[f.status] ?? f.status.replace("_", " ")}
                          {f.reteste && <span className="sub">{RESULTADO[f.reteste.resultado]}</span>}
                          {f.decisao && (
                            <span className="sub" title={f.decisao.justificacao}>
                              {decisaoTexto(f)}
                            </span>
                          )}
                        </td>
                        <td className={f.prazo_ultrapassado ? "prazo-celula atraso" : "prazo-celula"}>{prazoTexto(f, agora)}</td>
                        <td className="acoes">
                          <button type="button" className="texto" aria-expanded={fix?.id === f.id} onClick={() => void showFix(f)}>
                            Como corrigir
                          </button>
                          {canRetest && (
                            <button
                              type="button"
                              className="texto"
                              disabled={f.reteste?.resultado === "em_curso"}
                              onClick={() => void retest(f)}
                            >
                              Re-testar
                            </button>
                          )}
                          {canDecide && ABERTOS.has(f.status) && !f.decisao && (
                            <button type="button" className="texto" onClick={() => { setDeciding(f.id); }}>
                              Decidir
                            </button>
                          )}
                          {canDecide && f.decisao && (
                            <button type="button" className="texto" onClick={() => void revoke(f)}>
                              Revogar decisão
                            </button>
                          )}
                        </td>
                      </tr>
                      {fix?.id === f.id && (
                        <tr className="detalhe">
                          <td colSpan={colunas}>
                            <Correcao
                              correction={fix.correction}
                              onClose={() => {
                                setFix(null);
                              }}
                            />
                          </td>
                        </tr>
                      )}
                      {deciding === f.id && (
                        <tr className="detalhe">
                          <td colSpan={colunas}>
                            <DecisionForm
                              finding={f}
                              agora={agora}
                              onSubmit={(tipo, justificacao, expiraEm) => decide(f, tipo, justificacao, expiraEm)}
                              onCancel={() => { setDeciding(null); }}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {data?.length === 0 && (
                  <tr>
                    <td colSpan={colunas}>
                      <div className="vazio">
                        <strong>Sem achados.</strong>
                        Aparecem aqui depois do primeiro scan concluído.
                      </div>
                    </td>
                  </tr>
                )}
                {data && data.length > 0 && shown.length === 0 && (
                  <tr>
                    <td colSpan={colunas}>
                      <div className="vazio">Nenhum achado corresponde aos filtros.</div>
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </TableScroll>
        )}
      </div>
    </section>
  );
}
