import { Fragment, type SyntheticEvent, useCallback, useState } from "react";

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
import { errorMessage, useLoad } from "./useLoad";

const TIERS = [
  { id: "P1", name: "Urgente" },
  { id: "P2", name: "Alta" },
  { id: "P3", name: "Média" },
  { id: "P4", name: "Baixa" },
] as const;

const ABERTOS = new Set(["aberto", "reaberto"]);

const dia = new Intl.DateTimeFormat("pt-PT", { day: "numeric", month: "short", timeZone: "UTC" });

/** Prazo em texto: a data, e quantos dias de atraso quando já passou. */
function prazoTexto(f: Finding, agora: number): string {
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

const decimal = new Intl.NumberFormat("pt-PT", {
  minimumFractionDigits: 1,
  maximumFractionDigits: 1,
});

/** Barra segmentada em SVG: larguras por atributos (a CSP proíbe estilos inline). */
function Barra({ counts, label }: { counts: { id: string; n: number }[]; label: string }) {
  const total = counts.reduce((sum, c) => sum + c.n, 0);
  const parts = counts.filter((c) => c.n > 0);
  const gap = 0.4;
  const usable = 100 - gap * Math.max(parts.length - 1, 0);
  const rects = parts.map((c, i) => {
    const before = parts.slice(0, i).reduce((sum, p) => sum + p.n, 0);
    return { id: c.id, x: (usable * before) / total + gap * i, width: (usable * c.n) / total };
  });
  return (
    <svg className="barra" viewBox="0 0 100 12" preserveAspectRatio="none" role="img" aria-label={label}>
      {rects.map((r) => (
        <rect key={r.id} className={`fundo-${r.id.toLowerCase()}`} x={r.x} y={0} width={r.width} height={12} />
      ))}
    </svg>
  );
}

/** Número de achados em aberto e a distribuição por prioridade (barra segmentada). */
function Resumo({ findings }: { findings: Finding[] }) {
  const open = findings.filter((f) => ABERTOS.has(f.status));
  const counts = TIERS.map((t) => ({ ...t, n: open.filter((f) => f.tier === t.id).length }));
  const label = counts.map((c) => `${c.id} ${c.name}: ${String(c.n)}`).join(", ");
  const atrasados = open.filter((f) => f.prazo_ultrapassado).length;
  return (
    <div className="resumo">
      <p className="total">
        <strong>{open.length}</strong>
        <span>{open.length === 1 ? "achado em aberto" : "achados em aberto"}</span>
        {atrasados > 0 && (
          <span className="atraso">{atrasados === 1 ? "1 fora do prazo" : `${String(atrasados)} fora do prazo`}</span>
        )}
      </p>
      <div>
        <Barra counts={counts} label={`Por prioridade: ${label}`} />
        <ul className="legenda" aria-hidden="true">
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

/** A correção pronta: o que fazer e a configuração por servidor, para copiar. */
export function Correcao({ correction, onClose }: { correction: Correction | null; onClose: () => void }) {
  const [copied, setCopied] = useState<number | null>(null);

  async function copy(i: number, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(i);
    } catch {
      setCopied(null);
    }
  }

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
      {correction.receitas.map((r, i) => (
        <div key={r.plataforma}>
          <p className="linha">
            <strong>{PLATAFORMA[r.plataforma]}</strong>
            <span className="discreto">{r.comando ? "comandos" : r.plataforma === "geral" ? "" : "configuração"}</span>
            {r.plataforma !== "geral" && (
              <button type="button" className="texto" onClick={() => void copy(i, r.texto)}>
                {copied === i ? "Copiado" : "Copiar"}
              </button>
            )}
          </p>
          {r.plataforma === "geral" ? <p className="passos-texto">{r.texto}</p> : <pre>{r.texto}</pre>}
        </div>
      ))}
      {correction.nota && <p className="discreto">{correction.nota}</p>}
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
          <label>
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
      <label>
        Justificação (fica no registo de auditoria)
        <textarea
          required
          minLength={10}
          maxLength={2000}
          rows={2}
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

  async function retest(f: Finding) {
    setMessage(null);
    setFailure(null);
    try {
      const scan = await api.retest(org.id, f.id);
      setMessage(`Re-teste pedido para ${scan.hostnames.join(", ")}. O resultado aparece aqui quando o scan acabar.`);
      reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onUnauthorized();
        return;
      }
      setFailure(errorMessage(e));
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

  const colunas = 8;

  return (
    <section aria-labelledby="titulo-achados">
      <h2 id="titulo-achados">Achados</h2>
      <p className="discreto">
        Ordenados por prioridade: primeiro o que está na lista KEV da CISA, depois a
        probabilidade de exploração (EPSS) e a gravidade (CVSS).
      </p>
      {data && data.length > 0 && <Resumo findings={data} />}
      <div className="linha">
        <a className="botao" href={urls.csv} download>
          Exportar CSV
        </a>
        <a className="botao" href={urls.pdf} download>
          Relatório técnico (PDF)
        </a>
        <a className="botao" href={urls.executive} download>
          Relatório executivo (PDF)
        </a>
        <span className="espaco" />
        <button type="button" className="texto" onClick={reload}>
          Recarregar
        </button>
      </div>
      {message && <p role="status">{message}</p>}
      {(error ?? failure) && (
        <p className="erro" role="alert">
          {error ?? failure}
        </p>
      )}
      <table>
        <thead>
          <tr>
            <th>Prioridade</th>
            <th className="num">Pontuação</th>
            <th>CVE ou regra</th>
            <th>Onde</th>
            <th>Confiança</th>
            <th>Estado</th>
            <th>Prazo</th>
            <th>Ações</th>
          </tr>
        </thead>
        <tbody>
          {data?.map((f) => (
            <Fragment key={f.id}>
            <tr>
              <td>
                <span className={`prio prio-${f.tier.toLowerCase()}`}>{f.tier}</span>
                {contexto(f) && (
                  <span className="discreto contexto" title={contexto(f) ?? undefined}>
                    {" "}
                    {f.tier < (f.tier_base ?? f.tier) ? "↑" : "↓"}
                    <span className="sr">{contexto(f)}</span>
                  </span>
                )}
              </td>
              <td className="num mono">{decimal.format(f.score)}</td>
              <td className="mono">{f.cve ?? f.rule ?? "—"}</td>
              <td>
                <span className="mono">{f.port === null ? f.hostname : `${f.hostname}:${String(f.port)}`}</span>
                {f.dono && <span className="discreto"> · {f.dono}</span>}
              </td>
              <td>{f.confidence}</td>
              <td>
                {f.status.replace("_", " ")}
                {f.reteste && <span className="discreto"> · {RESULTADO[f.reteste.resultado]}</span>}
                {f.decisao && (
                  <span className="discreto" title={f.decisao.justificacao}>
                    {" "}
                    · {decisaoTexto(f)}
                  </span>
                )}
              </td>
              <td className={f.prazo_ultrapassado ? "atraso" : undefined}>{prazoTexto(f, agora)}</td>
              <td>
                <button type="button" className="texto" onClick={() => void showFix(f)}>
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
              <tr>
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
              <tr>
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
          ))}
          {data?.length === 0 && (
            <tr>
              <td colSpan={colunas}>Sem achados.</td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
