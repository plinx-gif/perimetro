import { useCallback, useState } from "react";

import { ApiError, api, exportUrls, type Finding, type Organization, type Retest } from "../api";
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

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

export function Findings({ org, onUnauthorized }: Props) {
  const load = useCallback(() => api.findings(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  const urls = exportUrls(org.id);
  const canRetest = org.role === "analyst" || org.role === "admin";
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
            {canRetest && <th>Ações</th>}
          </tr>
        </thead>
        <tbody>
          {data?.map((f) => (
            <tr key={f.id}>
              <td>
                <span className={`prio prio-${f.tier.toLowerCase()}`}>{f.tier}</span>
              </td>
              <td className="num mono">{decimal.format(f.score)}</td>
              <td className="mono">{f.cve ?? f.rule ?? "—"}</td>
              <td className="mono">{f.port === null ? f.hostname : `${f.hostname}:${String(f.port)}`}</td>
              <td>{f.confidence}</td>
              <td>
                {f.status.replace("_", " ")}
                {f.reteste && <span className="discreto"> · {RESULTADO[f.reteste.resultado]}</span>}
              </td>
              <td className={f.prazo_ultrapassado ? "atraso" : undefined}>{prazoTexto(f, agora)}</td>
              {canRetest && (
                <td>
                  <button
                    type="button"
                    className="texto"
                    disabled={f.reteste?.resultado === "em_curso"}
                    onClick={() => void retest(f)}
                  >
                    Re-testar
                  </button>
                </td>
              )}
            </tr>
          ))}
          {data?.length === 0 && (
            <tr>
              <td colSpan={canRetest ? 8 : 7}>Sem achados.</td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
