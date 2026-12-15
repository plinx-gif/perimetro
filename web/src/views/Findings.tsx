import { useCallback } from "react";

import { api, exportUrls, type Organization } from "../api";
import { useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

export function Findings({ org, onUnauthorized }: Props) {
  const load = useCallback(() => api.findings(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  const urls = exportUrls(org.id);

  return (
    <section aria-labelledby="titulo-achados">
      <h2 id="titulo-achados">Achados</h2>
      <p className="discreto">
        Ordenados por prioridade: primeiro o que está na lista KEV da CISA, depois a
        probabilidade de exploração (EPSS) e a gravidade (CVSS).
      </p>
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
        <button type="button" onClick={reload}>
          Recarregar
        </button>
      </div>
      {error && (
        <p className="erro" role="alert">
          {error}
        </p>
      )}
      <table>
        <thead>
          <tr>
            <th>Prioridade</th>
            <th>Pontuação</th>
            <th>CVE ou regra</th>
            <th>Confiança</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>
          {data?.map((f) => (
            <tr key={f.id} className={`prio-${f.tier.toLowerCase()}`}>
              <td>{f.tier}</td>
              <td className="mono">{f.score.toFixed(1)}</td>
              <td className="mono">{f.cve ?? f.rule ?? "—"}</td>
              <td>{f.confidence}</td>
              <td>{f.status.replace("_", " ")}</td>
            </tr>
          ))}
          {data?.length === 0 && (
            <tr>
              <td colSpan={5}>Sem achados.</td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
