import { useCallback } from "react";

import { api, type Change } from "../api";
import { useLoad } from "./useLoad";

interface Props {
  org: string;
  scan: string;
  onUnauthorized: () => void;
}

const KIND: Record<Change["kind"], string> = {
  novo: "Novo",
  corrigido: "Corrigido",
  reaberto: "Reaberto",
};

/** O que mudou num scan em relação aos anteriores. */
export function ScanChanges({ org, scan, onUnauthorized }: Props) {
  const load = useCallback(() => api.scanChanges(org, scan), [org, scan]);
  const changes = useLoad(load, onUnauthorized);

  if (changes.error) {
    return (
      <p className="erro" role="alert">
        {changes.error}
      </p>
    );
  }
  if (!changes.data) {
    return <p role="status">A carregar…</p>;
  }
  const { novos, corrigidos, reabertos } = changes.data;
  return (
    <section aria-label="Alterações neste scan">
      <p>
        {novos} novos · {corrigidos} corrigidos · {reabertos} reabertos
      </p>
      {changes.data.changes.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>Alteração</th>
              <th>Prioridade</th>
              <th>Achado</th>
              <th>Ativo</th>
            </tr>
          </thead>
          <tbody>
            {changes.data.changes.map((c) => (
              <tr key={`${c.kind}-${c.finding_id}`}>
                <td>{KIND[c.kind]}</td>
                <td>{c.tier}</td>
                <td>{c.cve ?? c.rule ?? "—"}</td>
                <td>
                  {c.port === null ? c.hostname : `${c.hostname}:${String(c.port)}`}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
