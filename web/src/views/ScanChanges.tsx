import { useCallback } from "react";

import { api, type Change } from "../api";
import { findingTitle } from "../regras";
import type { Navigate } from "../route";
import { Prio, TableScroll, where } from "../ui";
import { useLoad } from "./useLoad";

interface Props {
  org: string;
  scan: string;
  onUnauthorized: () => void;
  onNavigate: Navigate;
}

const KIND: Record<Change["kind"], string> = {
  novo: "Novo",
  corrigido: "Corrigido",
  reaberto: "Reaberto",
};

/** O que mudou num scan em relação aos anteriores. */
export function ScanChanges({ org, scan, onUnauthorized, onNavigate }: Props) {
  const load = useCallback(() => api.scanChanges(org, scan), [org, scan]);
  const changes = useLoad(load, onUnauthorized);

  if (changes.error) {
    return (
      <p className="aviso erro" role="alert">
        {changes.error}
      </p>
    );
  }
  if (!changes.data) {
    return (
      <p className="a-carregar" role="status">
        A carregar…
      </p>
    );
  }
  const { novos, corrigidos, reabertos } = changes.data;
  return (
    <section className="alteracoes" aria-label="Alterações neste scan">
      <p className="totais">
        {novos} novos · {corrigidos} corrigidos · {reabertos} reabertos
      </p>
      {changes.data.changes.length === 0 ? (
        <p className="discreto">Nada mudou em relação ao scan anterior.</p>
      ) : (
        <TableScroll label="Alterações do scan">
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
                  <td className={c.kind === "corrigido" ? "verificado" : undefined}>{KIND[c.kind]}</td>
                  <td>
                    <Prio tier={c.tier} />
                  </td>
                  <td>
                    <button
                      type="button"
                      className="texto"
                      onClick={() => {
                        onNavigate("achados", { item: c.finding_id });
                      }}
                    >
                      {findingTitle(c)}
                    </button>
                  </td>
                  <td className="mono">{where(c)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </section>
  );
}
