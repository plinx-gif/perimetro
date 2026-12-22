import { useCallback, useMemo } from "react";

import { api, type Scan, type ScanChanges } from "../api";
import { useLoad, type Loaded } from "./useLoad";

/** Quantos scans concluídos entram na evolução (um pedido à API por cada um). */
export const EVOLUTION_SCANS = 10;

/** Scans concluídos mais recentes, do mais antigo para o mais recente, sem re-testes. */
export function evolutionScans(scans: Scan[]): Scan[] {
  return scans
    .filter((s) => s.status === "done" && !s.retest_of)
    .slice(0, EVOLUTION_SCANS)
    .reverse();
}

/** O que mudou em cada um dos últimos scans, a partir da comparação que a API já faz. */
export function useEvolution(org: string, scans: Scan[] | null, onUnauthorized: () => void): Loaded<ScanChanges[]> {
  const ids = useMemo(() => (scans ? evolutionScans(scans).map((s) => s.id).join(" ") : ""), [scans]);
  const load = useCallback(
    () => Promise.all(ids === "" ? [] : ids.split(" ").map((id) => api.scanChanges(org, id))),
    [org, ids],
  );
  return useLoad(load, onUnauthorized);
}
