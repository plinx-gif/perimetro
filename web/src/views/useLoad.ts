import { useCallback, useEffect, useState } from "react";

import { ApiError } from "../api";

export interface Loaded<T> {
  data: T | null;
  error: string | null;
  reload: () => void;
}

/** Carrega dados e trata 401 (sessão expirada) num único sítio. */
export function useLoad<T>(load: () => Promise<T>, onUnauthorized: () => void): Loaded<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let active = true;
    // Em promessa: um erro síncrono (ex.: safeId a recusar um id) vira erro mostrado,
    // em vez de rebentar o componente.
    Promise.resolve()
      .then(load)
      .then((value) => {
        if (active) {
          setData(value);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (!active) return;
        if (err instanceof ApiError && err.status === 401) {
          onUnauthorized();
          return;
        }
        setError(err instanceof ApiError ? err.message : "Erro inesperado.");
      });
    return () => {
      active = false;
    };
  }, [load, onUnauthorized, version]);

  const reload = useCallback(() => {
    setVersion((v) => v + 1);
  }, []);
  return { data, error, reload };
}

export function errorMessage(err: unknown): string {
  return err instanceof ApiError ? err.message : "Erro inesperado.";
}
