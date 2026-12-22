import { useEffect, useRef, useState } from "react";

import { ApiError, api, type Evidence, type FindingDetail, type Organization } from "../api";
import { errorMessage } from "./useLoad";

interface Props {
  org: Organization;
  finding: FindingDetail;
  onUnauthorized: () => void;
}

/**
 * Prova técnica de um achado (ADR 0053). Nunca se abre sozinha: cada abertura decifra dados
 * e fica na auditoria com o nome de quem pediu. O texto vem do alvo e só entra como texto.
 */
export function Prova({ org, finding, onUnauthorized }: Props) {
  const [evidence, setEvidence] = useState<Evidence | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  const canOpen = org.role === "analyst" || org.role === "admin";

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  async function open() {
    setBusy(true);
    setError(null);
    try {
      const got = await api.evidence(org.id, finding.id);
      if (mounted.current) setEvidence(got);
    } catch (err: unknown) {
      if (!mounted.current) return;
      if (err instanceof ApiError && err.status === 401) {
        onUnauthorized();
        return;
      }
      setError(errorMessage(err));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  return (
    <section className="painel-parte" aria-labelledby="painel-prova" aria-busy={busy}>
      <h3 id="painel-prova">Prova técnica</h3>
      {finding.tem_prova !== true ? (
        <p className="discreto">
          Sem prova guardada: esta deteção não a produz, ou já passaram 90 dias desde a última vez que o achado foi visto.
        </p>
      ) : !canOpen ? (
        <p className="discreto">Há prova guardada e cifrada. Só analistas e administradores a podem abrir.</p>
      ) : evidence === null ? (
        <>
          <p>Guardada cifrada com a chave da organização. Abrir fica registado na auditoria.</p>
          <div className="painel-acoes">
            <button type="button" disabled={busy} onClick={() => void open()}>
              {busy ? "A abrir…" : "Abrir prova"}
            </button>
          </div>
        </>
      ) : (
        <>
          <dl className="prova">
            {evidence.campos.map((c) => (
              <div key={c.nome}>
                <dt>{c.nome}</dt>
                {c.valores.map((v, i) => (
                  <dd key={i} className="mono">{v}</dd>
                ))}
              </div>
            ))}
          </dl>
          <button type="button" className="texto" onClick={() => { setEvidence(null); }}>
            Esconder prova
          </button>
        </>
      )}
      {error !== null && <p className="erro" role="alert">{error}</p>}
    </section>
  );
}
