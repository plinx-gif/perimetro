import { useCallback, useState, type SyntheticEvent } from "react";

import { api, type Organization } from "../api";
import { errorMessage, useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

export function Domains({ org, onUnauthorized }: Props) {
  const load = useCallback(() => api.domains(org.id), [org.id]);
  const { data, error, reload } = useLoad(load, onUnauthorized);
  const [name, setName] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const isAdmin = org.role === "admin";

  const add = async (event: SyntheticEvent) => {
    event.preventDefault();
    try {
      await api.addDomain(org.id, name.trim());
      setName("");
      setMessage("Domínio registado. Publique o registo TXT e verifique.");
      reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  const verify = async (id: string) => {
    try {
      const result = await api.verifyDomain(org.id, id);
      setMessage(
        result.status === "verified"
          ? "Domínio verificado."
          : "O registo TXT ainda não foi encontrado. Pode demorar alguns minutos.",
      );
      reload();
    } catch (err) {
      setMessage(errorMessage(err));
    }
  };

  return (
    <section aria-labelledby="titulo-dominios">
      <h2 id="titulo-dominios">Domínios</h2>
      <p className="discreto">
        Só são analisados domínios cuja posse foi provada com um registo TXT.
      </p>
      {message && <p role="status">{message}</p>}
      {error && (
        <p className="erro" role="alert">
          {error}
        </p>
      )}
      {isAdmin && (
        <form onSubmit={(e) => void add(e)} className="linha">
          <label>
            Novo domínio{" "}
            <input
              value={name}
              onChange={(e) => {
                setName(e.target.value);
              }}
              placeholder="exemplo.pt"
              maxLength={253}
              required
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <button type="submit">Registar</button>
        </form>
      )}
      <table>
        <thead>
          <tr>
            <th>Domínio</th>
            <th>Estado</th>
            <th>Registo TXT a publicar</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {data?.map((d) => (
            <tr key={d.id}>
              <td>{d.name}</td>
              <td>{d.status === "verified" ? "verificado" : "por verificar"}</td>
              <td>
                {d.status === "verified" ? (
                  "—"
                ) : (
                  <code>
                    {d.txt_record_name} TXT &quot;{d.txt_record_value}&quot;
                  </code>
                )}
              </td>
              <td>
                {isAdmin && d.status !== "verified" && (
                  <button type="button" onClick={() => void verify(d.id)}>
                    Verificar
                  </button>
                )}
              </td>
            </tr>
          ))}
          {data?.length === 0 && (
            <tr>
              <td colSpan={4}>Sem domínios registados.</td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
