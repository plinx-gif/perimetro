import { useCallback, useState, type SyntheticEvent } from "react";

import { api, type Organization } from "../api";
import { Block, CopyButton, Loading, Notice, PageHeader } from "../ui";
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

  const verified = data?.filter((d) => d.status === "verified").length ?? 0;

  return (
    <section aria-labelledby="titulo-dominios">
      <PageHeader
        id="titulo-dominios"
        context="Operação"
        title="Domínios"
        description="Só são analisados domínios cuja posse foi provada com um registo TXT. Os nomes de cada scan têm de pertencer a um domínio verificado."
      />
      {message && <Notice kind="info">{message}</Notice>}
      {error && <Notice kind="erro">{error}</Notice>}
      {isAdmin && (
        <div className="bloco bloco-corpo registo-dominio">
          <form onSubmit={(e) => void add(e)} className="linha fim">
            <label className="campo">
              Novo domínio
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
            <span className="discreto">Depois de registar, publique o TXT indicado e verifique.</span>
          </form>
        </div>
      )}
      <Block
        title="Domínios da organização"
        note={data ? `${String(verified)} de ${String(data.length)} verificados` : undefined}
      >
        {data === null && !error ? (
          <Loading what="os domínios" />
        ) : data?.length === 0 ? (
          <div className="vazio">Sem domínios registados.</div>
        ) : (
          data?.map((d) => (
            <div className="dominio" key={d.id}>
              <div className="dominio-topo">
                <span className="nome">{d.name}</span>
                {d.status === "verified" ? (
                  <span className="verificado">verificado</span>
                ) : (
                  <span className="por-verificar">por verificar</span>
                )}
                <span className="espaco" />
                {isAdmin && d.status !== "verified" && (
                  <button type="button" onClick={() => void verify(d.id)}>
                    Verificar
                  </button>
                )}
              </div>
              {d.status !== "verified" && (
                <dl className="zona" aria-label={`Registo TXT a publicar para ${d.name}`}>
                  <dt>Nome</dt>
                  <dd>{d.txt_record_name}</dd>
                  <dd className="copiar">
                    <CopyButton text={d.txt_record_name} label="Copiar nome" />
                  </dd>
                  <dt>Tipo</dt>
                  <dd>TXT</dd>
                  <dd className="copiar" />
                  <dt>Valor</dt>
                  <dd>&quot;{d.txt_record_value}&quot;</dd>
                  <dd className="copiar">
                    <CopyButton text={d.txt_record_value} label="Copiar valor" />
                  </dd>
                </dl>
              )}
            </div>
          ))
        )}
      </Block>
    </section>
  );
}
