import { useCallback } from "react";

import { api, type Control, type Organization } from "../api";
import { Loading, Notice, PageHeader, Prio, TableScroll, plural } from "../ui";
import { useLoad } from "./useLoad";

interface Props {
  org: Organization;
  onUnauthorized: () => void;
}

/** As dez medidas do artigo 21.º, n.º 2, do NIS2. As que uma análise externa não consegue
    observar (b, d e f) aparecem como tal, para a ausência de achados não parecer conformidade. */
const NIS2: { id: string; title: string; external: boolean }[] = [
  { id: "a", title: "Análise dos riscos e segurança dos sistemas de informação", external: true },
  { id: "b", title: "Tratamento de incidentes", external: false },
  { id: "c", title: "Continuidade das atividades, cópias de segurança e gestão de crises", external: true },
  { id: "d", title: "Segurança da cadeia de abastecimento", external: false },
  { id: "e", title: "Aquisição, desenvolvimento e manutenção, com tratamento de vulnerabilidades", external: true },
  { id: "f", title: "Avaliação da eficácia das medidas", external: false },
  { id: "g", title: "Práticas básicas de ciber-higiene", external: true },
  { id: "h", title: "Criptografia e cifragem", external: true },
  { id: "i", title: "Controlo do acesso e gestão de ativos", external: true },
  { id: "j", title: "Autenticação multifator e comunicações seguras", external: true },
];

const THEMES: { prefix: string; title: string }[] = [
  { prefix: "A.5.", title: "Controlos organizacionais" },
  { prefix: "A.6.", title: "Controlos de pessoas" },
  { prefix: "A.7.", title: "Controlos físicos" },
  { prefix: "A.8.", title: "Controlos tecnológicos" },
];

function number(control: string): number {
  return Number(control.split(".").at(-1) ?? 0);
}

function Iso({ controls }: { controls: Control[] }) {
  if (controls.length === 0) {
    return <div className="vazio">Nenhum controlo do Anexo A está em causa pelos achados em aberto.</div>;
  }
  return (
    <TableScroll label="Controlos da ISO 27001 postos em causa">
      <table className="t-controlos">
        <thead>
          <tr>
            <th>Controlo</th>
            <th>Pior</th>
            <th className="num">Achados</th>
          </tr>
        </thead>
        {THEMES.map((t) => {
          const rows = controls
            .filter((c) => c.controlo.startsWith(t.prefix))
            .sort((a, b) => number(a.controlo) - number(b.controlo));
          if (rows.length === 0) return null;
          return (
            <tbody key={t.prefix}>
              <tr className="tema">
                <th colSpan={3} scope="rowgroup">
                  {t.title}
                </th>
              </tr>
              {rows.map((c) => (
                <tr key={c.controlo}>
                  <td>
                    <span className="controlo">
                      <span className="codigo">{c.controlo}</span>
                      <span>{c.titulo}</span>
                    </span>
                  </td>
                  <td>
                    <Prio tier={c.pior_prioridade} />
                  </td>
                  <td className="num">{c.achados_abertos}</td>
                </tr>
              ))}
            </tbody>
          );
        })}
      </table>
    </TableScroll>
  );
}

function Nis2({ controls }: { controls: Control[] }) {
  return (
    <ol className="medidas">
      {NIS2.map((m) => {
        const hit = controls.find((c) => c.controlo === `21.º(2)(${m.id})`);
        return (
          <li key={m.id} className={hit ? "em-causa" : m.external ? undefined : "fora"}>
            <span className="alinea">{m.id})</span>
            <span className="medida">{m.title}</span>
            <span className="resultado">
              {hit ? (
                <>
                  <Prio tier={hit.pior_prioridade} /> {plural(hit.achados_abertos, "achado", "achados")}
                </>
              ) : m.external ? (
                "sem achados externos"
              ) : (
                "não observável de fora"
              )}
            </span>
          </li>
        );
      })}
    </ol>
  );
}

/** Achados em aberto lidos pelos controlos da ISO 27001 e pelas medidas do NIS2. */
export function Conformidade({ org, onUnauthorized }: Props) {
  const load = useCallback(() => api.compliance(org.id), [org.id]);
  const { data, error } = useLoad(load, onUnauthorized);
  const iso = data?.filter((c) => c.referencial === "ISO 27001") ?? [];
  const nis = data?.filter((c) => c.referencial === "NIS2") ?? [];

  return (
    <section aria-labelledby="titulo-conformidade" className="pagina-conformidade">
      <PageHeader
        id="titulo-conformidade"
        context="Exposição externa"
        title="Conformidade"
        description="Que controlos da ISO/IEC 27001:2022 e que medidas do NIS2 são postos em causa pelos achados em aberto. Serve de evidência para o sistema de gestão; não é uma declaração de conformidade."
      />
      {error && <Notice kind="erro">{error}</Notice>}
      {data === null ? (
        !error && <Loading what="os controlos" />
      ) : (
        <div className="referenciais">
          <section aria-labelledby="ref-iso">
            <header>
              <h2 id="ref-iso">ISO/IEC 27001:2022</h2>
              <p>
                {iso.length === 0
                  ? "Anexo A"
                  : `Anexo A: ${plural(iso.length, "controlo posto em causa", "controlos postos em causa")}`}
              </p>
            </header>
            <Iso controls={iso} />
          </section>
          <section aria-labelledby="ref-nis">
            <header>
              <h2 id="ref-nis">NIS2</h2>
              <p>Artigo 21.º, n.º 2: {String(nis.length)} das 10 medidas postas em causa</p>
            </header>
            <Nis2 controls={nis} />
          </section>
          <p className="discreto nota-metodo">
            Um achado pode contar em vários controlos. Uma análise externa só vê o que está exposto à Internet: a
            ausência de achados não prova que o controlo funciona, e as medidas b), d) e f) só se avaliam dentro da
            organização. O relatório técnico indica os controlos de cada achado.
          </p>
        </div>
      )}
    </section>
  );
}
