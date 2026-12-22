import type { Scan, ScanChanges } from "../api";
import { plural } from "../ui";

interface Props {
  changes: ScanChanges[];
  scans: Scan[];
  names: Map<string, string>;
}

/** Novos e reabertos para cima, corrigidos para baixo, um par de barras por scan. */
export function Evolucao({ changes, scans, names }: Props) {
  if (changes.length < 2) {
    return (
      <div className="vazio">
        <strong>Ainda não há histórico para comparar.</strong>
        A evolução aparece a partir do segundo scan concluído.
      </div>
    );
  }
  const entered = (c: ScanChanges) => c.novos + c.reabertos;
  const max = Math.max(1, ...changes.map((c) => Math.max(entered(c), c.corrigidos)));
  const inTotal = changes.reduce((sum, c) => sum + entered(c), 0);
  const outTotal = changes.reduce((sum, c) => sum + c.corrigidos, 0);
  return (
    <div className="evolucao">
      <p className="legenda">
        <span className="chave entrou">
          Novos e reabertos <strong>{inTotal}</strong>
        </span>
        <span className="chave saiu">
          Corrigidos <strong>{outTotal}</strong>
        </span>
      </p>
      <ol aria-label="Alterações por scan, do mais antigo para o mais recente">
        {changes.map((c) => {
          const scan = scans.find((s) => s.id === c.scan_id);
          const domain = (scan && names.get(scan.domain_id)) ?? "domínio";
          const up = (46 * entered(c)) / max;
          const down = (46 * c.corrigidos) / max;
          const text = `${domain}: ${plural(c.novos, "novo", "novos")}, ${plural(c.reabertos, "reaberto", "reabertos")}, ${plural(c.corrigidos, "corrigido", "corrigidos")}`;
          return (
            <li key={c.scan_id} title={text}>
              <span className="sr">{text}</span>
              <span className="n" aria-hidden="true">{entered(c) > 0 ? `+${String(entered(c))}` : ""}</span>
              <svg viewBox="0 0 24 100" preserveAspectRatio="none" aria-hidden="true" focusable="false">
                <rect className="alvo" x={0} y={0} width={24} height={100} />
                <rect className="entrou" x={3} y={49.5 - up} width={18} height={up} />
                <rect className="saiu" x={3} y={50.5} width={18} height={down} />
                <rect className="eixo" x={0} y={49.5} width={24} height={1} />
              </svg>
              <span className="n" aria-hidden="true">{c.corrigidos > 0 ? `−${String(c.corrigidos)}` : ""}</span>
            </li>
          );
        })}
      </ol>
      <p className="extremos" aria-hidden="true">
        <span>mais antigo</span>
        <span>último scan</span>
      </p>
    </div>
  );
}
