// Cliente da API através do BFF. O browser nunca tem tokens: só o cookie de sessão
// (HttpOnly), que o browser junta sozinho aos pedidos da mesma origem.

export type Role = "viewer" | "analyst" | "admin";

export interface Organization {
  id: string;
  name: string;
  role: Role;
}

export interface Me {
  email: string | null;
  organizations: Organization[];
}

export interface Domain {
  id: string;
  name: string;
  status: string;
  txt_record_name: string;
  txt_record_value: string;
}

export interface VerifyResult {
  id: string;
  status: string;
  result: string;
}

export interface ScanStep {
  tool: string;
  status: string;
  reason: string;
}

export interface Scan {
  id: string;
  domain_id: string;
  status: string;
  reason: string;
  hostnames: string[];
  retest_of?: string | null;
  steps: ScanStep[];
}

export interface Change {
  kind: "novo" | "corrigido" | "reaberto";
  finding_id: string;
  cve: string | null;
  rule: string | null;
  tier: string;
  hostname: string;
  port: number | null;
}

export interface ScanChanges {
  scan_id: string;
  novos: number;
  corrigidos: number;
  reabertos: number;
  changes: Change[];
}

export type Frequency = "diario" | "semanal" | "mensal";

export interface Schedule {
  id: string;
  domain_id: string;
  frequency: Frequency;
  hostnames: string[];
  enabled: boolean;
  next_run: string;
  last_run: string | null;
  last_result: string;
}

export type AlertKind = "email" | "webhook";
export type Tier = "P1" | "P2" | "P3" | "P4";

export interface AlertChannel {
  id: string;
  kind: AlertKind;
  target: string;
  min_tier: Tier;
  enabled: boolean;
  last_status: string | null;
  last_error: string | null;
}

/** Resposta da criação: o segredo do webhook só aparece aqui, uma vez. */
export interface AlertChannelCreated extends AlertChannel {
  segredo: string | null;
}

export type RetestResult = "em_curso" | "corrigido" | "continua" | "inconclusivo";

/** Último re-teste do achado (ADR 0038). */
export interface Retest {
  scan_id: string;
  estado: string;
  resultado: RetestResult;
}

export type DecisionKind = "risco_aceite" | "falso_positivo";

/** Decisão em vigor sobre o achado (ADR 0045): quem, porquê e até quando. */
export interface Decision {
  tipo: DecisionKind;
  justificacao: string;
  decidido_por: string | null;
  decidido_em: string;
  expira_em: string | null;
}

export type Criticality = "baixa" | "normal" | "alta";

/** Nome com contexto do negócio: criticidade e dono (ADR 0045). */
export interface Asset {
  hostname: string;
  criticidade: Criticality;
  dono: string;
  achados_abertos: number;
  pior_prioridade: string | null;
}

/** Receita de correção para uma plataforma (ADR 0046). */
export interface Recipe {
  plataforma: "caddy" | "nginx" | "apache" | "dns" | "geral";
  texto: string;
  comando: boolean;
}

export interface Correction {
  titulo: string;
  receitas: Recipe[];
  nota: string;
}

export interface Finding {
  id: string;
  cve: string | null;
  rule: string | null;
  tier: string;
  score: number;
  confidence: string;
  status: string;
  hostname: string;
  port: number | null;
  /** Desde quando conta o prazo (1.ª vez visto ou última reabertura). */
  aberto_desde: string;
  /** Data-limite pela prioridade (P1 3 dias, P2 7, P3 30, P4 90); só em aberto. */
  prazo: string | null;
  prazo_ultrapassado: boolean;
  reteste?: Retest | null;
  /** Prioridade do motor, antes da criticidade do ativo ("tier" já a inclui). */
  tier_base?: string;
  criticidade?: Criticality;
  dono?: string;
  decisao?: Decision | null;
  /** Sinais de exploração, quando a API os devolve (opcionais: o painel funciona sem eles). */
  kev?: boolean;
  epss?: number | null;
  cvss?: number | null;
}

/** Detalhe de um achado: a linha da lista, quando foi visto e a correção pronta. */
export interface FindingDetail extends Finding {
  first_seen: string;
  last_seen: string;
  correcao: Correction | null;
  /** Há prova guardada; o conteúdo pede-se à parte (ADR 0053). */
  tem_prova?: boolean;
}

/** Prova de um achado, já limpa e com os valores sensíveis mascarados na origem. */
export interface Evidence {
  campos: { nome: string; valores: string[] }[];
}

/** Controlo posto em causa por achados em aberto (ADR 0037). Não é uma declaração de conformidade. */
export interface Control {
  referencial: string;
  controlo: string;
  titulo: string;
  achados_abertos: number;
  pior_prioridade: string;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Os IDs vêm da API, mas entram em caminhos: validados para nunca mudarem a rota. */
export function safeId(id: string): string {
  if (!UUID.test(id)) {
    throw new ApiError(0, "identificador inválido");
  }
  return id;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "X-Perimetro-Csrf": "1",
  };
  const init: RequestInit = {
    method,
    headers,
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const response = await fetch(path, init);
  if (!response.ok) {
    let detail = `erro ${String(response.status)}`;
    try {
      const data: unknown = await response.json();
      if (typeof data === "object" && data !== null && "detail" in data) {
        const value = data.detail;
        if (typeof value === "string") {
          detail = value;
        }
      }
    } catch {
      // Corpo não JSON: fica a mensagem genérica.
    }
    throw new ApiError(response.status, detail);
  }
  return (await response.json()) as T;
}

async function requestEmpty(method: string, path: string): Promise<void> {
  const response = await fetch(path, {
    method,
    headers: { "X-Perimetro-Csrf": "1" },
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new ApiError(response.status, `erro ${String(response.status)}`);
  }
}

export const api = {
  session: () => request<{ autenticado: boolean }>("GET", "/auth/session"),
  logout: () => request<{ logout_url: string }>("POST", "/auth/logout"),
  me: () => request<Me>("GET", "/api/v1/me"),
  domains: (org: string) => request<Domain[]>("GET", `/api/v1/orgs/${safeId(org)}/domains`),
  addDomain: (org: string, name: string) =>
    request<Domain>("POST", `/api/v1/orgs/${safeId(org)}/domains`, { name }),
  verifyDomain: (org: string, domain: string) =>
    request<VerifyResult>(
      "POST",
      `/api/v1/orgs/${safeId(org)}/domains/${safeId(domain)}/verify`,
    ),
  scans: (org: string) => request<Scan[]>("GET", `/api/v1/orgs/${safeId(org)}/scans`),
  scan: (org: string, scan: string) =>
    request<Scan>("GET", `/api/v1/orgs/${safeId(org)}/scans/${safeId(scan)}`),
  scanChanges: (org: string, scan: string) =>
    request<ScanChanges>("GET", `/api/v1/orgs/${safeId(org)}/scans/${safeId(scan)}/changes`),
  schedules: (org: string) => request<Schedule[]>("GET", `/api/v1/orgs/${safeId(org)}/schedules`),
  putSchedule: (org: string, domain: string, frequency: Frequency, hostnames: string[]) =>
    request<Schedule>("PUT", `/api/v1/orgs/${safeId(org)}/domains/${safeId(domain)}/schedule`, {
      frequency,
      hostnames,
    }),
  deleteSchedule: (org: string, domain: string) =>
    requestEmpty("DELETE", `/api/v1/orgs/${safeId(org)}/domains/${safeId(domain)}/schedule`),
  createScan: (org: string, domainId: string, hostnames: string[]) =>
    request<Scan>("POST", `/api/v1/orgs/${safeId(org)}/scans`, {
      domain_id: safeId(domainId),
      hostnames,
    }),
  alerts: (org: string) => request<AlertChannel[]>("GET", `/api/v1/orgs/${safeId(org)}/alerts`),
  createAlert: (org: string, kind: AlertKind, target: string, minTier: Tier) =>
    request<AlertChannelCreated>("POST", `/api/v1/orgs/${safeId(org)}/alerts`, {
      kind,
      target,
      min_tier: minTier,
    }),
  deleteAlert: (org: string, channel: string) =>
    requestEmpty("DELETE", `/api/v1/orgs/${safeId(org)}/alerts/${safeId(channel)}`),
  findings: (org: string) =>
    request<Finding[]>("GET", `/api/v1/orgs/${safeId(org)}/findings?limit=500`),
  retest: (org: string, finding: string) =>
    request<Scan>("POST", `/api/v1/orgs/${safeId(org)}/findings/${safeId(finding)}/retest`),
  finding: (org: string, finding: string) =>
    request<FindingDetail>(
      "GET",
      `/api/v1/orgs/${safeId(org)}/findings/${safeId(finding)}`,
    ),
  evidence: (org: string, finding: string) =>
    request<Evidence>("POST", `/api/v1/orgs/${safeId(org)}/findings/${safeId(finding)}/evidence`),
  decide: (org: string, finding: string, tipo: DecisionKind, justificacao: string, expiraEm: string | null) =>
    request<Decision>("POST", `/api/v1/orgs/${safeId(org)}/findings/${safeId(finding)}/decision`, {
      tipo,
      justificacao,
      expira_em: expiraEm,
    }),
  revokeDecision: (org: string, finding: string) =>
    requestEmpty("DELETE", `/api/v1/orgs/${safeId(org)}/findings/${safeId(finding)}/decision`),
  compliance: (org: string) => request<Control[]>("GET", `/api/v1/orgs/${safeId(org)}/compliance`),
  assets: (org: string) => request<Asset[]>("GET", `/api/v1/orgs/${safeId(org)}/assets`),
  putAssetContext: (org: string, hostname: string, criticidade: Criticality, dono: string) =>
    request<Asset>("PUT", `/api/v1/orgs/${safeId(org)}/assets/context`, {
      hostname,
      criticidade,
      dono,
    }),
};

export const exportUrls = (org: string) => ({
  csv: `/api/v1/orgs/${safeId(org)}/findings.csv`,
  pdf: `/api/v1/orgs/${safeId(org)}/report.pdf`,
  executive: `/api/v1/orgs/${safeId(org)}/report-executivo.pdf`,
  surface: `/api/v1/orgs/${safeId(org)}/report-superficie.pdf`,
});

/** Só aceita o URL de logout se for da própria origem ou https (nunca javascript:). */
export function safeLogoutUrl(raw: string, origin: string): string {
  try {
    const url = new URL(raw, origin);
    if (url.origin === origin || url.protocol === "https:") {
      return url.href;
    }
  } catch {
    // URL inválido: volta ao início.
  }
  return "/";
}

/** Nomes separados por vírgulas, espaços ou linhas; sem vazios nem repetidos. */
export function parseHostnames(text: string): string[] {
  const names = text
    .split(/[\s,;]+/)
    .map((n) => n.trim().toLowerCase())
    .filter((n) => n.length > 0);
  return [...new Set(names)].slice(0, 256);
}
