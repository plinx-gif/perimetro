// Pré-visualização do painel com dados FICTÍCIOS, só para rever o design localmente.
// Não faz parte da imagem nem do build: serve web/dist e responde à API com dados
// gerados aqui. Uso: (cd web && npm run build) && node tools/painel-preview/servidor.mjs
// e abrir http://127.0.0.1:8787/?volume=normal (também: vazio, primeiro, grande).
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const DIST = fileURLToPath(new URL("../../web/dist/", import.meta.url));
const PORT = Number(process.env.PORT ?? 8787);
const ORG = "0b9c2f9e-6a4b-4c51-9a8f-1f2e3d4c5b6a";
const DOM = "0b9c2f9e-6a4b-4c51-9a8f-00000000d001";
const DOM2 = "0b9c2f9e-6a4b-4c51-9a8f-00000000d002";
const NOW = Date.parse("2026-12-18T09:30:00Z");
const day = 86_400_000;
const iso = (t) => new Date(t).toISOString();
const id = (n) => `0b9c2f9e-6a4b-4c51-9a8f-${String(n).padStart(12, "0")}`;

const BASE = [
  ["P1", 97.5, "CVE-2024-3400", null, "vpn.exemplo.pt", 443, "Equipa de rede", true, 0.943, 10.0],
  ["P1", 93.1, "CVE-2023-4966", null, "acesso.exemplo.pt", 443, "Equipa de rede", true, 0.971, 9.4],
  ["P1", 88.0, null, "git-config", "www.exemplo.pt", 443, "Loja online", false, null, null],
  ["P2", 81.2, "CVE-2024-6387", null, "ssh.exemplo.pt", 22, "", false, 0.412, 8.1],
  ["P2", 74.0, "CVE-2023-44487", null, "loja.exemplo.pt", 443, "Loja online", true, 0.944, 7.5],
  ["P2", 70.5, null, "software-fim-de-vida", "mail.exemplo.pt", 443, "Serviços internos", false, null, null],
  ["P2", 66.0, null, "dns-dmarc-em-falta", "exemplo.pt", null, "", false, null, null],
  ["P3", 55.0, null, "servico-exposto-redis", "cache.exemplo.pt", 6379, "", false, null, null],
  ["P3", 48.2, "CVE-2023-25690", null, "portal.exemplo.pt", 443, "Clientes", false, 0.087, 9.8],
  ["P3", 40.0, null, "http-hsts-em-falta", "loja.exemplo.pt", 443, "Loja online", false, null, null],
  ["P3", 40.0, null, "tls-versao-antiga", "mail.exemplo.pt", 443, "Serviços internos", false, null, null],
  ["P3", 35.5, null, "dns-spf-permissivo", "exemplo.pt", null, "", false, null, null],
  ["P4", 20.5, null, "tls-certificado-a-expirar", "mail.exemplo.pt", 443, "Serviços internos", false, null, null],
  ["P4", 15.0, null, "http-csp-em-falta", "www.exemplo.pt", 443, "Loja online", false, null, null],
  ["P4", 12.0, null, "dns-caa-em-falta", "exemplo.pt", null, "", false, null, null],
];
const DEADLINE = { P1: 3, P2: 7, P3: 30, P4: 90 };

function findings(volume) {
  if (volume === "vazio" || volume === "primeiro") return [];
  const rows = BASE.map((b, i) => ({ b, i }));
  if (volume === "grande") {
    for (let n = 0; n < 160; n++) {
      const src = BASE[(n * 7) % BASE.length];
      rows.push({ b: [src[0], Math.max(5, src[1] - (n % 9)), src[2], src[3], `h${String(n).padStart(3, "0")}.exemplo.pt`, src[5], n % 3 ? "Operações" : "", src[7], src[8], src[9]], i: 100 + n });
    }
  }
  return rows.map(({ b: [tier, score, cve, rule, host, port, dono, kev, epss, cvss], i }) => {
    const status = i === 12 ? "corrigido" : i === 14 ? "risco_aceite" : i === 3 ? "reaberto" : "aberto";
    const opened = NOW - ((i * 5) % 40) * day - 2 * day;
    const due = opened + DEADLINE[tier] * day;
    const open = status === "aberto" || status === "reaberto";
    return {
      id: id(1000 + i), cve, rule, tier, score, confidence: i % 4 === 1 ? "provável" : "confirmado", status,
      hostname: host, port, aberto_desde: iso(opened), prazo: open ? iso(due) : null,
      prazo_ultrapassado: open && due < NOW,
      reteste: i === 2 ? { scan_id: id(9), estado: "done", resultado: "continua" } : null,
      tier_base: i === 2 ? "P2" : tier, criticidade: dono === "Loja online" ? "alta" : "normal", dono,
      decisao: i === 14 ? { tipo: "risco_aceite", justificacao: "Servidor sai de produção em janeiro.", decidido_por: "ana@exemplo.pt", decidido_em: iso(NOW - 3 * day), expira_em: iso(NOW + 40 * day) } : null,
      kev, epss, cvss,
    };
  });
}

function assets(volume) {
  const f = findings(volume).filter((x) => x.status === "aberto" || x.status === "reaberto");
  const names = [...new Set(findings(volume).map((x) => x.hostname)), "api.exemplo.pt", "static.exemplo.pt"];
  if (volume === "vazio" || volume === "primeiro") return [];
  return names.map((h) => {
    const mine = f.filter((x) => x.hostname === h);
    const worst = mine.map((x) => x.tier).sort()[0] ?? null;
    const any = findings(volume).find((x) => x.hostname === h);
    return { hostname: h, criticidade: any?.criticidade ?? "normal", dono: any?.dono ?? "", achados_abertos: mine.length, pior_prioridade: worst };
  });
}

function scans(volume) {
  if (volume === "vazio") return [];
  if (volume === "primeiro") return [{ id: id(1), domain_id: DOM, status: "running", reason: "", hostnames: ["exemplo.pt", "www.exemplo.pt"], steps: [{ tool: "dnsx", status: "ok", reason: "" }, { tool: "naabu", status: "a correr", reason: "" }] }];
  const steps = [["dnsx", "ok"], ["naabu", "ok"], ["httpx", "ok"], ["nuclei", "ok"], ["tlscheck", "ok"]].map(([tool, status]) => ({ tool, status, reason: "" }));
  return [
    { id: id(2), domain_id: DOM, status: "running", reason: "", hostnames: ["loja.exemplo.pt"], retest_of: id(1009), steps: steps.slice(0, 2) },
    { id: id(3), domain_id: DOM, status: "done", reason: "", hostnames: ["exemplo.pt", "www.exemplo.pt", "loja.exemplo.pt", "vpn.exemplo.pt", "acesso.exemplo.pt", "mail.exemplo.pt", "ssh.exemplo.pt"], steps },
    { id: id(4), domain_id: DOM2, status: "failed", reason: "o resolver não respondeu", hostnames: ["portal.exemplo.com"], steps: [{ tool: "dnsx", status: "failed", reason: "timeout" }] },
    { id: id(5), domain_id: DOM, status: "done", reason: "", hostnames: ["exemplo.pt", "www.exemplo.pt"], steps },
  ];
}

const domains = (volume) =>
  volume === "vazio" ? [] : [
    { id: DOM, name: "exemplo.pt", status: "verified", txt_record_name: "_perimetro.exemplo.pt", txt_record_value: "perimetro-verificacao=9f2c1e7a4b" },
    { id: DOM2, name: "exemplo.com", status: "pending", txt_record_name: "_perimetro.exemplo.com", txt_record_value: "perimetro-verificacao=31d8aa02c6" },
  ];

const ROUTES = {
  "/auth/session": () => ({ autenticado: true }),
  "/api/v1/me": () => ({ email: "claudio@exemplo.pt", organizations: [{ id: ORG, name: "Exemplo, Lda.", role: "admin" }] }),
  [`/api/v1/orgs/${ORG}/findings?limit=500`]: findings,
  [`/api/v1/orgs/${ORG}/assets`]: assets,
  [`/api/v1/orgs/${ORG}/scans`]: scans,
  [`/api/v1/orgs/${ORG}/domains`]: domains,
  [`/api/v1/orgs/${ORG}/schedules`]: (v) => v === "vazio" ? [] : [{ id: id(7), domain_id: DOM, frequency: "semanal", hostnames: ["exemplo.pt"], enabled: true, next_run: iso(NOW + 2 * day), last_run: iso(NOW - 5 * day), last_result: "concluído" }],
  [`/api/v1/orgs/${ORG}/alerts`]: () => [
    { id: id(8), kind: "webhook", target: "https://hooks.exemplo.pt/seguranca/perimetro", min_tier: "P2", enabled: true, last_status: "enviado", last_error: null },
    { id: id(9), kind: "email", target: "seguranca@exemplo.pt", min_tier: "P1", enabled: true, last_status: "falhou", last_error: "o servidor SMTP recusou (550)" },
  ],
  [`/api/v1/orgs/${ORG}/scans/${id(3)}/changes`]: () => ({ scan_id: id(3), novos: 2, corrigidos: 1, reabertos: 1, changes: [
    { kind: "novo", finding_id: id(1000), cve: "CVE-2024-3400", rule: null, tier: "P1", hostname: "vpn.exemplo.pt", port: 443 },
    { kind: "novo", finding_id: id(1006), cve: null, rule: "dns-dmarc-em-falta", tier: "P2", hostname: "exemplo.pt", port: null },
    { kind: "reaberto", finding_id: id(1003), cve: "CVE-2024-6387", rule: null, tier: "P2", hostname: "ssh.exemplo.pt", port: 22 },
    { kind: "corrigido", finding_id: id(1012), cve: null, rule: "tls-certificado-a-expirar", tier: "P4", hostname: "mail.exemplo.pt", port: 443 },
  ] }),
  [`/api/v1/orgs/${ORG}/findings/${id(1009)}`]: () => ({ ...findings("normal")[9], first_seen: iso(NOW - 20 * day), last_seen: iso(NOW), correcao: {
    titulo: "Ativar HSTS em loja.exemplo.pt", nota: "Comece com max-age=300 e suba para um ano depois de confirmar que todos os subdomínios têm HTTPS.",
    receitas: [
      { plataforma: "nginx", texto: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', comando: false },
      { plataforma: "caddy", texto: "header Strict-Transport-Security \"max-age=31536000; includeSubDomains\"", comando: false },
      { plataforma: "geral", texto: "1. Aplique num ambiente de teste.\n2. Confirme o cabeçalho com curl -I.\n3. Aplique em produção.", comando: false },
    ] } }),
};

const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".svg": "image/svg+xml" };
let volume = "normal";

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://x");
  if (url.pathname === "/" && url.searchParams.has("volume")) volume = url.searchParams.get("volume");
  const key = url.pathname + (url.search && url.pathname.endsWith("/findings") ? url.search : "");
  const route = ROUTES[key];
  if (route) {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(route(volume)));
    return;
  }
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/auth/")) {
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ detail: "pré-visualização: rota sem dados" }));
    return;
  }
  const path = normalize(join(DIST, url.pathname === "/" ? "index.html" : url.pathname));
  if (!path.startsWith(DIST)) { res.writeHead(403); res.end(); return; }
  try {
    const data = await readFile(path);
    res.writeHead(200, { "content-type": TYPES[extname(path)] ?? "application/octet-stream" });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end();
  }
}).listen(PORT, "127.0.0.1", () => {
  console.log(`Pré-visualização em http://127.0.0.1:${PORT}/?volume=normal`);
});
