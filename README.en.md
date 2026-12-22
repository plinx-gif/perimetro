<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/marca-escuro.svg">
  <img src="docs/imagens/marca-claro.svg" alt="" width="46">
</picture>

# Perímetro

**See what your company exposes to the Internet, and what to fix first.**

[![CI](https://github.com/plinx-gif/perimetro/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/plinx-gif/perimetro/actions/workflows/ci.yml)
[![CodeQL](https://github.com/plinx-gif/perimetro/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/plinx-gif/perimetro/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/plinx-gif/perimetro?label=release&color=0e5a52)](https://github.com/plinx-gif/perimetro/releases/latest)
[![AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-14171b)](LICENSE)

[Português](README.md) · [Try it](#try-it-in-two-minutes) · [Install](#install) · [Contributing](CONTRIBUTING.md)

Perímetro is an open-source, self-hosted external attack surface management (EASM) platform
built for small and medium businesses. It proves you own the domain, finds the exposed services,
looks for vulnerabilities and gives you a short list, ordered by what attackers already use, with
the fix ready to copy.

The interface, the reports and the documentation are in European Portuguese.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/visao-geral-escuro.png">
  <img src="docs/imagens/visao-geral-claro.png" alt="Perímetro overview: exposure summary, remediation queue and an EPSS by CVSS map">
</picture>

<sub>All images use fictitious data (exemplo.pt).</sub>

## Why Perímetro

- **Ranks by real risk.** CISA KEV first, then exploitation probability (EPSS), and severity
  (CVSS) last. Every finding shows which signal decided its priority.
- **Tells you how to fix it.** Ready-made configuration for Caddy, nginx, Apache or DNS, plus
  single-finding re-tests. Web server recipes are checked in CI against real servers.
- **Only scans what is yours.** No scan runs without a confirmed TXT record, and no scanner picks
  its own target.
- **Your data stays with you.** It runs on your server. Evidence is encrypted with one key per
  organisation, every time it is opened is audited, and login requires MFA.

## Try it in two minutes

To see the dashboard with fictitious data you only need Node 22.12 or later. It runs no scans and
needs no database.

```bash
git clone https://github.com/plinx-gif/perimetro && cd perimetro/web
npm ci && npm run demo
```

Open <http://127.0.0.1:8787/?volume=normal>.

## Install

On a Linux server with Docker and a DNS name pointing to it (4 vCPU and 8 GB are enough for a
small company):

```bash
git clone https://github.com/plinx-gif/perimetro && cd perimetro
sudo deploy/scripts/instalar.sh --site perimetro.example.com --email it@example.com
```

The installer generates the secrets, starts everything with a bundled Keycloak and creates the
first administrator. The dashboard opens on a wizard that goes from domain to first report.

> [!IMPORTANT]
> Only use Perímetro on domains you own or have written authorisation to test.

## What it does

| | |
| --- | --- |
| **Discover** | Names, IPs (IPv4 and IPv6), ports and services; databases, queues and remote access open to the Internet; origins reachable behind a CDN or WAF |
| **Analyse** | CVEs and misconfigurations with nmap, httpx and nuclei; TLS and headers; SPF, DMARC, DKIM, DNSSEC and subdomain takeover; API keys in public JavaScript; end-of-life software; lookalike domains |
| **Prioritise** | KEV, EPSS and CVSS, adjusted by asset criticality; re-evaluated every 6 hours without a new scan |
| **Fix** | A recipe per finding, deadlines by priority, re-tests, risk acceptance with justification and expiry |
| **Track** | Scheduled scans, what changed in each scan, email or signed webhook alerts, weekly and monthly summaries |
| **Report** | Three PDFs (executive, technical, attack surface), CSV, and mapping to ISO 27001 controls and NIS2 measures |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/achado-escuro.png">
  <img src="docs/imagens/achado-claro.png" alt="Findings list with a CVE analysis next to it: which signal decided the priority, deadlines and fix">
</picture>

## How it works

```mermaid
flowchart LR
  D["Domain with proven ownership"] --> O["Orchestrator"]
  O -- "signed plan" --> W["Isolated workers"]
  W --> P["Processor"]
  K["KEV and EPSS"] --> R["Priority"]
  P --> R
  R --> U["Dashboard, PDF and alerts"]
```

The orchestrator decides what may be tested and signs a plan (Ed25519). Workers run unprivileged,
hold only the public key, and nftables only lets them reach the IPs in that plan. The processor
validates results before storing them.

## Security

The design assumes any part can be compromised and limits the damage: worker isolation tested on
every push with real containers, forced Row Level Security between organisations, OIDC login with
mandatory MFA and no tokens in the browser, and images with an SBOM signed with cosign. The
remaining risks are listed in the [threat model](docs/threat-model.md) (in Portuguese). To report
a vulnerability, see [SECURITY.md](SECURITY.md).

## What it is not

It does not replace a human penetration test or an internal network scanner, it does not declare
ISO 27001 or NIS2 compliance, and it has not had an independent external pentest yet.

## License

[AGPL-3.0-only](LICENSE).
