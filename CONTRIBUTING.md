# Contribuir para o Perímetro

Obrigado pelo interesse. Relatos de erros, dúvidas de instalação, novas deteções e melhorias à
documentação são todos úteis. Pode escrever em português ou em inglês.

## Antes de começar

- **Vulnerabilidades** nunca vão para uma issue pública: siga o [SECURITY.md](SECURITY.md).
- **Erros e ideias**: abra uma [issue](https://github.com/plinx-gif/perimetro/issues/new/choose). Para uma mudança
  grande, combine-a primeiro numa issue.
- As decisões com impacto em segurança ficam registadas numa [ADR](docs/adr/README.md). Se a sua
  mudança contraria uma, diga-o.

## Ver o painel sem instalar nada

```bash
cd web && npm ci && npm run demo      # http://127.0.0.1:8787/?volume=normal
```

Os dados são fictícios. `?volume=vazio`, `primeiro` e `grande` mostram os outros estados.

## Ambiente e testes

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
mypy
bandit -c pyproject.toml -r src

# Testes contra PostgreSQL real (sem esta variável, são saltados):
export PERIMETRO_TEST_ADMIN_DSN="host=localhost user=postgres password=... dbname=postgres"

# Painel
cd web && npm ci && npm run lint && npm run typecheck && npm test && npm run build

# Ver o painel e os PDF com dados fictícios, sem base de dados (depois do build):
node tools/painel-preview/servidor.mjs        # http://127.0.0.1:8787/?volume=normal
python tools/painel-preview/relatorios.py /tmp/pdf normal
```

Os testes com contentores reais precisam de root, Docker e nftables:

```bash
sudo env "PATH=$PATH" bash deploy/tests/compromised_worker.sh  # worker comprometido
sudo env "PATH=$PATH" bash deploy/tests/lab_scan.sh            # scan real ao laboratório
sudo env "PATH=$PATH" bash deploy/tests/lab_api_e2e.sh         # stack completa, login e ZAP
```

O laboratório está explicado em [docs/laboratorio.md](docs/laboratorio.md). Backups, reposição e rotação da KEK estão em [docs/operacao.md](docs/operacao.md).

O laboratório está explicado em [docs/laboratorio.md](docs/laboratorio.md).

## Regras do código

- A lógica nova traz teste. Uma correção traz o teste que falhava antes.
- Sem dependências novas sem necessidade; as que entram têm versão e hash fixos.
- O painel não usa estilos inline, `innerHTML` nem armazenamento do browser (a CSP e o ESLint
  recusam-nos).
- Nenhum scanner escolhe o próprio alvo, e nada testa um alvo sem posse provada.
- Texto da interface e da documentação em português europeu, em linguagem simples.
- Nunca inclua dados reais de terceiros em testes, imagens ou exemplos: use `exemplo.pt` e os
  blocos de IP de documentação.

## Pull requests

Ramo a partir da `main`, commits pequenos e com uma mensagem que diga porquê. O CI corre os
testes, a análise estática e o laboratório de ataques (cerca de 30 minutos) e tem de ficar verde.
Ao contribuir, aceita que o código fique sob a licença [AGPL-3.0-only](LICENSE).

Ao participar, aceita o [código de conduta](.github/CODE_OF_CONDUCT.md).
