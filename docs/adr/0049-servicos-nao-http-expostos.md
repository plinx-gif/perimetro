# ADR 0049: Serviços não-HTTP que não deviam estar abertos à Internet

- Estado: Aceite (17/12/2026).

## Contexto
A revisão externa (docs/projeto/revisao-externa-v1.4.md) notou que o Perímetro olhava sobretudo
para a web. Muitos incidentes em PME começam noutro sítio: RDP atacado por força bruta,
Redis ou MongoDB sem autenticação, a API do Docker aberta, SMB na Internet. O nmap já
corria com `-sV`, mas o processador só usava o resultado para produtos com CVE no KEV e
para software em fim de vida. Além disso, `--top-ports 1000` não inclui várias destas
portas (6379, 27017, 2375, 2379, 10250, 11211).

## Decisão
1. Catálogo fechado em `scanners/exposed.py` (19 serviços): cada entrada tem as portas
   habituais, o padrão do nome que o nmap dá ao serviço, o nível e o motivo em
   linguagem simples.
   - P1: API do Docker, etcd, kubelet, Redis, MongoDB, Elasticsearch (controlo da
     máquina ou dos dados, sem autenticação por omissão);
   - P2: Memcached, CouchDB, RDP, SMB, VNC, Telnet, WinRM, MySQL/MariaDB, PostgreSQL,
     SQL Server, Oracle;
   - P3: RabbitMQ, FTP.
2. Classificação por porta TCP aberta:
   - o nome do serviço ou o produto do nmap coincide: confiança "detetado", em qualquer
     porta;
   - o nome é genérico (`unknown`, `tcpwrapped`, `http`...) e a porta é a habitual:
     confiança "potencial", 10 pontos abaixo, a pedir confirmação;
   - um nome reconhecido e diferente (por exemplo `ssh` na 6379) não gera achado.
3. Regra `servico-exposto-<chave>`, chave de deduplicação por alvo, porta e serviço. O
   Perímetro não tenta autenticar-se nem ler dados: só reporta a porta aberta e o que o
   nmap identificou.
4. O nmap passa a receber `-p T:<lista>`: as N portas TCP mais frequentes do
   `nmap-services` da própria imagem (o mesmo que `--top-ports N`) mais as portas do
   catálogo. As duas opções não se combinam, porque o nmap restringe `--top-ports` à
   lista de `-p`. Nos testes, sem nmap instalado, usa-se uma amostra em
   `tests/fixtures/nmap-services`.
5. Correção (receita "geral": bind à rede interna, firewall/security group, acesso por
   VPN, exemplos nftables, ufw e Docker), ISO 27001 A.8.20, A.8.21 e A.8.22, NIS2 alíneas
   a) e g), e ação no relatório executivo.

## Consequências
- Mais uma vintena de portas por alvo: impacto desprezável no tempo do scan.
- Uma base de dados que precisa mesmo de estar pública (raro numa PME) fica como achado
  até alguém decidir aceitar o risco com justificação e prazo (ADR 0045).
- Caso `servicos-expostos` no corpus de regressão: Redis, PostgreSQL, RDP,
  Elasticsearch por produto, MongoDB só pela porta, SSH e SMB filtrado sem achado.
