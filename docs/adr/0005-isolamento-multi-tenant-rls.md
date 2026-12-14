# ADR 0005: Isolamento multi-tenant com RLS e dois papéis

- Estado: Aceite (14/12/2026)

## Contexto
O RLS do PostgreSQL não se aplica a superutilizadores, a papéis com `BYPASSRLS` nem,
sem `FORCE`, ao dono da tabela. Um pool de ligações pode reutilizar contexto de outro
pedido.

## Decisão
- `perimetro_owner`: dono do esquema, usado só em migrações.
- `perimetro_app`: sem `SUPERUSER`, sem `BYPASSRLS`, sem posse de tabelas.
- `FORCE ROW LEVEL SECURITY` e políticas `USING` e `WITH CHECK` por operação em todas as
  tabelas com `org_id`.
- Contexto do tenant com `SET LOCAL` dentro de cada transação.
- Revisão de funções `SECURITY DEFINER` e de vistas.
- Testes automáticos com dois tenants: leitura, escrita, exportação, IDs conhecidos,
  tarefas em background com o tenant errado e pool concorrente.

## Consequências
O RLS reduz o impacto de erros de autorização na aplicação; não substitui a autorização
na API nem protege contra um papel mal configurado. Os testes provam-no em cada PR.
