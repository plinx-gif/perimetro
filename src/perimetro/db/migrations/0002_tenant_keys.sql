-- 0002: chaves de dados por tenant (cifra de envelope) e provas cifradas dos achados.
-- A KEK nunca entra na BD: aqui só existe a DEK embrulhada (AES-256-GCM).

CREATE TABLE perimetro.tenant_keys (
    org_id       uuid PRIMARY KEY REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    kek_id       text NOT NULL CHECK (kek_id ~ '^[a-z0-9-]{1,32}$'),
    wrapped_dek  bytea NOT NULL CHECK (octet_length(wrapped_dek) = 61),
    created_at   timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE perimetro.tenant_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE perimetro.tenant_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON perimetro.tenant_keys
    USING (org_id = perimetro.current_org()) WITH CHECK (org_id = perimetro.current_org());

-- A aplicação cria e lê; a rotação (UPDATE) fica para o papel de manutenção.
GRANT SELECT, INSERT ON perimetro.tenant_keys TO perimetro_app;

-- Provas do achado (pedido/resposta/excerto), cifradas com a DEK do tenant.
ALTER TABLE perimetro.findings
    ADD COLUMN evidence_enc bytea CHECK (octet_length(evidence_enc) <= 1048576);
