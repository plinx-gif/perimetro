-- 0001: esquema inicial multi-tenant com Row-Level Security forçada.
-- Executado pelo papel perimetro_owner (dono do esquema). A aplicação liga-se como
-- perimetro_app, sem posse de tabelas, sem BYPASSRLS e sem SUPERUSER (ADR 0005).

CREATE SCHEMA perimetro;
REVOKE ALL ON SCHEMA perimetro FROM PUBLIC;

-- Organização corrente da transação. NULL se não estiver definida: nesse caso nenhuma
-- política deixa ler ou escrever linhas de tenants.
CREATE FUNCTION perimetro.current_org() RETURNS uuid
    LANGUAGE sql STABLE PARALLEL SAFE SECURITY INVOKER
    SET search_path = pg_catalog
AS $$ SELECT nullif(current_setting('app.org_id', true), '')::uuid $$;

CREATE TABLE perimetro.organizations (
    id          uuid PRIMARY KEY,
    name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Identidades OIDC. Não pertencem a um tenant: a ligação a organizações é feita pelas
-- memberships, que têm RLS.
CREATE TABLE perimetro.users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    oidc_issuer   text NOT NULL CHECK (length(oidc_issuer) <= 512),
    oidc_subject  text NOT NULL CHECK (length(oidc_subject) <= 255),
    email         text CHECK (length(email) <= 320),
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (oidc_issuer, oidc_subject)
);

CREATE TABLE perimetro.memberships (
    org_id   uuid NOT NULL REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    user_id  uuid NOT NULL REFERENCES perimetro.users (id) ON DELETE CASCADE,
    role     text NOT NULL CHECK (role IN ('admin', 'analyst', 'viewer')),
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE perimetro.domains (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id           uuid NOT NULL REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    name             text NOT NULL CHECK (length(name) BETWEEN 3 AND 253),
    token            text NOT NULL CHECK (length(token) BETWEEN 32 AND 128),
    status           text NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending', 'verified', 'failed', 'revoked')),
    verified_at      timestamptz,
    last_checked_at  timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (org_id, id)
);

CREATE TABLE perimetro.assets (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    domain_id   uuid NOT NULL,
    hostname    text NOT NULL CHECK (length(hostname) BETWEEN 3 AND 253),
    ip          inet NOT NULL,
    auth_state  smallint NOT NULL CHECK (auth_state IN (0, 1, 2)),
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, hostname, ip),
    UNIQUE (org_id, id),
    -- FK composta: um ativo só pode apontar para um domínio do mesmo tenant.
    FOREIGN KEY (org_id, domain_id) REFERENCES perimetro.domains (org_id, id) ON DELETE CASCADE
);

CREATE TABLE perimetro.services (
    id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id    uuid NOT NULL,
    asset_id  uuid NOT NULL,
    port      integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol  text NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    service   text NOT NULL DEFAULT '' CHECK (length(service) <= 64),
    product   text NOT NULL DEFAULT '' CHECK (length(product) <= 256),
    version   text NOT NULL DEFAULT '' CHECK (length(version) <= 128),
    cpes      text[] NOT NULL DEFAULT '{}' CHECK (cardinality(cpes) <= 16),
    last_seen timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, asset_id, port, protocol),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, asset_id) REFERENCES perimetro.assets (org_id, id) ON DELETE CASCADE
);

CREATE TABLE perimetro.findings (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL,
    service_id     uuid NOT NULL,
    dedup_key      text NOT NULL CHECK (length(dedup_key) = 64),
    cve            text CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    rule           text CHECK (length(rule) <= 64),
    confidence     text NOT NULL CHECK (confidence IN ('potencial', 'detetado', 'validado')),
    status         text NOT NULL DEFAULT 'aberto'
                   CHECK (status IN ('aberto', 'risco_aceite', 'falso_positivo', 'corrigido', 'reaberto')),
    tier           text NOT NULL CHECK (tier IN ('P1', 'P2', 'P3', 'P4')),
    score          numeric(4, 1) NOT NULL CHECK (score BETWEEN 0 AND 100),
    rationale      jsonb NOT NULL DEFAULT '[]',
    epss           numeric(6, 5) CHECK (epss BETWEEN 0 AND 1),
    epss_date      date,
    cvss           numeric(3, 1) CHECK (cvss BETWEEN 0 AND 10),
    cvss_version   text CHECK (cvss_version IN ('3.1', '4.0')),
    kev_version    text CHECK (length(kev_version) <= 32),
    first_seen     timestamptz NOT NULL DEFAULT now(),
    last_seen      timestamptz NOT NULL DEFAULT now(),
    CHECK (cve IS NOT NULL OR rule IS NOT NULL),
    UNIQUE (org_id, dedup_key),
    FOREIGN KEY (org_id, service_id) REFERENCES perimetro.services (org_id, id) ON DELETE CASCADE
);

CREATE TABLE perimetro.scan_jobs (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL,
    domain_id     uuid NOT NULL,
    requested_by  uuid NOT NULL REFERENCES perimetro.users (id),
    status        text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    manifest_nonce text CHECK (length(manifest_nonce) <= 64),
    created_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz,
    FOREIGN KEY (org_id, domain_id) REFERENCES perimetro.domains (org_id, id) ON DELETE CASCADE
);

-- Registo de auditoria só de acréscimo: a aplicação pode inserir e ler, nunca alterar.
CREATE TABLE perimetro.audit_log (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id         uuid NOT NULL REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    actor_user_id  uuid REFERENCES perimetro.users (id),
    action         text NOT NULL CHECK (length(action) <= 64),
    target         text CHECK (length(target) <= 512),
    details        jsonb NOT NULL DEFAULT '{}',
    at             timestamptz NOT NULL DEFAULT now()
);

-- RLS forçada em todas as tabelas de tenant, com USING e WITH CHECK.
ALTER TABLE perimetro.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE perimetro.organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON perimetro.organizations
    USING (id = perimetro.current_org()) WITH CHECK (id = perimetro.current_org());

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['memberships', 'domains', 'assets', 'services', 'findings',
                             'scan_jobs', 'audit_log'] LOOP
        EXECUTE format('ALTER TABLE perimetro.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE perimetro.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON perimetro.%I '
                       'USING (org_id = perimetro.current_org()) '
                       'WITH CHECK (org_id = perimetro.current_org())', t);
    END LOOP;
END $$;

-- Utilizadores: a aplicação só vê o próprio utilizador e os membros da organização
-- corrente. O registo no primeiro login passa por uma função SECURITY DEFINER estreita.
ALTER TABLE perimetro.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE perimetro.users FORCE ROW LEVEL SECURITY;
CREATE POLICY users_visible ON perimetro.users FOR SELECT TO perimetro_app
    USING (
        id = nullif(current_setting('app.user_id', true), '')::uuid
        OR id IN (SELECT m.user_id FROM perimetro.memberships m
                  WHERE m.org_id = perimetro.current_org())
    );
CREATE POLICY owner_maintenance ON perimetro.users TO perimetro_owner
    USING (true) WITH CHECK (true);

CREATE FUNCTION perimetro.resolve_user(p_issuer text, p_subject text, p_email text)
    RETURNS uuid
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE v_id uuid;
BEGIN
    IF p_issuer IS NULL OR p_subject IS NULL OR length(p_subject) = 0 THEN
        RAISE EXCEPTION 'identidade OIDC incompleta';
    END IF;
    INSERT INTO perimetro.users (oidc_issuer, oidc_subject, email)
    VALUES (p_issuer, p_subject, p_email)
    ON CONFLICT (oidc_issuer, oidc_subject) DO UPDATE SET email = EXCLUDED.email
    RETURNING id INTO v_id;
    RETURN v_id;
END $$;
REVOKE ALL ON FUNCTION perimetro.resolve_user(text, text, text) FROM PUBLIC;

-- Privilégios mínimos do papel da aplicação.
GRANT EXECUTE ON FUNCTION perimetro.resolve_user(text, text, text) TO perimetro_app;
GRANT USAGE ON SCHEMA perimetro TO perimetro_app;
GRANT EXECUTE ON FUNCTION perimetro.current_org() TO perimetro_app;
GRANT SELECT, INSERT ON perimetro.organizations TO perimetro_app;
GRANT UPDATE (name) ON perimetro.organizations TO perimetro_app;
GRANT SELECT ON perimetro.users TO perimetro_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON perimetro.memberships, perimetro.domains,
    perimetro.assets, perimetro.services, perimetro.findings, perimetro.scan_jobs
    TO perimetro_app;
GRANT SELECT, INSERT ON perimetro.audit_log TO perimetro_app;
