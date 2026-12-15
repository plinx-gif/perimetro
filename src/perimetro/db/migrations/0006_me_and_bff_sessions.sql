-- 0006: organizações do utilizador autenticado (/v1/me) e sessões do BFF (ADR 0013).

-- As memberships e as organizações estão sob RLS por organização corrente. Para listar
-- as organizações do utilizador (antes de escolher uma), a função abaixo corre como
-- dono e devolve só as linhas do utilizador da transação (app.user_id), que a API
-- define a partir do token verificado.
CREATE POLICY owner_membership_lookup ON perimetro.memberships FOR SELECT TO perimetro_owner
    USING (true);
CREATE POLICY owner_org_lookup ON perimetro.organizations FOR SELECT TO perimetro_owner
    USING (true);

CREATE FUNCTION perimetro.my_organizations()
    RETURNS TABLE (org_id uuid, name text, role text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT m.org_id, o.name, m.role
    FROM perimetro.memberships m
    JOIN perimetro.organizations o ON o.id = m.org_id
    WHERE m.user_id = nullif(current_setting('app.user_id', true), '')::uuid
    ORDER BY o.name, m.org_id
    LIMIT 200
$$;
REVOKE ALL ON FUNCTION perimetro.my_organizations() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.my_organizations() TO perimetro_app;

-- Sessões do BFF: esquema próprio, acessível só ao papel perimetro_bff (que não tem
-- USAGE no esquema perimetro). O identificador da sessão nunca é guardado: só o seu
-- SHA-256. Os tokens do IdP vão cifrados (AES-256-GCM, AAD = id_hash) no payload.
CREATE SCHEMA perimetro_bff;
REVOKE ALL ON SCHEMA perimetro_bff FROM PUBLIC;
CREATE TABLE perimetro_bff.sessions (
    id_hash     bytea PRIMARY KEY CHECK (length(id_hash) = 32),
    payload     bytea NOT NULL CHECK (length(payload) BETWEEN 28 AND 32768),
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '8 hours')
);
CREATE INDEX sessions_expiry ON perimetro_bff.sessions (expires_at);
GRANT USAGE ON SCHEMA perimetro_bff TO perimetro_bff;
GRANT SELECT, INSERT, UPDATE, DELETE ON perimetro_bff.sessions TO perimetro_bff;
