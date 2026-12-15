-- 0009: alertas por email e webhook (fase 2, passo 2.4).
--
-- * alert_channels: destinos de alerta da organização. O segredo HMAC de um webhook é
--   gerado pela API, mostrado uma vez e guardado selado para a chave pública do
--   serviço de alertas (a API não o consegue voltar a ler; ADR 0018).
-- * alert_deliveries: caixa de saída. O processador cria uma entrega por canal quando
--   um scan termina com achados novos ou reabertos acima do limiar do canal; o serviço
--   de alertas envia e regista o resultado. UNIQUE impede alertas repetidos.

CREATE TABLE perimetro.alert_channels (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    kind           text NOT NULL CHECK (kind IN ('email', 'webhook')),
    target         text NOT NULL CHECK (length(target) BETWEEN 3 AND 512),
    secret_sealed  bytea CHECK (octet_length(secret_sealed) <= 256),
    min_tier       text NOT NULL DEFAULT 'P2' CHECK (min_tier IN ('P1', 'P2', 'P3', 'P4')),
    enabled        boolean NOT NULL DEFAULT true,
    created_by     uuid NOT NULL REFERENCES perimetro.users (id),
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'webhook') = (secret_sealed IS NOT NULL)),
    UNIQUE (org_id, id)
);

CREATE TABLE perimetro.alert_deliveries (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL,
    channel_id    uuid NOT NULL,
    job_id        uuid NOT NULL,
    status        text NOT NULL DEFAULT 'pendente'
                  CHECK (status IN ('pendente', 'enviado', 'falhou')),
    attempts      smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 10),
    next_attempt  timestamptz NOT NULL DEFAULT now(),
    last_error    text NOT NULL DEFAULT '' CHECK (length(last_error) <= 200),
    created_at    timestamptz NOT NULL DEFAULT now(),
    sent_at       timestamptz,
    UNIQUE (org_id, channel_id, job_id),
    FOREIGN KEY (org_id, channel_id) REFERENCES perimetro.alert_channels (org_id, id)
        ON DELETE CASCADE,
    FOREIGN KEY (org_id, job_id) REFERENCES perimetro.scan_jobs (org_id, id) ON DELETE CASCADE
);
CREATE INDEX alert_deliveries_due ON perimetro.alert_deliveries (next_attempt)
    WHERE status = 'pendente';

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['alert_channels', 'alert_deliveries'] LOOP
        EXECUTE format('ALTER TABLE perimetro.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE perimetro.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON perimetro.%I '
                       'USING (org_id = perimetro.current_org()) '
                       'WITH CHECK (org_id = perimetro.current_org())', t);
    END LOOP;
END
$$;
GRANT SELECT, INSERT, UPDATE, DELETE ON perimetro.alert_channels TO perimetro_app;
GRANT SELECT, INSERT, UPDATE ON perimetro.alert_deliveries TO perimetro_app;

CREATE POLICY owner_due_lookup ON perimetro.alert_deliveries FOR SELECT TO perimetro_owner
    USING (status = 'pendente' AND next_attempt <= now());

CREATE FUNCTION perimetro.due_deliveries(p_limit integer)
    RETURNS TABLE (delivery_id uuid, org_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT id, org_id FROM perimetro.alert_deliveries
    WHERE status = 'pendente' AND next_attempt <= now()
    ORDER BY next_attempt
    LIMIT least(greatest(p_limit, 1), 100)
$$;
REVOKE ALL ON FUNCTION perimetro.due_deliveries(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.due_deliveries(integer) TO perimetro_app;
