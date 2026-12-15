-- 0008: agendamento de scans por domínio (fase 2, passo 2.2).
--
-- Um agendamento por domínio. O orquestrador transforma os agendamentos vencidos em
-- scans "queued" normais, sujeitos às mesmas regras de um pedido manual: domínio
-- verificado, um só scan ativo por domínio e limite diário por organização. Quem criou
-- o agendamento tem de continuar a ser analyst ou admin da organização; se sair ou
-- descer de papel, o agendamento deixa de correr.

CREATE TABLE perimetro.scan_schedules (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid NOT NULL,
    domain_id   uuid NOT NULL,
    hostnames   text[] NOT NULL CHECK (cardinality(hostnames) BETWEEN 1 AND 256),
    frequency   text NOT NULL CHECK (frequency IN ('diario', 'semanal', 'mensal')),
    enabled     boolean NOT NULL DEFAULT true,
    next_run    timestamptz NOT NULL,
    created_by  uuid NOT NULL REFERENCES perimetro.users (id),
    last_run    timestamptz,
    last_result text NOT NULL DEFAULT '' CHECK (length(last_result) <= 200),
    UNIQUE (org_id, domain_id),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, domain_id) REFERENCES perimetro.domains (org_id, id) ON DELETE CASCADE
);
CREATE INDEX scan_schedules_due ON perimetro.scan_schedules (next_run) WHERE enabled;

ALTER TABLE perimetro.scan_schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE perimetro.scan_schedules FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON perimetro.scan_schedules
    USING (org_id = perimetro.current_org()) WITH CHECK (org_id = perimetro.current_org());
GRANT SELECT, INSERT, UPDATE, DELETE ON perimetro.scan_schedules TO perimetro_app;

-- O dono (função abaixo) só vê agendamentos ativos e vencidos, e só os seus ids.
CREATE POLICY owner_due_lookup ON perimetro.scan_schedules FOR SELECT TO perimetro_owner
    USING (enabled AND next_run <= now());

CREATE FUNCTION perimetro.due_schedules(p_limit integer) RETURNS TABLE (schedule_id uuid, org_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT id, org_id FROM perimetro.scan_schedules
    WHERE enabled AND next_run <= now()
    ORDER BY next_run
    LIMIT least(greatest(p_limit, 1), 100)
$$;
REVOKE ALL ON FUNCTION perimetro.due_schedules(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.due_schedules(integer) TO perimetro_app;
