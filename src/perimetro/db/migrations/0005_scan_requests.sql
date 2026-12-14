-- 0005: pedidos de scan pela API e fila do orquestrador.
--
-- * scan_jobs.hostnames: nomes pedidos (o planeador volta a filtrar pelo âmbito).
-- * scan_jobs.reason: motivo de falha, mostrado ao cliente.
-- * Um só scan ativo por domínio (índice único parcial): evita filas duplicadas e
--   reduz o risco de usar o Perímetro para martelar o mesmo alvo.
-- * perimetro.claim_next_scan(): o orquestrador retira o scan mais antigo em fila
--   (FOR UPDATE SKIP LOCKED: vários orquestradores nunca apanham o mesmo).
-- * perimetro.fail_stale_scans(): scans "running" há mais de 3 h (TTL máximo do plano
--   é 2 h) passam a "failed", para não ficarem pendurados se um resultado se perder.
-- As duas funções devolvem só identificadores; os dados continuam atrás da RLS.

ALTER TABLE perimetro.scan_jobs
    ADD COLUMN hostnames text[] NOT NULL DEFAULT '{}'
        CHECK (cardinality(hostnames) BETWEEN 0 AND 256),
    ADD COLUMN reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 200),
    ADD COLUMN started_at timestamptz;

CREATE UNIQUE INDEX scan_jobs_one_active_per_domain ON perimetro.scan_jobs (org_id, domain_id)
    WHERE status IN ('queued', 'running');

CREATE INDEX scan_jobs_queue ON perimetro.scan_jobs (created_at) WHERE status = 'queued';

-- O PostgreSQL exige que a linha atualizada continue visível às políticas SELECT; o
-- dono passa a ver também os "failed" (só estado/ids, através das funções abaixo).
CREATE POLICY owner_job_failed_visible ON perimetro.scan_jobs FOR SELECT TO perimetro_owner
    USING (status = 'failed');

CREATE POLICY owner_job_transition ON perimetro.scan_jobs FOR UPDATE TO perimetro_owner
    USING (status IN ('queued', 'running'))
    WITH CHECK (status IN ('running', 'failed'));

CREATE FUNCTION perimetro.claim_next_scan() RETURNS TABLE (job_id uuid, org_id uuid)
    LANGUAGE sql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE perimetro.scan_jobs j SET status = 'running', started_at = now()
    WHERE j.id = (
        SELECT q.id FROM perimetro.scan_jobs q WHERE q.status = 'queued'
        ORDER BY q.created_at FOR UPDATE SKIP LOCKED LIMIT 1
    )
    RETURNING j.id, j.org_id
$$;

CREATE FUNCTION perimetro.fail_stale_scans() RETURNS integer
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE n integer;
BEGIN
    UPDATE perimetro.scan_jobs SET status = 'failed', finished_at = now(),
        reason = 'sem resultados dentro do prazo'
    WHERE status = 'running' AND started_at < now() - interval '3 hours';
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;

REVOKE ALL ON FUNCTION perimetro.claim_next_scan() FROM PUBLIC;
REVOKE ALL ON FUNCTION perimetro.fail_stale_scans() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.claim_next_scan() TO perimetro_app;
GRANT EXECUTE ON FUNCTION perimetro.fail_stale_scans() TO perimetro_app;
