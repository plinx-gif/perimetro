-- 0015: prazos por prioridade e resumo mensal (fase 5, passo 5.2, ADR 0039).
--
-- * Prazo de um achado em aberto: desde que abriu (primeira vez visto ou última
--   reabertura) mais os dias da prioridade atual (P1 3, P2 7, P3 30, P4 90). Calculado
--   na leitura, para nunca ficar desatualizado quando a prioridade muda. Achados com
--   decisão de uma pessoa (risco aceite, falso positivo) ou corrigidos não têm prazo.
-- * Resumo mensal: uma entrega por canal ativo e por mês, pela mesma caixa de saída dos
--   alertas. "period" é o primeiro dia do mês resumido.

CREATE FUNCTION perimetro.tier_deadline(p_tier text) RETURNS interval
    LANGUAGE sql IMMUTABLE STRICT
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE p_tier WHEN 'P1' THEN interval '3 days' WHEN 'P2' THEN interval '7 days'
                       WHEN 'P3' THEN interval '30 days' WHEN 'P4' THEN interval '90 days' END
$$;

-- Corre com os direitos de quem chama: sob RLS, só vê eventos da organização corrente.
CREATE FUNCTION perimetro.finding_opened_at(p_org uuid, p_id uuid, p_first timestamptz)
    RETURNS timestamptz
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT greatest(p_first, coalesce(
        (SELECT max(e.at) FROM perimetro.finding_events e
         WHERE e.org_id = p_org AND e.finding_id = p_id AND e.kind = 'reaberto'), p_first))
$$;

CREATE INDEX finding_events_reopened ON perimetro.finding_events (org_id, finding_id, at)
    WHERE kind = 'reaberto';

ALTER TABLE perimetro.alert_deliveries
    ADD COLUMN period date CHECK (period = date_trunc('month', period)::date),
    DROP CONSTRAINT alert_deliveries_one_source,
    ADD CONSTRAINT alert_deliveries_one_source
        CHECK (num_nonnulls(job_id, intel_version, period) = 1),
    ADD CONSTRAINT alert_deliveries_org_id_channel_id_period_key
        UNIQUE (org_id, channel_id, period);

-- Organizações com canais ativos (só os ids), para o serviço de alertas pôr o resumo do
-- mês na caixa de saída de cada uma, dentro da transação RLS dessa organização.
-- A política só vale enquanto a função corre (liga e desliga perimetro.owner_lookup).
CREATE POLICY owner_monthly_orgs ON perimetro.alert_channels FOR SELECT TO perimetro_owner
    USING (enabled AND current_setting('perimetro.owner_lookup', true) = 'monthly_orgs');
CREATE FUNCTION perimetro.monthly_orgs() RETURNS TABLE (org_id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM set_config('perimetro.owner_lookup', 'monthly_orgs', true);
    RETURN QUERY SELECT DISTINCT c.org_id FROM perimetro.alert_channels c WHERE c.enabled;
    PERFORM set_config('perimetro.owner_lookup', '', true);
END
$$;
REVOKE ALL ON FUNCTION perimetro.monthly_orgs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.monthly_orgs() TO perimetro_app;
