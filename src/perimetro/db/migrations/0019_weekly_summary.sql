-- Resumo semanal com as três ações que mais reduzem o risco (ADR 0046).
--
-- "week" é a segunda-feira da semana ISO em que o resumo é enviado. Uma entrega continua
-- a ter uma só origem (scan, KEV, mês ou semana) e cada canal recebe um resumo por
-- semana (UNIQUE). A lista das organizações com canais ativos é a do resumo mensal.

ALTER TABLE perimetro.alert_deliveries
    ADD COLUMN week date CHECK (extract(isodow FROM week) = 1),
    DROP CONSTRAINT alert_deliveries_one_source,
    ADD CONSTRAINT alert_deliveries_one_source
        CHECK (num_nonnulls(job_id, intel_version, period, week) = 1),
    ADD CONSTRAINT alert_deliveries_org_id_channel_id_week_key
        UNIQUE (org_id, channel_id, week);
