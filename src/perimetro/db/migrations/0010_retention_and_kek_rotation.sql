-- 0010: retenção de dados e rotação da KEK (fase 2, passo 2.6; ADR 0020).
--
-- Retenção: as provas cifradas de um achado (evidence_enc) são apagadas 90 dias depois
-- da última vez que o achado foi visto; o achado em si (metadados, histórico) fica. As
-- entregas de alertas terminadas há mais de 90 dias são apagadas. Os resultados brutos
-- dos workers nunca são guardados (o processador só grava o que extrai).
--
-- A limpeza corre como perimetro_owner através de uma função SECURITY DEFINER, e as
-- políticas do dono só deixam tocar no que já passou o prazo mínimo de 30 dias: mesmo um
-- erro no parâmetro não apaga provas recentes.

-- O PostgreSQL exige que a linha já alterada continue visível pela política de leitura:
-- por isso esta não pode depender de evidence_enc.
CREATE POLICY owner_retention_lookup ON perimetro.findings FOR SELECT TO perimetro_owner
    USING (last_seen < now() - interval '30 days');
CREATE POLICY owner_retention_erase ON perimetro.findings FOR UPDATE TO perimetro_owner
    USING (evidence_enc IS NOT NULL AND last_seen < now() - interval '30 days')
    WITH CHECK (evidence_enc IS NULL);

CREATE POLICY owner_retention_lookup ON perimetro.alert_deliveries FOR SELECT
    TO perimetro_owner
    USING (status <> 'pendente' AND created_at < now() - interval '30 days');
CREATE POLICY owner_retention_delete ON perimetro.alert_deliveries FOR DELETE
    TO perimetro_owner
    USING (status <> 'pendente' AND created_at < now() - interval '30 days');

CREATE FUNCTION perimetro.apply_retention(p_days integer)
    RETURNS TABLE (provas bigint, entregas bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    keep interval := make_interval(days => least(greatest(p_days, 30), 365));
BEGIN
    UPDATE perimetro.findings SET evidence_enc = NULL
    WHERE evidence_enc IS NOT NULL AND last_seen < now() - keep;
    GET DIAGNOSTICS provas = ROW_COUNT;
    DELETE FROM perimetro.alert_deliveries
    WHERE status <> 'pendente' AND created_at < now() - keep;
    GET DIAGNOSTICS entregas = ROW_COUNT;
    RETURN NEXT;
END
$$;
REVOKE ALL ON FUNCTION perimetro.apply_retention(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.apply_retention(integer) TO perimetro_app;

-- Rotação da KEK: corre como perimetro_owner (credencial de manutenção, só no db-init),
-- nunca como a aplicação: a aplicação continua sem poder alterar as chaves de dados.
-- A ferramenta re-embrulha a mesma DEK com a KEK nova; as provas não mudam.
CREATE POLICY owner_kek_lookup ON perimetro.tenant_keys FOR SELECT TO perimetro_owner
    USING (true);
CREATE POLICY owner_kek_rotate ON perimetro.tenant_keys FOR UPDATE TO perimetro_owner
    USING (true) WITH CHECK (true);
