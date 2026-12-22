-- 0020: expiração do registo dos domínios por RDAP (fase 6, passo 6.4, ADR 0047).
--
-- O serviço intel consulta o RDAP de cada domínio verificado (pela mesma lista de
-- hibp_domains(), só ids e nomes) e mantém um achado de domínio. Quando o domínio é
-- renovado, fecha o achado; se voltar a aproximar-se da data, reabre-o.

ALTER TABLE perimetro.findings DROP CONSTRAINT findings_source_tool_check;
ALTER TABLE perimetro.findings ADD CONSTRAINT findings_source_tool_check
    CHECK (source_tool IN ('nmap', 'httpx', 'nuclei', 'dns', 'jsscan', 'hibp', 'rdap'));

-- O intel continua sem UPDATE (status) em findings: nunca mexe em decisões humanas
-- (risco aceite, falso positivo). Só esta função, e só nos achados de expiração da
-- organização corrente, passa de aberto/reaberto a corrigido ou de corrigido a reaberto.
CREATE FUNCTION perimetro.set_domain_expiry_status(p_dedup text, p_resolved boolean)
    RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE perimetro.findings
    SET status = CASE WHEN p_resolved THEN 'corrigido' ELSE 'reaberto' END
    WHERE org_id = perimetro.current_org()
      AND rule = 'dominio-a-expirar' AND source_tool = 'rdap' AND dedup_key = p_dedup
      AND ((p_resolved AND status IN ('aberto', 'reaberto'))
           OR (NOT p_resolved AND status = 'corrigido'));
$$;
REVOKE ALL ON FUNCTION perimetro.set_domain_expiry_status(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.set_domain_expiry_status(text, boolean) TO perimetro_intel;
