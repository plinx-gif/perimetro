-- 0014: re-testar um achado só (fase 5, passo 5.1, ADR 0038).
--
-- Um re-teste é um scan normal, limitado ao nome do achado, que fica ligado ao achado
-- por "retest_of". Passa pelas mesmas regras de qualquer scan (domínio verificado, plano
-- assinado, limite diário, um scan ativo por domínio). O resultado lê-se das diferenças
-- desse scan: corrigido, continua ou inconclusivo. Apagar o achado não apaga o scan.

ALTER TABLE perimetro.scan_jobs
    ADD COLUMN retest_of uuid,
    ADD CONSTRAINT scan_jobs_retest_fk FOREIGN KEY (org_id, retest_of)
        REFERENCES perimetro.findings (org_id, id) ON DELETE SET NULL (retest_of);
CREATE INDEX scan_jobs_retest ON perimetro.scan_jobs (org_id, retest_of, created_at DESC)
    WHERE retest_of IS NOT NULL;
