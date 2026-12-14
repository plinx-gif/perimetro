-- 0003: IP de origem no registo de auditoria (especificação, STRIDE "Repudiation").
ALTER TABLE perimetro.audit_log ADD COLUMN source_ip inet;
