"""Limites partilhados pela API e pelo orquestrador."""

from __future__ import annotations

import uuid

MAX_SCANS_PER_DAY = 20  # por organização, em 24 h deslizantes (manuais e agendados)

# Contar-e-inserir só respeita o limite se os pedidos da mesma organização forem
# serializados: a API e o agendador tomam este bloqueio (fica até ao fim da transação)
# antes de contar os scans das últimas 24 h.
SCAN_QUOTA_LOCK = "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))"


def scan_quota_key(org_id: uuid.UUID) -> str:
    return f"scans:{org_id}"
