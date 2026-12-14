"""Núcleo de segurança: validação de alvos, autorização, planos assinados e sanitização.

Este pacote não faz I/O de rede por si: as funções que dependem de DNS recebem o
resolver por injeção, para que a lógica de decisão seja testável e determinística.
"""
