"""Exportação de achados: CSV e relatório PDF.

Os dois formatos são gerados em memória, sem rede e sem ficheiros: o CSV com o módulo
``csv`` da biblioteca padrão e o PDF com um escritor próprio que só produz texto (ver
ADR 0012). Nenhum dos dois interpreta HTML, CSS, URLs ou imagens vindos dos dados.
"""
