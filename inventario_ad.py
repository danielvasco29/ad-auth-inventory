#!/usr/bin/env python3
"""
Inventário de autenticação insegura no Active Directory a partir do Graylog.

Responde, com os eventos que o SIEM já coleta, às duas perguntas que travam qualquer
projeto de endurecimento do AD:

  NTLM  Quem ainda autentica por NTLM, em qual versão (v1 ou v2) e de qual origem?
        Eventos 4624 com AuthenticationPackageName = NTLM.
  LDAP  Quem faz bind LDAP sem assinatura ou em texto claro, e de qual cliente?
        Evento 2889 do Directory Service (exige o log de diagnóstico "LDAP Interface Events" = 2).

Gera ntlm_inventario.csv, ldap_inventario.csv e relatorio.md.

Somente leitura: a busca pela API de Views não grava nada no Graylog.

Uso:
  python3 inventario_ad.py --url https://graylog.exemplo.local:9000 --days 7
  python3 inventario_ad.py --demo samples/demo.json          # sem Graylog, com dados fictícios
"""

from __future__ import annotations

import argparse
import csv
import getpass
import json
import os
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# Nomes de campo no Graylog (padrão do Winlogbeat). Ajuste se o seu pipeline usar outros.
F_EVENT_ID = "winlogbeat_winlog_event_id"
F_AUTH_PKG = "winlogbeat_winlog_event_data_AuthenticationPackageName"
F_NTLM_VER = "winlogbeat_winlog_event_data_LmPackageName"  # "NTLM V1" / "NTLM V2" / "-"
F_TARGET_USR = "winlogbeat_winlog_event_data_TargetUserName"
F_WORKSTATION = "winlogbeat_winlog_event_data_WorkstationName"
F_IPADDR = "winlogbeat_winlog_event_data_IpAddress"

# Campos do evento 2889 criados pela regra de pipeline em graylog/pipeline-2889.rule
F_LDAP_ACCT = "ldap_bind_account"
F_LDAP_IP = "ldap_client_ip"
F_LDAP_TYPE = "ldap_bind_type"

NTLM_FIELDS = [F_TARGET_USR, F_NTLM_VER, F_WORKSTATION, F_IPADDR]
LDAP_FIELDS = [F_LDAP_ACCT, F_LDAP_IP, F_LDAP_TYPE]
NTLM_QUERY = f"{F_EVENT_ID}:4624 AND {F_AUTH_PKG}:NTLM"
LDAP_QUERY = f"{F_EVENT_ID}:2889"

LDAP_TYPE_DESC = {"0": "SASL sem assinatura", "1": "Simple bind em texto claro"}

QID, STID = "q1", "st1"


# --------------------------------------------------------------------------- fontes de dados

def build_pivot_body(query: str, fields: list[str], days: int, limit: int, stream: str | None) -> dict:
    """Corpo da busca (API de Views do Graylog) com uma agregação por todos os campos pedidos."""
    q = {
        "id": QID,
        "query": {"type": "elasticsearch", "query_string": query},
        "timerange": {"type": "relative", "range": days * 86400},
        "search_types": [{
            "id": STID,
            "type": "pivot",
            "rollup": False,
            "row_groups": [{"type": "values", "field": f, "limit": limit} for f in fields],
            "column_groups": [],
            "series": [{"id": "count", "type": "count"}],
            "sort": [],
        }],
    }
    if stream:
        q["filter"] = {"type": "or", "filters": [{"type": "stream", "id": stream}]}
    return {"queries": [q]}


def parse_pivot_response(data: dict, fields: list[str]) -> list[dict]:
    """Converte a resposta da API em linhas {campo: valor, ..., 'count': n}, ignorando subtotais."""
    try:
        rows = data["results"][QID]["search_types"][STID]["rows"]
    except (KeyError, TypeError):
        return []
    out = []
    for row in rows:
        key = row.get("key", [])
        if len(key) != len(fields):
            continue
        count = next((v.get("value", 0) for v in row.get("values", [])
                      if v.get("key") == ["count"] or v.get("rollup")), 0)
        rec = dict(zip(fields, key))
        rec["count"] = int(count or 0)
        out.append(rec)
    return out


class GraylogSource:
    def __init__(self, url: str, token: str, days: int, limit: int, stream: str | None, verify: bool):
        import requests  # importado aqui para o modo demo não exigir a biblioteca

        self.base = url.rstrip("/")
        self.days, self.limit, self.stream = days, limit, stream
        self.s = requests.Session()
        self.s.auth = (token, "token")  # autenticação por token: usuário = token, senha = "token"
        self.s.verify = verify
        self.s.headers.update({"X-Requested-By": "ad-auth-inventory", "Accept": "application/json"})

    def pivot(self, name: str, query: str, fields: list[str]) -> list[dict]:
        body = build_pivot_body(query, fields, self.days, self.limit, self.stream)
        r = self.s.post(f"{self.base}/api/views/search", json=body, timeout=60)
        r.raise_for_status()
        r = self.s.post(f"{self.base}/api/views/search/{r.json()['id']}/execute", json={}, timeout=300)
        r.raise_for_status()
        return parse_pivot_response(r.json(), fields)


class DemoSource:
    """Lê linhas já agregadas de um JSON ({"ntlm": [...], "ldap": [...]}) para rodar sem Graylog."""

    def __init__(self, path: str):
        self.data = json.loads(Path(path).read_text(encoding="utf-8"))

    def pivot(self, name: str, query: str, fields: list[str]) -> list[dict]:
        return [dict(r) for r in self.data.get(name, [])]


# --------------------------------------------------------------------------- análise

@dataclass
class Inventario:
    days: int
    ntlm: list[dict] = field(default_factory=list)
    ldap: list[dict] = field(default_factory=list)

    def ntlm_por_versao(self) -> dict[str, tuple[int, int]]:
        eventos, contas = defaultdict(int), defaultdict(set)
        for r in self.ntlm:
            v = r.get(F_NTLM_VER) or "(vazio)"
            eventos[v] += r["count"]
            contas[v].add(r.get(F_TARGET_USR))
        return {v: (eventos[v], len(contas[v])) for v in sorted(eventos, key=eventos.get, reverse=True)}

    def ldap_por_tipo(self) -> dict[str, int]:
        tot = defaultdict(int)
        for r in self.ldap:
            tot[str(r.get(F_LDAP_TYPE))] += r["count"]
        return dict(tot)

    def ntlm_linhas(self) -> list[list]:
        return sorted(([r.get(f) for f in NTLM_FIELDS] + [r["count"]] for r in self.ntlm),
                      key=lambda x: x[-1], reverse=True)

    def ldap_linhas(self) -> list[list]:
        return sorted(([r.get(F_LDAP_ACCT), r.get(F_LDAP_IP), str(r.get(F_LDAP_TYPE)),
                        LDAP_TYPE_DESC.get(str(r.get(F_LDAP_TYPE)), "?"), r["count"]] for r in self.ldap),
                      key=lambda x: x[-1], reverse=True)

    def relatorio_md(self, top: int = 20) -> str:
        ln = [f"# Inventário de autenticação do AD (últimos {self.days} dias)", "", "## NTLM", ""]
        por_versao = self.ntlm_por_versao()
        ln.append(f"- Total de autenticações NTLM: **{sum(e for e, _ in por_versao.values())}**")
        for v, (e, c) in por_versao.items():
            ln.append(f"- {v}: {e} eventos, {c} contas distintas")
        if "NTLM V1" in por_versao:
            ln.append("- **Atenção:** há uso de NTLMv1. Trate essas origens antes de restringir o NTLM no domínio.")
        rows = self.ntlm_linhas()[:top]
        if rows:
            ln += ["", f"### Top {top} (conta, versão, origem)", "",
                   "| Conta | Versão | Workstation | IP | Eventos |", "| --- | --- | --- | --- | --- |"]
            ln += [f"| {c} | {v} | {w} | {ip} | {n} |" for c, v, w, ip, n in rows]
        tipos = self.ldap_por_tipo()
        ln += ["", "## LDAP (bind inseguro, evento 2889)", "",
               f"- Total de binds inseguros: **{sum(tipos.values())}**",
               f"- Tipo 1 (simple bind em texto claro): {tipos.get('1', 0)} eventos",
               f"- Tipo 0 (SASL sem assinatura): {tipos.get('0', 0)} eventos",
               (f"- Contas distintas: {len({r.get(F_LDAP_ACCT) for r in self.ldap})} | "
                f"Clientes distintos: {len({r.get(F_LDAP_IP) for r in self.ldap})}")]
        rows = self.ldap_linhas()[:top]
        if rows:
            ln += ["", f"### Top {top} (conta, cliente, tipo)", "",
                   "| Conta | Cliente | Tipo | Descrição | Eventos |", "| --- | --- | --- | --- | --- |"]
            ln += [f"| {c} | {ip} | {t} | {d} | {n} |" for c, ip, t, d, n in rows]
        return "\n".join(ln) + "\n"


def escrever_csv(caminho: Path, cabecalho: list[str], linhas: list[list]) -> None:
    with open(caminho, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(cabecalho)
        w.writerows(linhas)


# --------------------------------------------------------------------------- CLI

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Inventário de NTLM e LDAP inseguro via API do Graylog")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--url", help="URL base do Graylog, ex.: https://graylog.exemplo.local:9000")
    src.add_argument("--demo", metavar="JSON", help="Roda com dados fictícios, sem Graylog")
    p.add_argument("--token", default=os.environ.get("GRAYLOG_TOKEN"),
                   help="Token da API (ou variável GRAYLOG_TOKEN). Se omitido, é pedido com entrada oculta.")
    p.add_argument("--days", type=int, default=7, help="Janela em dias (padrão 7)")
    p.add_argument("--stream", help="ID de stream para restringir a busca")
    p.add_argument("--limit", type=int, default=2000, help="Máximo de valores por campo (padrão 2000)")
    p.add_argument("--outdir", default=".", help="Pasta de saída")
    p.add_argument("--insecure", action="store_true", help="Não validar o certificado TLS (só em laboratório)")
    return p.parse_args(argv)


def main(argv=None) -> int:
    a = parse_args(argv)
    if a.demo:
        fonte = DemoSource(a.demo)
    else:
        token = a.token or getpass.getpass("Token da API do Graylog (não aparece na tela): ").strip()
        if not token:
            sys.exit("Token não informado.")
        fonte = GraylogSource(a.url, token, a.days, a.limit, a.stream, verify=not a.insecure)

    inv = Inventario(days=a.days,
                     ntlm=fonte.pivot("ntlm", NTLM_QUERY, NTLM_FIELDS),
                     ldap=fonte.pivot("ldap", LDAP_QUERY, LDAP_FIELDS))

    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)
    escrever_csv(out / "ntlm_inventario.csv", ["Conta", "Versao_NTLM", "Workstation", "IP", "Eventos"], inv.ntlm_linhas())
    escrever_csv(out / "ldap_inventario.csv", ["Conta", "Cliente", "Tipo_bind", "Descricao", "Eventos"], inv.ldap_linhas())
    (out / "relatorio.md").write_text(inv.relatorio_md(), encoding="utf-8")

    print(f"NTLM: {len(inv.ntlm)} combinações -> {out / 'ntlm_inventario.csv'}")
    print(f"LDAP: {len(inv.ldap)} combinações -> {out / 'ldap_inventario.csv'}")
    print(f"Relatório: {out / 'relatorio.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
