import json
from pathlib import Path

import inventario_ad as inv

ROOT = Path(__file__).resolve().parents[1]


def test_parse_pivot_ignora_subtotais():
    fields = ["a", "b"]
    data = {"results": {"q1": {"search_types": {"st1": {"rows": [
        {"key": ["x"], "values": [{"key": ["count"], "value": 10}]},           # subtotal
        {"key": ["x", "y"], "values": [{"key": ["count"], "value": 7}]},
        {"key": ["x", "z"], "values": [{"key": ["count"], "value": 3}]},
    ]}}}}}
    rows = inv.parse_pivot_response(data, fields)
    assert rows == [{"a": "x", "b": "y", "count": 7}, {"a": "x", "b": "z", "count": 3}]


def test_parse_pivot_resposta_vazia():
    assert inv.parse_pivot_response({}, ["a"]) == []


def test_body_com_stream():
    body = inv.build_pivot_body("q", ["a", "b"], days=2, limit=50, stream="abc")
    q = body["queries"][0]
    assert q["timerange"]["range"] == 172800
    assert [g["field"] for g in q["search_types"][0]["row_groups"]] == ["a", "b"]
    assert q["filter"]["filters"][0]["id"] == "abc"


def test_demo_gera_saidas(tmp_path):
    rc = inv.main(["--demo", str(ROOT / "samples" / "demo.json"), "--outdir", str(tmp_path)])
    assert rc == 0
    rel = (tmp_path / "relatorio.md").read_text(encoding="utf-8")
    assert "NTLMv1" in rel
    assert "Simple bind em texto claro" in rel
    linhas = (tmp_path / "ntlm_inventario.csv").read_text(encoding="utf-8-sig").splitlines()
    assert linhas[1].startswith("svc-impressao;")   # maior volume primeiro


def test_totais_por_versao():
    dados = json.loads((ROOT / "samples" / "demo.json").read_text(encoding="utf-8"))
    i = inv.Inventario(days=7, ntlm=dados["ntlm"], ldap=dados["ldap"])
    pv = i.ntlm_por_versao()
    assert pv["NTLM V1"] == (9310 + 145, 2)
    assert i.ldap_por_tipo() == {"1": 5760, "0": 2247}
