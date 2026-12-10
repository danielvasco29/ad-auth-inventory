# ad-auth-inventory

Inventário de **NTLM** e de **bind LDAP inseguro** no Active Directory a partir dos eventos que o Graylog já coleta. É o primeiro passo de qualquer projeto de endurecimento do AD: saber quem vai quebrar antes de desligar o protocolo antigo.

> *Inventory of NTLM usage and insecure LDAP binds in Active Directory, built from events already in Graylog. Read-only, no agents, no extra licenses.*

![CI](https://github.com/danielvasco29/ad-auth-inventory/actions/workflows/ci.yml/badge.svg)

## O problema

Restringir NTLM, exigir assinatura LDAP e channel binding são recomendações antigas da Microsoft e de qualquer avaliação de segurança. Na prática, ficam paradas por um motivo só: ninguém sabe quais sistemas, impressoras e contas de serviço ainda dependem do protocolo inseguro. Desligar sem esse inventário derruba produção.

Ferramentas comerciais resolvem isso com agentes e licença. Este script resolve com os eventos que o SIEM já recebe dos controladores de domínio.

## O que ele responde

| Pergunta | Fonte |
|---|---|
| Quem ainda autentica por NTLM, em qual versão e de qual máquina ou IP? | Evento 4624 com `AuthenticationPackageName = NTLM` |
| Existe NTLMv1? De onde? | Campo `LmPackageName` do 4624 |
| Quem faz bind LDAP em texto claro ou sem assinatura, e de qual cliente? | Evento 2889 do Directory Service |

Saídas: `ntlm_inventario.csv`, `ldap_inventario.csv` e `relatorio.md`, ordenados por volume. Os primeiros da lista são onde a correção rende mais.

## Experimente sem Graylog

```bash
git clone https://github.com/danielvasco29/ad-auth-inventory
cd ad-auth-inventory
python3 inventario_ad.py --demo samples/demo.json --outdir saida
cat saida/relatorio.md
```

Os dados de [samples/demo.json](samples/demo.json) são fictícios, com IPs de documentação (RFC 5737).

## Uso real

```bash
pip install -r requirements.txt
python3 inventario_ad.py --url https://graylog.exemplo.local:9000 --days 7 --outdir saida
# o token da API é pedido com entrada oculta (ou use a variável GRAYLOG_TOKEN)
```

| Parâmetro | Padrão | Função |
|---|---|---|
| `--days` | 7 | Janela de análise |
| `--stream` | todas | Restringe a busca a uma stream (ex.: a dos DCs) |
| `--limit` | 2000 | Máximo de valores por campo na agregação |
| `--insecure` | desligado | Ignora o certificado TLS. Use só em laboratório |

**Somente leitura.** O script cria e executa uma busca pela API de Views. A agregação roda no OpenSearch, então só os totais trafegam, não os eventos.

### Pré-requisitos

1. **Winlogbeat nos DCs** enviando o log Security (4624) e o log Directory Service (2889) ao Graylog. Os nomes de campo esperados estão no topo do script; ajuste se o seu pipeline usar outros.
2. **Evento 2889 habilitado.** Ele só é gerado com o diagnóstico de interface LDAP ligado. Isso aumenta o volume de eventos, então ligue durante a janela do inventário:

   ```powershell
   # Em cada DC (altera o registro; reverter com valor 0)
   Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' -Name '16 LDAP Interface Events' -Value 2 -Type DWord
   ```

3. **Regra de pipeline** [graylog/pipeline-2889.rule](graylog/pipeline-2889.rule), que extrai conta, IP do cliente e tipo de bind do 2889.
4. Token de API de um usuário com leitura nas streams dos DCs.

## Como usar o resultado

1. **NTLMv1 primeiro.** É o risco mais alto (o hash pode ser quebrado offline) e quase sempre vem de poucos equipamentos antigos: scanners, multifuncionais, appliances.
2. **Contas de serviço com maior volume.** Em geral são configurações que podem trocar para Kerberos (SPN correto, nome em vez de IP no caminho).
3. **LDAP tipo 1** (texto claro): migrar o cliente para LDAPS ou StartTLS antes de exigir assinatura no domínio.
4. Rodar de novo depois de cada correção e acompanhar a queda até zerar. Só então aplicar as GPOs de restrição, começando por auditoria.

## Testes

```bash
pip install pytest ruff
ruff check . && pytest -q
```

## Origem

Generalizado de um inventário usado como base para um programa de redução de NTLM e LDAP inseguro em ambiente de produção. Ao longo desse trabalho, o inventário apontou um servidor de impressão como maior origem de NTLM, corrigido com alteração em lote das GPOs de impressora. Nomes, IPs e campos específicos foram trocados por exemplos.

## Licença

MIT
