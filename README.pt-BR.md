<div align="center">

# ATLAS

**A**ttack-surface **T**opology, **L**edger & **A**nalysis **S**ystem

Mapeador de superfície de ataque não-ofensivo, escrito em Go — reconhecimento como artefato de engenharia, não como pipeline de shell.

[![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Dependências](https://img.shields.io/badge/depend%C3%AAncias-só%20stdlib-success)](go.mod)
[![Licença](https://img.shields.io/badge/licença-Apache--2.0-blue)](LICENSE)

[English](README.md) · **Português**

</div>

---

> [!WARNING]
> **Uso autorizado apenas.** O ATLAS faz descoberta não-intrusiva — não envia payload de exploração e não tem caminho de código capaz disso. Ainda assim, mapeie somente ativos que você possui ou tem autorização escrita e explícita para avaliar.

## O que é

O ATLAS mapeia a superfície externa alcançável de um domínio — subdomínios, origens escondidas atrás de CDN, hosts vivos, rotas, endpoints recuperados de bundles JavaScript — e transforma isso num **modelo deduplicado e com nível de confiança**, em vez de uma lista solta de strings.

Encadear ferramentas de recon num script bash é fácil. O que vale é o que vem depois da descoberta:

- **Deduplicação canônica.** `/api/users/123` e `/api/users/456` são uma superfície só, não dois achados.
- **Correlação.** Um IP de origem só vira *confirmado* quando dois sinais independentes concordam.
- **Confiança separada de severidade.** Se o ativo é real é medição. Se ele importa é julgamento. Os dois nunca viram um número só.

## Começando

```bash
go build -o atlas ./cmd/atlas
./atlas example.com
```

```
uso: atlas <domínio-alvo> [--scope d1,d2] [--timeout 30s]

  --scope    domínios/CIDRs permitidos, separados por vírgula (padrão: o alvo)
  --timeout  timeout HTTP por requisição (padrão 30s)
```

O resultado cai em `sessions/<alvo>_<timestamp>/`:

| Arquivo | Conteúdo |
|---|---|
| `surface.json` | todos os fatos, com tipo, confiança, fonte e nº de observações |
| `report.html` | relatório legível, autocontido |

**Sem dependência externa.** O `go.mod` não tem bloco `require` — é tudo biblioteca padrão do Go. Compila em qualquer lugar onde o Go compile.

## O pipeline

Dez módulos determinísticos, cada um apenas acrescentando fatos tipados a um store compartilhado:

```
DESCOBRIR → RESOLVER → FINGERPRINT → CRAWL → EXTRAIR → CORRELACIONAR → CLASSIFICAR → RELATAR
```

| Módulo | Etapa | O que faz |
|---|---|---|
| `ct-logs` | discover | Busca em Certificate Transparency (crt.sh) |
| `dns-brute` | discover | Força bruta de DNS com detecção de wildcard |
| `cdn-detect` | fingerprint | Identifica a CDN/WAF na frente do alvo |
| `origin-unmask` | resolve | Pivota em direção à origem atrás da CDN |
| `http-probe` | resolve | Vivacidade, status, identidade da resposta |
| `crawler` | crawl | Inventário de rotas, formulários e parâmetros |
| `js-endpoints` | extract | Endpoints em bundles, incluindo reconstrução por source map (`.map`) |
| `correlate` | correlate | Só promove a `Confirmed` com corroboração independente |
| `classify` | classify | Agrupa endpoints e escreve o resumo (LLM consultiva, opcional) |
| `report` | report | Gera `surface.json` e `report.html` |

## Compromissos de projeto

**1. Escopo é invariante imposta, não convenção.** O cliente HTTP compartilhado recusa qualquer requisição cujo host esteja fora do escopo — *inclusive redirecionamentos*. Um alvo que te joga num terceiro via 302 não consegue arrastar a varredura pra fora dos limites.

**2. A LLM aconselha, nunca executa.** O `classify` envia fatos e recebe JSON estruturado de volta. Uma camada Go tipada decide o que fazer com aquilo. O modelo nunca recebe um terminal, uma requisição ou uma decisão.

**3. Confiança não é severidade.** Todo fato carrega `Confirmed`, `Firm` ou `Tentative` — o quanto se tem certeza de que é real, medido. Interesse e risco são julgamentos separados. O CVSS v4.0 tirou a confiança do relatório da equação base exatamente por isso.

**4. Identidade canônica antes do armazenamento.** Segmentos de caminho orientados a dado colapsam na entrada (`/api/users/«id»`), e fatos que valem para todos os endpoints são marcados `SYSTEMIC` e colapsados a partir de um limiar, em vez de emitir N cópias da mesma observação.

**5. Não-ofensivo é imposto em código.** Não existe módulo de payload que possa ser habilitado por acidente.

Fundamentação completa em [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Classificação por LLM (opcional)

O módulo `classify` usa um modelo hospedado na Groq. É opcional — sem chave, o pipeline roda e os outros nove módulos produzem sua saída normalmente.

```bash
export GROQ_API_KEY=...        # ou GROQ_API_KEYS para um pool separado por vírgula
export GROQ_MODEL=...          # opcional, sobrescreve o padrão
```

As chaves também são lidas de `~/.pentest_keys`. **Nenhuma chave é armazenada neste repositório.**

## Ainda não implementado

Dito de forma direta, pra que a tabela acima não seja lida como mais do que é:

- Casamento de fingerprint TLS (JA3/JA4 via uTLS) — o cliente HTTP é o `net/http` do Go, cujo ClientHello uma WAF consegue reconhecer e bloquear
- Diff de estado entre execuções — hoje cada execução é um retrato pontual
- Wayback / DNS passivo como fontes de descoberta
- Pivô por hash de favicon

## Testes

```bash
go test ./...
```

## Licença

Apache-2.0 — ver [LICENSE](LICENSE).
