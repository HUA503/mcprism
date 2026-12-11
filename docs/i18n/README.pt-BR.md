<div align="center">

<p><a href="../../README.md">English</a> · <a href="../../README.zh-CN.md">简体中文</a> · <a href="README.ja-JP.md">日本語</a> · <a href="README.ko-KR.md">한국어</a> · <a href="README.fr-FR.md">Français</a> · <a href="README.de-DE.md">Deutsch</a> · <a href="README.es-ES.md">Español</a> · <a href="README.ru-RU.md">Русский</a> · <a href="README.ar-SA.md">العربية</a> · Português (Brasil) · <a href="https://hua503.github.io/mcprism/pt-br/">Site em português</a> · <a href="https://hua503.github.io/mcprism/sample-report.html">Ver um relatório de exemplo (em inglês)</a></p>

<img src="../../assets/logo.svg" width="128" height="128" alt="Logo do mcprism">

# mcprism

**Revise os riscos de um servidor MCP antes de conectá-lo à sua IA.**

O mcprism verifica configurações, código-fonte e metadados de ferramentas de servidores MCP. Assim, você pode entender o que um servidor pode fazer antes de permitir que um agente de IA o utilize.

Ele é um binário Go gratuito e de código aberto. As análises locais de configuração e código funcionam offline, sem chave de API ou dependências de execução. A inspeção ao vivo é opcional.

O relatório apresenta os riscos encontrados em cada servidor, uma pontuação e uma classificação de A a F.

[![CI](https://github.com/HUA503/mcprism/actions/workflows/ci.yml/badge.svg)](https://github.com/HUA503/mcprism/actions/workflows/ci.yml)
[![CodeQL](https://github.com/HUA503/mcprism/actions/workflows/codeql.yml/badge.svg)](https://github.com/HUA503/mcprism/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://img.shields.io/badge/OpenSSF-Scorecard-success)](https://scorecard.dev/viewer/?uri=github.com/HUA503/mcprism)
[![Versão](https://img.shields.io/github/v/release/HUA503/mcprism)](https://github.com/HUA503/mcprism/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/HUA503/mcprism.svg)](https://pkg.go.dev/github.com/HUA503/mcprism)
[![Licença](https://img.shields.io/github/license/HUA503/mcprism)](../../LICENSE)

</div>

<p align="center">
  <img src="../../assets/demo.gif" alt="mcprism analisando servidores MCP em um terminal" width="78%">
</p>

## Experimente em dois comandos

```sh
curl -fsSL https://raw.githubusercontent.com/HUA503/mcprism/main/install.sh | sh
mcprism demo
```

No Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/HUA503/mcprism/main/install.ps1 | iex
mcprism demo
```

A demonstração usa exemplos incluídos no binário. Ela funciona offline, não lê as configurações dos seus clientes de IA e não inicia servidores MCP.

## O que o mcprism verifica

- **Configurações MCP:** comandos de inicialização, versões de pacotes, credenciais, transporte e destinos de rede. `mcprism scan` procura configurações de clientes compatíveis, como Claude, Codex, Pi, ZCode, Cursor, VS Code, Gemini CLI, OpenCode, OpenClaw e outros. Também procura configurações MCP nos plugins instalados do GitHub Copilot CLI, incluindo `mcp.json` e arquivos de configuração legados.
- **Código-fonte:** quando o código está disponível localmente, `mcprism vet ./servidor` analisa handlers (funções que atendem às chamadas das ferramentas) em JavaScript/TypeScript, Python, Go, Rust, Java, Kotlin, Swift, C#, Ruby e PHP. Ruby cobre classes `MCP::Tool` com métodos `call` convencionais e atribuições locais simples; PHP reconhece métodos `#[McpTool]` do SDK oficial. As regras procuram, entre outros riscos, entradas controladas por ferramentas que chegam a comandos, requisições de rede ou caminhos de arquivos. A profundidade da análise varia por linguagem.
- **Dockerfile e Containerfile:** sinaliza valores com aparência de segredo em `ARG` e `ENV`, imagens-base sem digest fixo e execução explícita como root no estágio final. Valores de credenciais são ocultados nos resultados.
- **Metadados de ferramentas:** a inspeção ao vivo, quando solicitada, lista ferramentas, recursos e prompts, procura instruções suspeitas e mostra informações sobre interfaces MCP App, permissões de navegador e origens de rede. Ela não chama as ferramentas.
- **Mudanças de capacidades:** `mcprism inventory save` registra as definições revisadas; `mcprism inventory verify` aponta quando ferramentas, recursos ou prompts mudam. Adicione `--format json` para obter estado, contagem e lista de mudanças, além de avisos de cobertura, em automações. A saída do comando continua sendo `0` quando não há mudanças e `1` quando há divergências. Esses comandos conectam-se ao servidor para enumerar capacidades, então use um runner de CI sem segredos.
- **Políticas e relatórios:** defina limites com os perfis `default`, `strict` e `ci`, use uma baseline para focar em novos problemas e gere relatórios table, JSON, Markdown, HTML, SARIF, JUnit XML, CycloneDX SBOM ou CSV.

## Análises estáticas e ao vivo

Por padrão, `scan` lê os arquivos de configuração e o código localmente. Ele não inicia servidores, chama ferramentas nem abre conexões de rede.

`--dynamic` inicia um servidor local ou conecta-se a um endpoint para enumerar as capacidades MCP. Use essa opção somente depois de revisar o destino e, de preferência, em um ambiente isolado. `--read-content` é outra opção explícita: solicita uma quantidade limitada de texto de resources e prompts para verificar instruções suspeitas, sem chamar ferramentas nem renderizar HTML.

O mcprism usa regras determinísticas e análise estática leve. Ele não faz análise semântica de prompt injection nem análise de fluxo de dados de todo o programa; alguns padrões indiretos podem passar despercebidos e alguns resultados precisam de revisão humana. Uma análise aprovada não é garantia de segurança.

## Instalação

O instalador oficial oferece versões para Windows, macOS e Linux e verifica o SHA-256 do arquivo baixado. Para outras opções:

```sh
# Homebrew (macOS / Linux)
brew tap HUA503/mcprism https://github.com/HUA503/mcprism
brew install HUA503/mcprism/mcprism

# Go
go install github.com/HUA503/mcprism/cmd/mcprism@latest
```

Também há pacotes para WinGet, Scoop e Nix. Veja todas as opções na [página de releases](https://github.com/HUA503/mcprism/releases) ou no [guia completo de instalação em inglês](../../README.md#install).

Desde a versão [v0.43.84](https://github.com/HUA503/mcprism/releases/tag/v0.43.84), cada arquivo de release inclui um SBOM CycloneDX (`*.cyclonedx.json`) com os módulos Go detectados. O hash SHA-256 do SBOM consta em `checksums.txt`, coberto pela atestação de proveniência da release.

## Comandos do dia a dia

```sh
# Analisar configurações MCP descobertas no computador
mcprism scan

# Ver quais arquivos e clientes foram encontrados
mcprism doctor

# Analisar um arquivo ou uma pasta específica
mcprism scan ./configuracoes

# Revisar um comando sem adicioná-lo a uma configuração
mcprism vet -- npx -y algum-servidor-mcp

# Analisar código local sem executá-lo
mcprism vet ./caminho/do/servidor

# Pesquisar no MCP Registry oficial e analisar uma entrada
mcprism registry search filesystem
mcprism registry scan io.github.user/server-name
```

Para analisar um servidor ao vivo, adicione `--dynamic` a `scan` ou use `mcprism vet --probe`. Esses modos podem executar o destino; use um ambiente isolado.

## Uso no CI

O [GitHub Action](https://github.com/HUA503/mcprism#cicd) pode falhar o workflow quando a configuração exceder o limite de gravidade escolhido e gerar anotações, resumo e SARIF:

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: HUA503/mcprism@v0.43.85
    with:
      target: mcp.json
      fail-on: high
```

Para ver as opções de upload de SARIF e os exemplos completos para GitHub Actions, GitLab CI e outras plataformas, consulte o [guia de CI em inglês](../../README.md#cicd).

## Ajuda e participação

- [Site do mcprism em português](https://hua503.github.io/mcprism/pt-br/)
- [Documentação completa em inglês](../../README.md)
- [Cenários de ataque e medidas de defesa](../MCP-ATTACK-SURFACE.md)
- [Escopo e limitações da análise de código](../SAST.md)
- [Discussões e dúvidas](https://github.com/HUA503/mcprism/discussions)
- [Reportar um bug](https://github.com/HUA503/mcprism/issues/new/choose)
- [Reportar vulnerabilidade de segurança](../../SECURITY.md)

O mcprism é distribuído sob a licença [MIT](../../LICENSE).
