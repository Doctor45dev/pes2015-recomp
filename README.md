# PES 2015 — recompilação estática para Android (ARM64)

Porte do **`PES2015.exe`** (PC, 32-bit, DirectX 9) para ARM64 usando o
[`recomp-kit`](https://github.com/veritr1x/recomp-kit): o código x86 é traduzido
para C, compilado junto com um runtime que faz o papel do Windows, e o D3D9 é
traduzido para Vulkan. **Não é emulação** — não existe x86 em tempo de execução.

O celular não compila nada. Todo o pipeline roda no GitHub Actions e o aparelho
só baixa o APK.

---

## Situação atual

| Etapa | Estado |
|---|---|
| Análise do exe | ✅ feito (formato, imports, SEH, DX9) |
| Cobertura de imports pelo kit | ⚠️ **338 / 623 (54%)** |
| Workflow de build | ✅ este repo |
| Tradução completa | ⏳ primeira execução no CI |
| Boot / menus / partida | ⏳ depende das fases abaixo |

O que falta, em ordem de risco: **SEH (`_except_handler3`)**, **`MSVCP100`
iostream (99 imports)**, sobras de `MSVCR100` (51) e plumbing de
KERNEL32/USER32 (47). O resto (~100) é stub de rede/Steam/telemetria.
Detalhes em [`docs/pendencias.md`](docs/pendencias.md).

---

## Como rodar

### 1. O exe vai para um *release* privado (nunca para o repositório)

O `PES2015.exe` tem 39 MB e **não entra no git**. O CI o busca como asset de um
release do próprio repo:

```bash
gh release create input --title "input" --notes "binário de trabalho" --latest=false
gh release upload input /caminho/para/PES2015.exe
```

- repo **privado**: o asset fica só para você e para o token do Actions;
- o hash é conferido contra o `game.toml` antes de qualquer coisa
  (`sha256 = eecc44bf…57a6074`) — exe diferente falha na hora.

### 2. Disparar

Actions → **build-apk** → *Run workflow*. Ou:

```bash
gh workflow run build-apk.yml
gh run watch
```

### 3. Baixar

O APK sai como artifact `pes2015-recomp-arm64`
(`app-debug.apk`, ~100–400 MB conforme a tradução). Instale e teste.

---

## O que o workflow faz

| Passo | Onde | Tempo típico |
|---|---|---|
| Ghidra 12.1.3 headless → `analysis/decompiled/PES2015.exe/functions.tsv` + `.asm` | runner | 20–60 min |
| `translate.py` → C (`build/recomp/gen`) | runner | 10–40 min |
| CMake + NDK r27 arm64 → `libmain.so` + `librecomp_gen.a` | runner | 30–90 min |
| Gradle 9.7 → `app-debug.apk` | runner | 5–10 min |

Caches: Ghidra, listings (por SHA do exe) e Gradle. O passo mais caro —
compilar 78 mil funções — refaz a cada mudança de código; se virar gargalo, o
próximo passo é `ccache` (comentado no workflow).

---

## Estrutura

```
game.toml            metadados do jogo (hash, entry point, listings)
globals.toml         globais curados (vazio: o runtime lê tudo)
.github/workflows/   build-apk.yml
docs/pendencias.md   o que falta implementar, com números
original/            (git-ignored) onde o exe é baixado
analysis/            (git-ignored) listings do Ghidra
build/               (git-ignored) tradução + cmake + APK
```

---

## Aviso

Este repositório **não distribui código nem dados do jogo**. O `game.toml`
contém apenas metadados e um hash. Você precisa possuir uma cópia legal do
PES 2015, e o APK gerado é de uso pessoal — não publique nem distribua.

O kit (`recomp-kit`) e o runtime são de terceiros; respeite a licença deles.
