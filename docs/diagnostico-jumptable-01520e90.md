# Diagnóstico para agentes: falha da jump table em 01520e90

**Estado em 2026-12-01:** causa imediata identificada; correção experimental disponível, mas NÃO aplicada ao build, revisada integralmente ou validada no jogo. Não tratar este documento como prova de que um APK funciona.

## Objetivo e contexto

No repositório privado `Doctor45dev/pes2015-recomp`, o workflow `.github/workflows/build-apk.yml`, no commit `42637b0`, falhou na tradução com `table sites decoded nothing` no salto `01520e90`, da função `01520e40`, com base `0223c738`. Duas execuções chegaram a essa falha. Problemas anteriores de Android SDK e de exportação do Ghidra são distintos; não presumir que persistem.

O build usa o tradutor do projeto `veritr1x/recomp-kit`. A versão examinada localmente é o commit **`4a7da07447e59f02491484c17e4b35543f50f3dd`**. Confirme qual revisão o próximo build realmente usa: se buscar uma referência móvel, ela pode ter mudado. O commit `42637b0` retirou `-noanalysis` do Ghidra, mas NÃO foi provado que essa mudança causou a falha.

## Evidência do executável real

O executável de entrada, `input/PES2015.exe`, foi analisado dentro de um runner por `.github/workflows/diagnostico-tabela.yml`, criado no commit `3bc6802`. O diagnóstico é manual e não compila o APK, não envia artefatos e não publica o executável completo. Ele confere o hash e examina trechos restritos do PE. Consulte o hash completo e os bytes no log original, sem publicar tokens nem o executável:

- Execução: https://github.com/Doctor45dev/pes2015-recomp/actions/runs/46668927389
- Job e etapa “Baixar e analisar trechos”: https://github.com/Doctor45dev/pes2015-recomp/actions/runs/46668927389/job/142718478063
- O acesso ao log pode depender das permissões do repositório e da retenção do GitHub Actions.

A sequência relevante foi observada no binário:

```asm
01520e7e  mov edx, dword ptr [ebp+0xc]
01520e81  lea ecx, [edx-2]
01520e84  cmp ecx, 0xf
01520e87  ja  0x1520ff0
01520e8d  mov eax, dword ptr [ebp+0xc]
01520e90  jmp dword ptr [eax*4+0x223c738]
```

A comparação é **unsigned**: o caminho que alcança o `jmp`, usando a mesma palavra de 32 bits recarregada de `[ebp+0xc]`, restringe o índice original a **2..17**. O slot 0 contém `0x00000029` e o slot 1 contém `0x00000000`; não são destinos válidos, mas também não são alcançados por esse caminho. O diagnóstico encontrou destinos úteis nos slots 2–17; confira a saída original para valores e desassemblagem. O intervalo físico das 16 entradas utilizadas é `[0x0223c740, 0x0223c780)`. Após o slot 17 há dados adjacentes que não devem ser automaticamente absorvidos como tabela. A verificação de instruções plausíveis não substitui a validação de todos os destinos e do fluxo de controle.

## Causa imediata no tradutor examinado

Em `tools/recomp/translate.py`, `decode_jumptable()` tenta recuperar limites via `index_source()` e `index_range()`. O índice do salto é `EAX`, mas o limite foi aplicado a `ECX`, que recebeu uma transformação de `EDX`; ambos vêm da mesma posição da pilha. Ao percorrer instruções para trás, `index_source()` encontra a recarga de `EAX` e não liga essa recarga à comparação anterior com offset. O percurso sem limite tenta começar pelo slot 0, rejeita `0x29` e retorna zero entradas. Isso explica a falha observada sem supor que o binário esteja corrompido.

**Não é prova** de que a exportação do Ghidra esteja correta em todos os pontos, de que não haja outros erros de tradução ou de que o jogo executará corretamente depois desta etapa.

## Experimento preservado, NÃO aplicado

O arquivo `experimentos/jumptable-01520e90-experimental.patch` ao lado deste documento é um diff experimental contra o commit do kit acima. Ele altera somente `tools/recomp/translate.py` e `tools/recomp/tests/test_jumptables.py` no checkout do **recomp-kit**, não neste repositório. O patch tenta reconhecer, conservadoramente, duas leituras da mesma posição de 32 bits relativa a EBP quando a primeira participa de `LEA`/`CMP`/guarda, e retorna um intervalo com offset. O teste sintético reproduz slots iniciais `0x29` e zero e verifica 16 destinos dos índices 2..17.

No ambiente local de investigação:

- Antes da alteração, o teste sintético novo falhou com a tabela vazia; depois, passou.
- `python -m pytest -q tools/recomp/tests/test_jumptables.py`: **28 passaram**.
- `python -m pytest -q tools/recomp/tests/test_translate_driver.py -k 'table and not tableless'`: **6 passaram, 196 não selecionados**.
- `py_compile` e `git diff --check` passaram. A suíte mais ampla do driver não foi concluída: faltava a dependência `unicorn`.
- Estes testes usam dados sintéticos; NÃO são tradução ou teste de execução do `PES2015.exe`.

Para reproduzir, em clone isolado do `veritr1x/recomp-kit` na revisão acima, obtenha o arquivo `.patch` deste repositório, verifique `git apply --check /caminho/para/jumptable-01520e90-experimental.patch` e aplique **apenas no clone de teste**. Instale as dependências de teste do próprio kit, incluindo `pytest`, `capstone` e `pefile`, e execute os comandos acima. Não use um checkout com alterações não salvas. O caminho `/caminho/para/...` é um placeholder local, não um arquivo garantido.

## Revisão necessária antes de considerar uma correção

1. Revisar formalmente dominância e fluxo de controle: é preciso provar que todo caminho até o salto executa a carga, o `LEA`, o `CMP` e a guarda apropriados. Investigar desvios para o meio dessa sequência, branches e laços.
2. Validar que a posição EBP-relativa e o valor não podem mudar entre as leituras, inclusive por escritas implícitas/aliases, chamadas, mudanças do frame pointer e instruções pouco comuns. Testar casos negativos; a ausência de falha nos testes atuais **não** prova segurança geral.
3. Confirmar aritmética de 32 bits, wraparound, deslocamentos, limites, tipos de guarda e que cada entrada acessível seja um destino válido. Examinar também como `table_ranges` e o emissor tratam uma tabela com base lógica anterior ao primeiro slot usado.
4. Acrescentar testes negativos para desvios que contornam o produtor ou a guarda, alteração do slot, chamadas, mudanças de EBP e atualizações de registradores. Rodar a suíte relevante completa com todas as dependências.
5. Depois de revisão e autorização do responsável, validar a tradução real no CI, examinar os resultados e então realizar build e testes em runtime. Verificar outras falhas que possam surgir; não confundir tradução bem-sucedida com jogo funcional.

Não adotar `--allow-table-gaps`, ignorar a tabela nem suprimir o erro como correção: isso pode produzir código incorreto em runtime. Não alterar `build-apk`, disparar um build, remover o workflow de diagnóstico ou fazer merge do patch sem autorização. Não incluir credenciais, URLs autenticadas, segredos ou o executável completo em logs, issues ou arquivos. Este documento registra evidências e um ponto de partida, não uma solução aprovada.
