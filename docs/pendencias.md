# Pendências — PES 2015 no recomp-kit

Levantamento feito sobre o `PES2015.exe` real (sha `eecc44bf…57a6074`):
**623 imports, 24 DLLs**. O kit já responde **338 (54%)**.

## O que falta, por bloco

### 1. SEH — o único risco arquitetural

O exe importa `_except_handler3`, `_CxxThrowException`, `__CxxLongjmpUnwind`,
`_setjmp3`, `longjmp`. O kit tem `runtime/msvc_eh.cpp`, mas documentado como
*"VC8 x86 C++ checkpoints"* — `_except_handler3` é o mesmo mecanismo, então é
validação, não invenção.

**Sem isso o jogo não fica estável.** Atacar antes de qualquer coisa visual.

### 2. MSVCP100 — 99 imports (iostream/locale)

Não há `iostream` no kit (só `basic_string` e exceções, layout VC8 compatível
com VC10). PES usa `std::ifstream`, `ostringstream`, `setw`, `setprecision`.

Cobertura mínima que resolve praticamente tudo:

- `basic_ostream` / `basic_istream` com `operator<<`/`>>` para int/float/bool/char*
- `basic_filebuf` (`?_Fiopen@std@@`, `open`, `close`, `underflow`, `overflow`)
- `locale` "C" e `ctype<char>` (nunca conversão real)
- `ios_base` (flags, `setw`, `setprecision`, `_Ios_base_dtor`)
- `streambuf` puro (`setp`, `setg`, `pptr`, `sputc`, `sputn`, `xsgetn`, `xsputn`)
- `endl`/`flush`/`_Osfx`
- `numeric_limits<>::min/max` (trivial, só retornar constantes)

### 3. MSVCR100 — 51 imports

Trivial (≈40): `fopen_s`, `freopen_s`, `sscanf_s`, `_vsnprintf_l`,
`_vsprintf_l`, `_getcwd`, `localeconv`, `strcoll`, `strerror`, `system`,
`tmpfile`, `tmpnam`, `_popen`/`_pclose`, `_byteswap_*`, `__argc`/`__argv`,
`_acmdln`, `_fmode`/`_commode`, `_HUGE`, `_configthreadlocale`,
`_create_locale`/`_free_locale`, `mbstowcs_s`/`wcstombs_s`, `memcpy_s`,
`_lock_file`/`_unlock_file`, `fgetpos`/`fsetpos`, `_crt_debugger_hook`,
`__setusermatherr`, `_ismbblead`, `_purecall`, `terminate`, `bad_cast`.

Crítico (3): `_invoke_watson`, `__CxxLongjmpUnwind`, `_except_handler3` → bloco 1.

### 4. Plumbing Win32 — 47 imports

| DLL | Falta | Observação |
|---|---|---|
| KERNEL32 | 30 | `InterlockedCompareExchange/ExchangeAdd`, SRW locks (5), `InitializeCriticalSectionAndSpinCount`, `CreatePipe`/`PeekNamedPipe`, `GetFileSizeEx`/`SetFilePointerEx`, `FormatMessageA`, `MoveFileExW`, `GetDiskFreeSpaceExW`, `Encode/DecodePointer`, `SignalObjectAndWait`, `GetLogicalProcessorInformation` |
| USER32 | 17 | variantes W (`CreateWindowExW`, `RegisterClassExW`, `DefWindowProcW`, `PeekMessageW`, `DispatchMessageW`), `EnumDisplaySettingsW`, `SetWindowsHookExW`, `RegisterRawInputDevices`, `GetMonitorInfoW` |

Nada aqui é pesquisa — é espelhar contrato, como o kit já faz em 110 funções
do KERNEL32.

### 5. Stub puro — ≈100 imports, esforço baixo

| Grupo | Falta | Ação |
|---|---|---|
| `steam_api` + `sdkencryptedappticket` | 19 | `SteamAPI_Init` = sucesso; resto no-op |
| `WS2_32` + `WSOCK32` | 18 | "sem rede" (`WSAStartup` ok, sockets falham) |
| `WINHTTP` | 14 | idem |
| `IPHLPAPI` + `Wlanapi` | 14 | idem |
| `ADVAPI32` crypto | 4 | `CryptGenRandom` = rand() |
| `SHELL32` / `OLEAUT32` / `PSAPI` / `IMM32` | 8 | no-op |
| `d3d9` `D3DPERF_*` | 4 | no-op |
| `d3dx9_43` `D3DXSaveTextureToFileA` | 1 | stub (screenshot) |
| `DSOUND` ordinais 3/11/12 | 3 | redirecionar ao objeto que o kit já tem |
| `XINPUT1_3` ordinais 2/4 | 2 | já implementados por nome; só mapear ordinal |

## Já coberto pelo kit (não fazer de novo)

D3D9 (`dx/d3d9.cpp`, 4 mil linhas, gera GLSL/SPIR-V) · DirectInput · DirectSound
· WinMM · ole32 · GDI32 · CRC/DES · threads/sincronização básica · heap ·
`basic_string` · exceções C++ · interpretador de reserva · descoberta iterativa
· controles na tela · backend Vulkan.

## Ordem de ataque sugerida

1. Rodar o build no CI (este repo) → ver o que o tradutor recusa de fato.
2. SEH: teste dirigido com `_except_handler3` antes de qualquer render.
3. MSVCP100 iostream mínimo → ler config e chegar aos menus.
4. KERNEL32/USER32 restantes (mecânico, em paralelo).
5. Stubs em bloco (rede/Steam) para o jogo parar de falhar no boot.
6. D3D9: primeiro frame, depois loop de jogo.
