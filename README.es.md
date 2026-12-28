[English](README.md) | [简体中文](README.zh-CN.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Español](README.es.md)

<p align="center">
  <img src="docs/screenshots/app-icon.png" alt="Open Clean Up" width="96" />
</p>

# open-clean-up

[![CI](https://github.com/qjx12388/open-clean-up/actions/workflows/ci.yml/badge.svg)](https://github.com/qjx12388/open-clean-up/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v0.1.0-blue.svg)](https://github.com/qjx12388/open-clean-up/releases/tag/v0.1.0)
[![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%26%20Intel-000000.svg?logo=apple)](https://github.com/qjx12388/open-clean-up)
[![Rust](https://img.shields.io/badge/rust-2024%20edition-orange.svg?logo=rust)](https://www.rust-lang.org)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-green.svg)](https://github.com/qjx12388/open-clean-up)

Una herramienta de limpieza de disco para macOS de alto rendimiento y centrada en la seguridad, escrita en Rust con **aplicación de escritorio nativa (`Open Clean Up.app`)**, CLI y TUI interactiva. Construida directamente sobre llamadas nativas de Darwin APFS (`getattrlistbulk`, `AT_REALDEV`, `F_GETPATH`, `O_RESOLVE_BENEATH`, `AT_NODELETEBUSY`, `RENAME_EXCL`), `open-clean-up` escanea millones de entradas por segundo garantizando que nunca eliminará accidentalmente archivos críticos del sistema macOS, el interior de aplicaciones firmadas, marcadores de iCloud ni datos personales.

> **Segura por defecto:** Todos los comandos con efectos de modificación se ejecutan como una **vista previa de solo lectura (dry-run)** a menos que se pase `--apply` explícitamente (y toda acción destructiva en la app de escritorio y la TUI muestra un modal de confirmación enfocado en **Cancelar**). Las eliminaciones mueven los elementos a la **Papelera de macOS** (recuperables mediante nuestro diario de auditoría de solo adición y `open-clean-up restore` con `RENAME_EXCL`) salvo que se solicite explícitamente el borrado permanente.

---

## Capturas de pantalla

### Aplicación de escritorio (`Open Clean Up.app` — Rust puro + GPUI)

| Smart Care | Limpieza e inspector |
| :---: | :---: |
| ![GUI Smart Care](docs/screenshots/gui-smart-care-es.png) | ![GUI Cleanup](docs/screenshots/gui-cleanup.png) |

| Mapa espacial — Burbujas (Space Lens) | Archivos extra — Grandes y antiguos |
| :---: | :---: |
| ![GUI Space Lens](docs/screenshots/gui-space-lens.png) | ![GUI My Clutter](docs/screenshots/gui-my-clutter.png) |

### CLI y TUI interactiva (`open-clean-up`)

| TUI interactiva — Smart Cleanup | TUI interactiva — Space Lens |
| :---: | :---: |
| ![TUI Smart Cleanup](docs/screenshots/tui-smart-cleanup.png) | ![TUI Space Lens](docs/screenshots/tui-space-lens.png) |

| Modal de confirmación (enfoque en Cancelar) | CLI — `doctor` y `scan` |
| :---: | :---: |
| ![TUI Confirm Modal](docs/screenshots/tui-confirm-modal.png) | ![CLI Doctor & Scan](docs/screenshots/cli-doctor-scan.png) |

---

## Características

- **Aplicación de escritorio nativa para macOS (`Open Clean Up.app`):**
  - Interfaz **GPUI** en Rust puro (`#![forbid(unsafe_code)]`, sin Electron ni WebView) con icono personalizado `AppIcon.icns`.
  - **7 módulos inspirados en CleanMyMac** con atajos de teclado: `Smart Care` (`⌘1`), `Limpieza` (`⌘2`), `Rendimiento` (`⌘3`, inspección/activación segura de `LaunchAgents` de usuario y mantenimiento), `Aplicaciones` (`⌘4`), `Archivos extra` (`⌘5`, archivos grandes/antiguos ordenables y duplicados `BLAKE3` en 4 etapas), `Mapa espacial` (`⌘6`, universo interactivo de burbujas luminosas proporcionales) y `Restaurar` (`⌘7`).
  - Barra de menús nativa de macOS (`Open Clean Up`, `Archivo`, `Editar`, `Ver`, `Ventana`, `Ayuda`), atajos estándar (`⌘R` actualizar, `⌘M` minimizar, `⌃⌘F` pantalla completa, `Esc` cancelar), zoom con doble clic en la barra de título y reapertura desde el Dock.
  - **Interfaz en 5 idiomas en vivo** (`English`, `简体中文`, `日本語`, `한국어`, `Español`) desde el selector lateral o el menú y guardada en `config.toml`.
- **Limpieza inteligente y 45 reglas declarativas** en 4 categorías (`SystemUserJunk`, `Developer`, `Browsers`, `Trash`) y 4 niveles de impacto (`Safe`, `Moderate`, `Risky`, `Manual`):
  - **Basura del sistema y usuario (10 reglas):** Cachés de apps de terceros (`~/Library/Caches/*`, omitiendo apps de Apple y en ejecución), registros, informes de fallos, adjuntos cacheados de Apple Mail (`Mail Downloads`), archivos obsoletos (`>24h`) en `$TMPDIR` y `/private/tmp` propiedad del usuario, validación de `.plist` corruptos, `LaunchAgents` huérfanos y cachés/logs del sistema con privilegios opcionales.
  - **Limpieza para desarrolladores (27 reglas, incluidas 15 cachés atómicas `WholeDir`):** Xcode (`DerivedData`, `DeviceSupport`, `Archives`, `CoreSimulator/Caches`), Homebrew, Cargo (`registry/cache`, `registry/src`, `git/checkouts` — nunca toca `~/.cargo/bin` ni credenciales), `npm`, `yarn`, `pnpm`, `bun`, `pip`, `uv`, SwiftPM, CocoaPods, Go (`go-build` y `go/pkg/mod` de solo lectura), Gradle, Maven y cachés de IDEs de JetBrains. Docker Desktop, OrbStack, Colima, dispositivos de CoreSimulator, Ollama y HuggingFace son estrictamente `Manual` (solo informan tamaño y comando CLI seguro, nunca `rm -rf`).
  - **Navegadores — solo caché (6 reglas):** Cachés de disco, código, GPU y ServiceWorker de Safari, Chrome, Arc, Edge, Brave y Firefox; se omiten automáticamente si el navegador está abierto.
  - **Papeleras (2 reglas):** `~/.Trash` y `.Trashes/<uid>` en volúmenes externos locales escribibles montados.
- **Desinstalador de aplicaciones y detector de restos huérfanos:**
  - Analizador Mach-O `LC_CODE_SIGNATURE` en Rust puro (`CS_CodeDirectory` `identOffset` + `teamOffset`) sin lanzar subprocesos.
  - Conteo de referencias de `<TeamID>.*` en `Group Containers` entre todas las apps instaladas para conservar contenedores compartidos cuando quedan otras apps del mismo desarrollador.
  - Indexa asistentes anidados (`Contents/Library`, `LoginItems`, `Helpers`, `XPCServices`, `PlugIns`, `Frameworks`, `jbr`, complementos JCEF de JetBrains) con conteo de referencias para evitar falsos positivos y proteger componentes compartidos.
  - Soporta `--reset` (restablece cachés/preferencias manteniendo el `.app`) y ejecuta `launchctl bootout` **solo** al aplicar eliminaciones autorizadas con `--apply`.
- **Analizador de disco Space Lens (`analyze`):** Árbol de directorios `DirNode` en arena ordenado por bytes físicos APFS (`alloc_bytes`) con deduplicación de enlaces duros, burbujas en GUI y navegación interactiva en TUI, envío a Papelera y apertura en Finder (`o`).
- **Archivos grandes y antiguos Top-K (`large`):** Min-heap acotado (`O(K * threads)` de RAM) para filtrar por tamaño físico y antigüedad sin mantener millones de rutas en memoria.
- **Buscador de duplicados en 4 etapas (`dupes`):** Agrupación por tamaño → `blake3` parcial de 4 KiB inicio+fin con `F_NOCACHE` → `blake3` completo de 128 KiB con `F_NOCACHE` → cálculo consciente de clones APFS. Garantiza conservar `>= 1` copia y bloquea pares de enlaces duros al mismo inodo (`I11`).
- **Diario de auditoría y restauración segura con `RENAME_EXCL` (`restore`):** Registro JSONL de solo adición (`~/Library/Application Support/open-clean-up/audit/<tx-id>.jsonl`) y restauración atómica sin sobrescritura mediante `renameatx_np(..., RENAME_EXCL)`.
- **Instantáneas APFS y mantenimiento opcional (`snapshots`, `maintenance`, `doctor`):** Listar/reducir instantáneas locales de Time Machine (`tmutil`), vaciar caché DNS (`dscacheutil` + `mDNSResponder`), reiniciar caché de Vista Rápida (`qlmanage`) y diagnóstico SIP/FDA/APFS sin diálogos TCC.
- **TUI interactiva `ratatui` de 5 pestañas y CLI `--json`:** Hilos en segundo plano con streaming de `ScanProgress` y cancelación instantánea (`Esc`/`c`), modal de confirmación enfocado en Cancelar, restauración RAII del terminal incluso ante pánicos y salida `--json` limpia en todos los subcomandos.

---

## Mitos de macOS excluidos explícitamente

`open-clean-up` excluye deliberadamente trucos heredados que dañan o ralentizan macOS moderno:

- **Sin eliminación de idiomas `.lproj`** — modificar archivos dentro de `.app` rompe `_CodeSignature/CodeResources`, la notarización y AMFI/Gatekeeper en Apple Silicon.
- **Sin recorte de binarios universales con `lipo`** — invalida firmas de código y provoca errores `SIGKILL (Code Signature Invalid)` o "La app está dañada".
- **Sin "liberar RAM" / `purge`** — macOS recupera la caché de memoria dinámicamente; forzar `purge` vacía cachés útiles y empeora el rendimiento.
- **Sin scripts heredados `periodic` (diario/semanal/mensual)** — obsoletos y eliminados por Apple en macOS Sequoia 15+ (reemplazados por `launchd`).
- **Sin tocar cookies, contraseñas (`Login Data`), historial, marcadores, extensiones ni IndexedDB de navegadores** — solo cachés regenerables.

---

## Arquitectura de seguridad

- **Aislamiento estricto de `unsafe`:** `#![forbid(unsafe_code)]` en la raíz de `ocu-safety`, `ocu-core`, `ocu-cli` y `ocu-gui`. Todas las llamadas de sistema Darwin y FFI de Foundation están aisladas en el crate `ocu-sys`.
- **Tokens de capacidad infalsificables (`DeletionPermit`):** Los motores de borrado solo aceptan `DeletionPermit<'a>` (todos sus campos son privados), emitidos exclusivamente por `SafetyGate::authorize()` tras verificar las 12 invariantes. Ningún `PathBuf` sin validar puede llegar al borrado.

### 12 invariantes de seguridad (`I1`–`I12`)

| ID | Invariante | Mecanismo de cumplimiento |
|---|---|---|
| **I1** | Nunca materializar archivos en la nube (iCloud/FileProvider) | `setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, PROCESS, OFF)` al inicio de `main()` |
| **I2** | Nunca modificar el Volumen de Sistema Sellado (SSV) ni montajes no locales/solo lectura | `fstatat(AT_REALDEV)` separa SSV del volumen Data; `fstatfs` exige FS local, escribible y no virtual |
| **I3** | Cero cruces de puntos de montaje | `entry.real_dev == root.real_dev && entry.st_dev == root.st_dev` y poda de `DIR_MNTSTATUS_*` |
| **I4** | `HardDenylist` inmutable e ineludible | Canonicalización del kernel `F_GETPATH` + Unicode NFC y plegado de mayúsculas (`ß`/`STRAẞE`) + fijación por `(real_dev, ino)` |
| **I5** | Ámbito estricto basado en listas blancas | Compatibilidad obligatoria `(AllowlistScope, DeleteScope)`; `RelativeNoDotDot` impide `..` por construcción |
| **I6** | Cero seguimiento de enlaces simbólicos e inmunidad TOCTOU | `O_NOFOLLOW_ANY` / `O_RESOLVE_BENEATH`, re-verificación `(real_dev, ino, gen_count, kind)` antes de borrar y `unlinkat` con `AT_SYMLINK_NOFOLLOW_ANY \| AT_RESOLVE_BENEATH` |
| **I7** | Raíces de sincronización en la nube y stubs intactos | Rechazo estricto de `SF_DATALESS` (`0x40000000`) y poda de `EF_IS_SYNC_ROOT` (`0x4`) + `CloudStorage`/`Mobile Documents` |
| **I8** | Banderas BSD protegidas intactas | Rechazo estricto de `SF_RESTRICTED`, `SF_NOUNLINK`, `SF_FIRMLINK`, `SF_IMMUTABLE`, `UF_IMMUTABLE`, `UF_DATAVAULT` |
| **I9** | Integridad intacta de paquetes firmados | Bloqueo de cualquier ruta dentro de `.app`, `.framework`, `.appex`, `.xpc`, `.kext`, `.dext`, `.plugin`; desinstalación completa solo en la raíz exacta de `.app` de terceros |
| **I10** | Omisión de apps en ejecución y archivos abiertos | Coincidencia por `libproc` + plist binario; `AT_NODELETEBUSY` del kernel y respaldo fail-closed vía `libproc` |
| **I11** | Protección contra trampas de enlaces duros y duplicados | Deduplicación de tamaño por `(real_dev, ino)`; guarda `AT_UNIQUE` (`nlink == 1`); prohibición de borrar duplicados del mismo inodo |
| **I12** | Sin degradación de Papelera y restauración sin sobrescritura | Los fallos de `NSFileManager::trashItemAtURL` **nunca** recurren a `unlink`; `--dry-run` ejecuta cero syscalls mutables; `restore` usa `RENAME_EXCL` |

### Pruebas adversarias en APFS y workspace (`T1`–`T11`)

Las **94 pruebas del workspace** pasan sin advertencias, incluyendo **27 pruebas de GUI** (estado, limpieza de estado ocupado en idiomas distintos del inglés, modales traducidos, estructura/marcas de menús y workers aislados) y 11 pruebas adversarias en APFS (`T1`–`T11`).

---

## Rendimiento

Verificado en Apple Silicon (macOS 27.3.1, 8 P-cores, APFS) con Criterion y ejecuciones reales de solo lectura:

| Carga de trabajo | Resultado | Notas |
|---|---|---|
| Benchmark APFS sintético de 20,420 entradas (`apfs_bench`) | **7.40–9.48 ms** | **2.15M–2.76M entradas/s** (**4.1×–5.3×** más rápido que `std::fs`) |
| `open-clean-up orphans --json` | **0.28 s** | **26.6×** más rápido que la base inicial de `7.44 s` |
| `open-clean-up analyze ~/Library/Caches --json` | **0.54 s** | 179k entradas (~342k entradas/s) |
| `open-clean-up scan --tier safe --json` | **2.93 s** | 454k archivos (97.7% tiempo de kernel XNU) |
| `open-clean-up scan --tier all --json` | **4.76 s** | 883k archivos, 357 candidatos (97.7% tiempo de kernel XNU) |
| Hash parcial `blake3` 8 KiB vs completo 1 MiB | **4.39 µs vs 546.98 µs** | Prefiltro parcial **125×** más rápido |

---

## Instalación

### 1. Aplicación de escritorio para macOS (`Open Clean Up.app` — GitHub Release `v0.1.0`)

Descarga el archivo para tu arquitectura desde la [Release `v0.1.0`](https://github.com/qjx12388/open-clean-up/releases/tag/v0.1.0):

- **Apple Silicon (`arm64`):** `Open-Clean-Up-0.1.0-aarch64-apple-darwin.app.zip`
- **Intel (`x86_64`):** `Open-Clean-Up-0.1.0-x86_64-apple-darwin.app.zip`
- **Universal (`arm64` + `x86_64`):** `Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip`
- **Sumas de verificación:** `SHA256SUMS.txt`

```bash
# Ejemplo: aplicación de escritorio Universal con verificación SHA-256
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

ditto -x -k Open-Clean-Up-0.1.0-universal-apple-darwin.app.zip /Applications
open -a "/Applications/Open Clean Up.app"
```

> **Nota:** Los paquetes `.app` publicados tienen firma ad-hoc (no están notarizados por Apple). Si Gatekeeper muestra un aviso al abrirlos por primera vez, haz clic derecho → **Abrir**, o ejecuta `xattr -dr com.apple.quarantine "/Applications/Open Clean Up.app"`.

### 2. CLI y TUI para macOS (`open-clean-up` — GitHub Release `v0.1.0`)

- **Apple Silicon (`arm64`):** `open-clean-up-0.1.0-aarch64-apple-darwin.tar.gz`
- **Intel (`x86_64`):** `open-clean-up-0.1.0-x86_64-apple-darwin.tar.gz`
- **Universal (`arm64` + `x86_64`):** `open-clean-up-0.1.0-universal-apple-darwin.tar.gz`
- **Sumas de verificación:** `SHA256SUMS.txt`

```bash
# Ejemplo: binario CLI Universal con verificación SHA-256
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/open-clean-up-0.1.0-universal-apple-darwin.tar.gz
curl -fsSLO https://github.com/qjx12388/open-clean-up/releases/download/v0.1.0/SHA256SUMS.txt
shasum -a 256 --ignore-missing -c SHA256SUMS.txt

tar -xzf open-clean-up-0.1.0-universal-apple-darwin.tar.gz
install -m 755 open-clean-up /usr/local/bin/open-clean-up
open-clean-up --version
```

### 3. Instalar CLI con Cargo (`git`)

```bash
cargo install --git https://github.com/qjx12388/open-clean-up.git ocu-cli
```

### 4. Compilar desde el código fuente

Requiere macOS, Xcode Command Line Tools y Rust edición 2024 (`rustc >= 1.99`):

```bash
git clone https://github.com/qjx12388/open-clean-up.git
cd open-clean-up

# Compilar CLI y TUI
cargo build --release
./target/release/open-clean-up doctor

# Compilar, empaquetar y firmar ad-hoc la app de escritorio
./scripts/package-app.sh /Applications
codesign --force --deep --sign - "/Applications/Open Clean Up.app"
open -a "/Applications/Open Clean Up.app"
```

---

## Ejemplos de uso

```bash
# Iniciar la TUI interactiva ratatui de 5 pestañas (en una TTY)
open-clean-up

# Diagnóstico de solo lectura de host, SIP/FDA, capacidades del kernel y APFS
open-clean-up doctor
open-clean-up doctor --json

# Vista previa de escaneo de solo lectura
open-clean-up scan --tier safe
open-clean-up scan --tier all --category dev --include-manual --json

# Limpiar basura de nivel Safe (dry-run por defecto; --apply mueve a la Papelera)
open-clean-up clean --tier safe
open-clean-up clean --tier safe --apply
open-clean-up clean --tier moderate --category dev --rule homebrew-cache --apply --yes

# Previsualizar o desinstalar una app y sus restos no compartidos (--reset solo limpia cachés/preferencias)
open-clean-up uninstall "ExampleApp"
open-clean-up uninstall "com.example.app" --reset --apply
open-clean-up uninstall "/Applications/ExampleApp.app" --apply

# Buscar (y opcionalmente eliminar) restos huérfanos en Library (nivel Risky, dry-run por defecto)
open-clean-up orphans
open-clean-up orphans --apply

# Analizador de espacio Space Lens
open-clean-up analyze ~/Library/Caches
open-clean-up analyze ~/Library/Caches --json

# Top-K de archivos grandes y antiguos
open-clean-up large ~/Downloads --min-size 100M --older-than 90d --limit 50

# Buscador de duplicados idénticos en 4 etapas (solo lectura; siempre conserva >= 1 copia)
open-clean-up dupes ~/Downloads --min-size 1M

# Listar transacciones de auditoría y restaurar con seguridad vía RENAME_EXCL
open-clean-up restore --list
open-clean-up restore <tx-id> --dry-run
open-clean-up restore <tx-id>

# Instantáneas locales APFS de Time Machine
open-clean-up snapshots list
open-clean-up snapshots thin --bytes 10G --urgency 2
open-clean-up snapshots thin --bytes 10G --urgency 2 --apply

# Mantenimiento moderno opcional de macOS (vista previa salvo con --apply)
open-clean-up maintenance
open-clean-up maintenance flush-dns --apply
open-clean-up maintenance reset-quicklook --apply
```

### Configuración (`~/.config/open-clean-up/config.toml`)

`protect_paths` es estrictamente **de solo adición (append-only)**: añade protecciones adicionales sobre la `HardDenylist` inmutable integrada y nunca puede debilitar las protecciones del sistema o del usuario.

```toml
# Opcional: idioma de la interfaz de escritorio ("en", "zh-CN", "ja", "ko", "es")
language = "es"

# Rutas adicionales que open-clean-up nunca debe escanear ni eliminar (solo adición)
protect_paths = [
  "~/Library/Caches/com.example.important-cache",
  "/Users/demo/Projects/archive",
]

# IDs de reglas declarativas a omitir permanentemente
exclude_rules = [
  "maven-repo",
  "xcode-archives",
]

# Valores por defecto para `open-clean-up large`
default_min_large_mb = 100
default_old_days = 90

# Opcional: cambiar el directorio del diario de auditoría y restauración
# audit_dir = "~/Library/Application Support/open-clean-up/audit"
```

---

## Arquitectura

| Crate | Política `unsafe` | Responsabilidad |
|---|---|---|
| `ocu-sys` | Solo FFI Darwin aislado (`#![deny(unsafe_op_in_unsafe_fn)]`) | `getattrlistbulk`, `getattrlistat`, `openat`/`unlinkat` (`O_RESOLVE_BENEATH`, `AT_REALDEV`, `AT_NODELETEBUSY`, `AT_UNIQUE`), `F_GETPATH`, `setiopolicy_np`, `libproc`, `NSFileManager::trashItemAtURL`, `renameatx_np(RENAME_EXCL)`, instantáneas APFS |
| `ocu-safety` | `#![forbid(unsafe_code)]` | `HardDenylist` inmutable, canonicalización NFC+casefold, `VerifiedRootDir`, guardas de paquetes firmados y procesos activos, `DeletionPermit<'a>` infalsificable, `SafetyGate`, pruebas adversarias `T1`–`T11` |
| `ocu-core` | `#![forbid(unsafe_code)]` | Escáner APFS paralelo, 45 reglas declarativas (`WholeDir` + `ChildrenOf`), indexador Mach-O de apps/asistentes y detector de huérfanos, analizador Space-Lens en arena, heap Top-K, buscador de duplicados `blake3` en 4 etapas, ejecutor, auditoría/restauración JSONL, `doctor`, capacidad APFS e inspector seguro de `LaunchAgents`, preferencia de idioma en `AppConfig` |
| `ocu-cli` | `#![forbid(unsafe_code)]` | CLI `clap`, salida `--json` global, analizadores de tamaño/duración, TUI `ratatui` de 5 pestañas con modal enfocado en Cancelar y `TerminalGuard` RAII |
| `ocu-gui` | `#![forbid(unsafe_code)]` | App de escritorio macOS en Rust puro con GPUI (`Open Clean Up.app`), 7 módulos, Smart Care, burbujas Space Lens, barra de menús nativa, controles de ventana, icono personalizado e i18n en 5 idiomas |

---

## Licencia

Licencia dual bajo cualquiera de las siguientes, a tu elección:

- **MIT License**
- **Apache License, Version 2.0**
