# README.md — Extended Static Security Analysis Report for `nls_933w.dll` and Kernel Driver `extracted_res_101.bin`

> **Methodological & Security Notice:** This report documents the static analysis and reverse-engineering findings for `nls_933w.dll` and its extracted embedded kernel component (`extracted_res_101.bin`) within an isolated workspace at `/storage/emulated/0/blockcanary/`. It details all mechanisms evidenced in the binaries and unpacked outputs while maintaining a strict boundary between confirmed technical findings and claims not supported by static evidence.

---

## Table of Contents

1. [Sample Artifacts & SHA-256 Hashes](#1-sample-artifacts--sha-256-hashes)
2. [Architectural Overview of `nls_933w.dll`](#2-architectural-overview-of-nls_933wdll)
3. [String Decryption, Blobs, and Checksum Routines](#3-string-decryption-blobs-and-checksum-routines)
4. [Resource `101` Extraction & Kernel Driver Loading (`NtLoadDriver`)](#4-resource-101-extraction--kernel-driver-loading-ntloaddriver)
5. [Device Handle & `DeviceIoControl` Protocol (`IOCTL` Codes)](#5-device-handle--deviceiocontrol-protocol-ioctl-codes)
6. [Storage/Bus String Paths, Buffers, and In-Memory Structures](#6-storagebus-string-paths-buffers-and-in-memory-structures)
7. [Kernel Driver Capabilities (`extracted_res_101.bin` in Ring 0)](#7-kernel-driver-capabilities-extracted_res_101bin-in-ring-0)
8. [Confirmed Findings vs. Unverified Claims](#8-confirmed-findings-vs-unverified-claims)
9. [Investigation Workflow & Executed Checks](#9-investigation-workflow--executed-checks)

---

## 1. Sample Artifacts & SHA-256 Hashes

All inspected samples and unpacked/deobfuscated artifacts in `/storage/emulated/0/blockcanary/` were verified via `sha256sum`:

| File / Path | SHA-256 Hash | Technical Role & Notes |
| :--- | :--- | :--- |
| `nls_933w.dll` | `83d14ce2dcfc852791d20cd78066ba5a2b39eb503e12e33f2ef0b1a46c68de73` | User-mode controller/loader (`PE32` `x86`, MSVC ~`2010-06-15`) responsible for string decoding, resource extraction, driver loading, and IOCTL dispatch. |
| `extracted_res_101.bin` | `07fc80ecaa8f12f0d57fbf9627d5505b8f969a84fc3907c31dd68f5022edf643` | Ring 0 `WDM` `x86` kernel driver (`~19KB`), extracted from resource `101` inside `.rsrc` of `nls_933w.dll`. |
| `./nls_933w_unpacked/res_101_driver.bin` | `07fc80ecaa8f12f0d57fbf9627d5505b8f969a84fc3907c31dd68f5022edf643` | Exact hash match to `extracted_res_101.bin`. |
| `nls_933w_reconstructed.cpp` | `b5794be24a121588dae2726241adf68b4886da98d171a5fc3be87b90256b5651` | Reconstructed/documented C++ representation derived from reversing `nls_933w.dll`. |
| `./nls_933w_unpacked/nls_933w_reconstructed.cpp` | `b5794be24a121588dae2726241adf68b4886da98d171a5fc3be87b90256b5651` | Exact hash match to `nls_933w_reconstructed.cpp`. |
| `nls_933w_decoded_strings.txt` | `e171d77a3714a2e5ef3566ed3ac1190264b81673172b7fd505e97821d36bfd2f` | Decoded/extracted strings from `nls_933w.dll`. |
| `nls_933w_clean_strings.txt` | `2f2d5724e3d2149493b04241f73c19b9a66c28a3f262b610cc6ca8a60119a848` | Filtered/cleaned strings from `nls_933w.dll`. |
| `./nls_933w_unpacked/decoded_blobs.txt` | `137af34ce43b95120ae665d68cf7c69634945035c6783c44d29f9e5148b48afd` | Decoded blobs containing storage/bus strings, service/device strings, and IOCTL values. |

---

## 2. Architectural Overview of `nls_933w.dll`

The analyzed sample operates as a two-tier `User-Mode` (`Ring 3`) + `Kernel-Mode` (`Ring 0`) component set:

1. **Runtime Resolution & Standard Imports:**
   `nls_933w.dll` links against `KERNEL32.dll`, `ADVAPI32.dll`, `SETUPAPI.dll`, `SHLWAPI.dll`, and `MSVCRT.dll`, while dynamically resolving `NtDll.dll` routines (such as `NtLoadDriver` and `NtUnloadDriver`) rather than relying solely on static import table entries.
2. **Object & Virtual Method Layout:**
   Disassembly shows C++-style object instances (`this` passed in `ecx`/`esi`/`ebp`) with structured field offsets (such as `[esi + 0x18]`, `[esi + 0x1c]`, `[esi + 0x24]`, `[esi + 0x2c]`, `[esi + 0x34]`, `[esi + 0x38]`, `[esi + 0x3c]`, and `[esi + 0x40]`), virtual method dispatch (`vtable` calls at `[eax + 4]`, `[eax + 0xc]`, `[eax + 0x2c]`, `[eax + 0x38]`), and Structured Exception Handling (`SEH`).

---

## 3. String Decryption, Blobs, and Checksum Routines

* **Rolling XOR String Decryption (`fcn.100058a0` & `fcn.10005850`):**
  Decrypts encoded strings/buffers in memory using a reverse rolling-XOR scheme that updates the key per byte with constant `0x47` prior to passing target names/paths to APIs such as `CreateFileA`.
* **Checksum Calculation (`fcn.100019d0`):**
  Computes a 16-bit two's-complement checksum over data structures/packets (stored at `[esi + 0xc]` in the `fcn.10018c50` path).
* **Notable Strings in `decoded_blobs.txt` & Decoded Outputs:**
  * **Driver / Device / Path Strings:** `WIN32M`, `Multi-User Win32 Driver`, `\\.\Global\WIN32M`, `\??\`, `.sys`.
  * **Storage & Drive Identifiers:** `WDC WD`, `SAMSUNG`, `Maxtor STM`, `ST`, `Maxtor`.
  * **Bus & Device Class Identifiers:** `SCSIAdapter`, `hdc`, `CC_`, `DEV_`, `VEN_`, `PCI\`.
  * **IOCTL Range:** `0x870021c0`–`0x870021d0` (alongside `0x870021cc` and `0x870021d4` observed directly in disassembly).

---

## 4. Resource `101` Extraction & Kernel Driver Loading (`NtLoadDriver`)

1. **PE Resource Inspection (`iR`):**
   Section `.rsrc` contains a single resource entry: `name: 101`, `type: UNKNOWN (88)`, `size: 19K`, `vaddr: 0x10030070`.
2. **Dropping to Disk (`fcn.1000104b`):**
   Extracts resource `101` and writes the driver binary to disk via `CreateFileA` and `WriteFile` (`extracted_res_101.bin` / `res_101_driver.bin`).
3. **Privilege & Service/Driver Load Flow:**
   Enables `SeLoadDriverPrivilege` and invokes `NtLoadDriver` to load the driver into `Ring 0` (and `NtUnloadDriver` to unload). Because `NtLoadDriver` is resolved dynamically rather than statically imported, querying `axt sym.imp.ntdll.dll_NtLoadDriver` in `radare2` returns `ERROR: Invalid argument`.

---

## 5. Device Handle & `DeviceIoControl` Protocol (`IOCTL` Codes)

Analysis of `CreateFileA` (`0x1002a04c`) and `DeviceIoControl` (`0x1002a02c`) cross-references in `nls_933w.dll` identified the exact control wrappers:

### Handle Acquisition & Teardown
* **`fcn.1000a140` (`CreateFileA` wrapper, 112 instructions):**
  Copies encrypted bytes from `0x1002f350` onto the stack, decrypts them via `fcn.100058a0` -> `fcn.10005850`, and calls `CreateFileA` with `dwDesiredAccess = 0xc0000000` (`GENERIC_READ | GENERIC_WRITE`), `dwShareMode = 3` (`FILE_SHARE_READ | FILE_SHARE_WRITE`), and `dwCreationDisposition = 3` (`OPEN_EXISTING`). Returns `1` if the handle is not `INVALID_HANDLE_VALUE` (`0xffffffff`).
* **`fcn.1000a1b0`:** Closes the device handle via `CloseHandle`.

### `DeviceIoControl` Dispatch Wrappers

| Function | IOCTL Code | Behavior, Buffer Sizes & Validation Checks |
| :--- | :--- | :--- |
| **`fcn.1000a260`** | `0x870021c0` | Checks `esi` against a threshold loaded from `[0x1002a461]` (`cmp esi, ax; jae 0x1000a27b`). Opens a handle via `fcn.1000a140` if `arg_18h` is null, sends `0x870021c0`, verifies `DeviceIoControl` succeeds and `lpBytesReturned > esi`, and closes the handle if locally opened. |
| **`fcn.1000a4d0`** | `0x870021cc` | Opens a handle via `fcn.1000a140`, sends `0x870021cc` with output buffer size `0x324` (`804` bytes), and closes the handle via `fcn.1000a1b0`. |
| **`fcn.1000a1d0`** | `0x870021d0` | Rejects `arg_14h >= 0x46` (`70`). If `fcn.1000a140` fails, writes `0x200` (`512`) to `[ecx + 0xc]` and returns `0`. Otherwise sends `0x870021d0` and closes the handle via `fcn.1000a1b0`. |
| **`fcn.1000a2f0`** | `0x870021d4` | Opens a handle via `fcn.1000a140`, sends `0x870021d4` with `0x20`-byte (`32`-byte) input/output buffers, closes the handle via `fcn.1000a1b0`, and returns `eax == 1`. |
| **`fcn.10004d10`** | *(pointer load)* | Loads `DeviceIoControl` import address into `esi`. |

### Device Enumeration (`SetupAPI`)
* **`fcn.100091a0`:** Calls `SetupDiGetClassDevsA` at `0x10009206` to enumerate system devices.

---

## 6. Storage/Bus String Paths, Buffers, and In-Memory Structures

### Path A: `fcn.10017690` -> `fcn.10017e60` (SEH/String Ref `0x1002879b` -> `0x1002ccb0` `SAMSUNG`)
* **`fcn.1000cdc0` (48 bytes):** Lazy getter/initializer checking `[ecx + 0x47c]`, calling `fcn.100157f0` when null, and storing the pointer into `[arg_8h]`.
* **`fcn.10017690` (598 instructions):** Orchestrator called from `fcn.1000cdc0` (and `0x1000d1d0`). Validates/initializes sub-objects (`[esi + 0x38]`, `[esi + 0x3c]`, `[esi + 0x40]`), iterates over `[esi + 0x18]..[esi + 0x1c]` in `2`-byte steps (`add edi, 2`) invoking virtual methods (`[eax + 0xc]` and `[eax + 4]`), calls `fcn.10017e60` at `0x100177d6`, and calls `fcn.10018010`.
* **`fcn.10017e60`:** Checks `[ebx + 0x3c]`, allocates and zeroes a `0x200`-byte (`512`-byte) buffer, handles `0x55aa` (MBR boot signature), and calls `fcn.10021700` plus virtual methods (`[eax + 0x38]`, `[eax + 0x2c]`).
* **`fcn.10021700` (18 bytes):** Writes two `4`-byte (`dword`) fields into a target structure pointed to by `ecx`: `[eax] = arg_4h` and `[eax + 4] = arg_8h`.
* **`fcn.10018010` (601 instructions):** Dynamic vector/array insertion/reallocation routine for **`8`-byte** elements (`sar ecx, 3`, `lea edx, [eax*8]`) managing pointers at `[edi + 4]`, `[edi + 8]`, and `[edi + 0xc]` via `operator new` (`sub.MSVCRT.dll___2_YAPAXI_Z`).

### Path B: `fcn.1000d480` -> `fcn.10018c50` (SEH/String Ref `0x100287e6` -> `0x1002cd00` `SCSIAdapter`)
* **`fcn.1000d480` (505 instructions):** Called from `fcn.1000d340` (`+0x3b`, `+0x53`, `+0x6b`). Zeroes `[ebp + 0x278]` (`0x280` dwords) and `[ebp + 0xc7c]`, tests `al` against `0xc0`, routes through helpers (`fcn.10018ab0`, `fcn.10018b50`, `fcn.10018a60`, `fcn.1000b2f0`), and calls `fcn.10018c50` at `0x1000d71c`.
* **`fcn.10018c50`:** Allocates and zeroes a `0x200`-byte (`512`-byte) buffer via `malloc`, writes a header starting with `0xd50d` at `[esi]`, computes a checksum via `fcn.100019d0`, and stores it at `[esi + 0xc]`.
* **`fcn.100187b0` (521 instructions):** Dynamic vector/array insertion/reallocation routine for **`4`-byte** elements (`sar ecx, 2`, `lea edx, [eax*4]`) managing pointers at `[edi + 4]`, `[edi + 8]`, and `[edi + 0xc]` via `operator new`.

---

## 7. Kernel Driver Capabilities (`extracted_res_101.bin` in Ring 0)

* **Device & Dispatch:** `WDM` `x86` driver creating device type `0x8700` (`DO_BUFFERED_IO`, device extension `0x4fa` bytes) and symbolic link, handling IOCTLs `0x870021c0`–`0x870021d4` via `fcn.0001058c` and sub-routines.
* **Low-Level Primitives:** Provides Ring 0 memory-mapped I/O (`MmMapIoSpace` / `MmUnmapIoSpace`), port I/O, PCI configuration space access at offset `0x50` (`HalGetBusData*` / `HalSetBusDataByOffset`), and contiguous/uncached kernel memory allocation.

---

## 8. Confirmed Findings vs. Unverified Claims

* **Confirmed by Static Analysis:**
  * User-mode extraction of resource `101` (`19K`) and driver loading via `SeLoadDriverPrivilege` + `NtLoadDriver`.
  * Device handle creation (`fcn.1000a140`) and `DeviceIoControl` calls using `0x870021c0`, `0x870021cc`, `0x870021d0`, and `0x870021d4`.
  * Low-level Ring 0 capabilities (`MMIO`, `Port I/O`, `PCI Config` at offset `0x50`, and kernel memory allocation).
  * Rolling-XOR string decryption (`fcn.100058a0` / `fcn.10005850`), checksum calculation (`fcn.100019d0`), `0x200`-byte (`512`-byte) buffer/packet handling (`0x55aa`, `0xd50d`), `4`-byte/`8`-byte array management, and storage/bus strings in `decoded_blobs.txt`.
* **Not Evidenced in Static Analysis:**
  * No destructive disk-wiping payload was found in the inspected code.
  * No Driver Signature Enforcement (`DSE`) bypass routine was found.
  * No `Ring -2` (`SMM`) or `Ring -1` (`Hypervisor`) transition code was found.

---

## 9. Investigation Workflow & Executed Checks

1. Traced `fcn.10017e60` (`0x100177d6`) and `fcn.10018c50` (`0x1000d71c`) cross-references (`axt`) and disassembled `fcn.10021700` and `fcn.100187b0`.
2. Retrieved call references (`axt`) and disassembled parent functions `fcn.10017690` and `fcn.1000d480`.
3. Disassembled `fcn.1000cdc0` and `fcn.10018010`.
4. Queried cross-references for `CreateFileA` (`fcn.1000104b`, `fcn.1000a140`) and `DeviceIoControl` (`fcn.10004d10`, `fcn.1000a1d0`, `fcn.1000a260`, `fcn.1000a2f0`, `fcn.1000a4d0`) and listed resources (`iR`: resource `101`, `19K`).
5. Disassembled `fcn.1000a140`, `fcn.1000a1d0` (`0x870021d0`), `fcn.1000a260` (`0x870021c0`), `fcn.1000a2f0` (`0x870021d4`), and `fcn.1000a4d0` (`0x870021cc`).
6. Checked `NtLoadDriver` and `SetupDiGetClassDevsA` (`fcn.100091a0` at `0x10009206`).
7. Computed and recorded `SHA-256` hashes across all sample and output files. 