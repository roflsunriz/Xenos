# EAC-on injection (Back 4 Blood) — cpuz159 physical page chain

Goal: inject b4b.dll / arbitrary DLL into EAC-on Back 4 Blood from Xenos.

## Why the normal Xenos driver path is not enough

EAC-EOS does all of this while the game runs:
- strips VM/CREATE_THREAD rights from any process handle (OpenProcess succeeds, granted=0)
- silently blocks unknown module loads (LoadLibrary / hook DLL)
- blocks iqvw64e (kdmapper) driver load

So `Kernel(Manual Map)` over the xhunter2 handle fails at `VirtualAllocEx`.

## Working approach (SystemBot-style)

1. cpuz159 (CPU-Z signed driver) is loadable even under EAC/HVCI (verified in guest).
2. Use cpuz physical R/W (IOCTL 0x9C402540 read, 0x9C402568 64-bit write / D0 window).
3. Under memory pressure, pagemap locates the live physical copies of the game `.text`
   pages and of the payload host page.
4. `payload.dll` (position-independent mapper) is written into a `.text` gap page; 39 menu
   function entries are patched with `E9 rel32` to the payload stub.
5. Opening the menu runs the stub -> worker:
   - restores hooks
   - reads b4b.dll, maps it manually (no PEB entry), calls DllMain
6. EAC does not see an unknown module because nothing is registered.

## Usage

`XenosCli64.exe eac --dll <path> [--pid <pid>]` (admin). Default dll is b4b.dll.
Or run `tools/eac/eac_inject.ps1` directly.

The command: fresh cpuz device -> pressure -> pagemap -> inject -> sends ESC/ENTER to
trigger the payload.

## Known limitation (the remaining work)

Live physical-copy selection is not deterministic. A fresh game process is required per
attempt; re-injecting into the same process usually misses the payload host page because it
is no longer in the pagemap, and some hook pages only exist as stale copies. Current code
writes to every copy it knows, but payload host page discovery must be made reliable
(scan for the page's file signature and verify writability) to make repeated injections and
EAC-on reliability acceptable.

## Status

- Host (physical, Win11 25H2): chain partially exercised; host crashed twice during
  physical-page write tests, so validation moved to the Hyper-V VM (LSTAR-Test2).
- VM: cpuz159 load + device open verified under HVCI (VBS=2). B4B/Steam not installed in
  the VM yet, so the full EAC run is pending there.
