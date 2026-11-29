# Third-Party Notices

This project contains or depends on the following third-party components.

---

## Shizuku

- Files: `libs/api.aar`, `libs/provider.aar`, `aidl/moe/shizuku/server/*.aidl`
- Source: https://github.com/RikkaApps/Shizuku
- Copyright (c) RikkaApps
- License: Apache License 2.0

---

## khleak (CVE-2026-98260 exploit)

- File: `jniLibs/arm64-v8a/libkhleak.so`
- Source: https://github.com/RMDycz/K80Pro-miro-CVE-2026-98260
- License: Apache License 2.0 (verified 2026-11-28, upstream is public)
- Purpose: the actual LPE payload. This repository only wraps it in an APK
  with a UI and process orchestration.

---

## KernelSU (runtime dependency, not bundled)

- Source: https://github.com/tiann/KernelSU
- License: GPL-3.0
- Note: `ksud` is extracted at runtime from the installed KernelSU Manager app
  (`lib/arm64-v8a/libksud.so`); nothing from KernelSU is redistributed in this
  repository.

---

Apache License 2.0 full text: https://www.apache.org/licenses/LICENSE-2.0
