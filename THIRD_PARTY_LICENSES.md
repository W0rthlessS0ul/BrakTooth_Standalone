# Third-Party Licenses

This firmware and repository incorporate third-party open-source components and platform libraries under the following licenses:

---

## 1. BrakTooth / ESP32 Firmware Patching Framework & Sniffer
- **Files:** `src/hal_bt/rompatcher.S`, `src/hal_bt/rompatcher.h`, `src/hal_bt/rompatcher_helper.c`, `src/hal_bt/hooks.c`, `src/hal_bt/hooks.h`, `src/hal_bt/btlib.c`, `src/hal_bt/btlib.h`, `scripts/ELFPatcher.py`, `scripts/PlatformioScripts.py`, `scripts/UserPatcher.py`
- **Author:** Matheus Garbelini
- **License:** GNU General Public License v2.0 (GPL-2.0)

See the root `LICENSE` file for the full GNU General Public License v2.0 text.

---

## 2. lwBT Bluetooth Stack
- **Files:** `src/bt_stack/lwBT/l2cap.c`, `src/bt_stack/lwBT/sdp.c`, `src/bt_stack/lwBT/lwbt_core.h`
- **Copyright:** Copyright (c) 2003 EISLAB, Lulea University of Technology. Author: Conny Ohult <conny@sm.luth.se>
- **License:** BSD 3-Clause License

```text
Copyright (c) 2003 EISLAB, Lulea University of Technology.
All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. The name of the author may not be used to endorse or promote products
   derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY
OF SUCH DAMAGE.
```

---

## 3. PPCI (Pure Python Compiler Infrastructure)
- **Files:** `scripts/ppci/` (see `scripts/ppci/LICENSE`)
- **Copyright:** Copyright (c) 2011-2019, Windel Bouwman
- **License:** BSD 2-Clause License

```text
Copyright (c) 2011-2019, Windel Bouwman
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

---

## 4. ESP-IDF (Espressif IoT Development Framework)
- **Scope:** Platform framework (`framework-espidf`) and low-level Xtensa context/breakpoint snippets referenced in `src/hal_bt/rompatcher.S` and `src/hal_bt/rompatcher.h`
- **Copyright:** Espressif Systems (Shanghai) Co., Ltd.
- **License:** Apache License 2.0

See the upstream ESP-IDF repository for the full Apache License 2.0 text: https://github.com/espressif/esp-idf/blob/master/LICENSE
