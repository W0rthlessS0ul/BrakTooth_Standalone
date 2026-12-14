# Based on ESP32 Firmware Patching Framework
# Copyright (c) 2020-2022 Matheus Garbelini
#
# Modified for BrakS (Braktooth Standalone), 2026 W0rthlessS0ul
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; version 2 of the License.

import os
import sys

Import("env")

# Ensure the scripts directory is in sys.path for importing UserPatcher and ppci
project_dir = env.get("PROJECT_DIR")
scripts_dir = os.path.join(project_dir, "scripts")

if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)

from UserPatcher import patch_esp32


def run_patch(target, source, env):
    elf_path = str(target[0])
    print(f"[*] Post-build patch action triggered for: {elf_path}")
    patch_esp32(elf_path)


env.AddPostAction("$BUILD_DIR/${PROGNAME}.elf", [run_patch])
