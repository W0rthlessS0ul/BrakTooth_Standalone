# BrakS (Braktooth Standalone)
# Copyright (c) 2026 W0rthlessS0ul
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; version 2 of the License.

import gzip
from pathlib import Path

html_dir = Path("src/ui/html")
out_h = Path("src/ui/html_assets.h")
out_c = Path("src/ui/html_assets.c")

h_lines = [
    "#ifndef HTML_ASSETS_H",
    "#define HTML_ASSETS_H",
    "",
    "#include <stddef.h>",
    "#include <stdint.h>",
    "",
]

c_lines = [
    '#include "html_assets.h"',
    "",
]

if html_dir.is_dir():
    for src in sorted(html_dir.glob("*.html")):
        var_name = src.name.replace(".", "_").replace("-", "_") + "_gz"
        gz_data = gzip.compress(src.read_bytes(), compresslevel=9)

        h_lines.append(f"extern const uint8_t {var_name}[];")
        h_lines.append(f"extern const size_t {var_name}_len;")
        h_lines.append("")

        c_lines.append(f"const uint8_t {var_name}[] = {{")
        for i in range(0, len(gz_data), 16):
            chunk = ", ".join(f"0x{b:02x}" for b in gz_data[i:i + 16])
            c_lines.append(f"    {chunk},")
        c_lines.append("};")
        c_lines.append(f"const size_t {var_name}_len = sizeof({var_name});")
        c_lines.append("")

h_lines.append("#endif // HTML_ASSETS_H\n")

new_h = "\n".join(h_lines)
new_c = "\n".join(c_lines) + "\n"

if not out_h.exists() or out_h.read_text(encoding="utf-8") != new_h:
    out_h.write_text(new_h, encoding="utf-8")
if not out_c.exists() or out_c.read_text(encoding="utf-8") != new_c:
    out_c.write_text(new_c, encoding="utf-8")