# Third-Party Notices

The MIT License in `LICENSE` applies **only** to the original source code of this repository. It does **not** apply to the third-party bundled file `portal/frida_java_bridge_prefix.js` or to the statically linked runtime components inside the prebuilt binary `ps5/dist/qremotelan.elf`, which remain governed by the upstream licenses listed below.

---

## `portal/frida_java_bridge_prefix.js`

This file is an esbuild bundle of the open-source `frida-java-bridge` package and its runtime JavaScript dependencies, adapted only at the outer wrapper level (the trailing IIFE closing `})();` is omitted so `portal/*.py` can append hook tails that close the IIFE at load time), included so that Python users do not need a Node.js toolchain at runtime.

### Bundled Upstream Components

1. **`frida-java-bridge`** (v7.1.0)
   - Upstream source: <https://github.com/frida/frida-java-bridge>
   - Package registry: <https://www.npmjs.com/package/frida-java-bridge>
   - License: `LGPL-2.0 WITH WxWindows-exception-3.1` (wxWindows Library Licence, Version 3.1; full LGPL-2.0 text in `licenses/LGPL-2.0.txt`, exception text verbatim below).

2. **`buffer`** (bundled transitive dependency of `frida-java-bridge`)
   - Upstream source: <https://github.com/feross/buffer>
   - License: MIT (full text in [`licenses/MIT-buffer.txt`](licenses/MIT-buffer.txt))

3. **`base64-js`** (bundled transitive dependency of `buffer`)
   - Upstream source: <https://github.com/beatgammit/base64-js>
   - License: MIT (full text in [`licenses/MIT-base64-js.txt`](licenses/MIT-base64-js.txt))

4. **`ieee754`** (bundled transitive dependency of `buffer`)
   - Upstream source: <https://github.com/feross/ieee754>
   - License: BSD-3-Clause (full text in [`licenses/BSD-3-Clause-ieee754.txt`](licenses/BSD-3-Clause-ieee754.txt))

### Corresponding Source & Regeneration

The full corresponding source code for `frida-java-bridge` (v7.1.0) is publicly available at <https://github.com/frida/frida-java-bridge> and via npm. To rebuild an equivalent prefix bundle from scratch with Node.js (bundling `frida-java-bridge` as an IIFE with esbuild and stripping the final `})();` so hook tails can be appended):

```sh
mkdir -p /tmp/fjb-build && cd /tmp/fjb-build
npm init -y
npm install frida-java-bridge@7.1.0 esbuild
printf 'import Java from "frida-java-bridge"; globalThis.frida_java_bridge_default = Java;\n' > entry.js
npx esbuild entry.js --bundle --format=iife --outfile=bundle.js
# Note: portal/frida_java_bridge_prefix.js keeps the esbuild IIFE open (omitting the
# trailing `})();` and exposing `init_frida_java_bridge()` / `frida_java_bridge_default`)
# so each Python loader can concatenate its hook tail ending in `})();`.
```

---

## wxWindows Library Licence, Version 3.1 (Verbatim)

```text
              wxWindows Library Licence, Version 3.1
              ======================================

Copyright (c) 1998-2005 Julian Smart, Robert Roebling et al

Everyone is permitted to copy and distribute verbatim copies
of this licence document, but changing it is not allowed.

                     WXWINDOWS LIBRARY LICENCE
   TERMS AND CONDITIONS FOR COPYING, DISTRIBUTION AND MODIFICATION

This library is free software; you can redistribute it and/or modify it
under the terms of the GNU Library General Public Licence as published by
the Free Software Foundation; either version 2 of the Licence, or (at your
option) any later version.

This library is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Library General Public
Licence for more details.

You should have received a copy of the GNU Library General Public Licence
along with this software, usually in a file named COPYING.LIB.  If not,
write to the Free Software Foundation, Inc., 51 Franklin Street, Fifth
Floor, Boston, MA 02110-1301 USA.

EXCEPTION NOTICE

1. As a special exception, the copyright holders of this library give
permission for additional uses of the text contained in this release of the
library as licenced under the wxWindows Library Licence, applying either
version 3.1 of the Licence, or (at your option) any later version of the
Licence as published by the copyright holders of version 3.1 of the Licence
document.

2. The exception is that you may use, copy, link, modify and distribute
under your own terms, binary object code versions of works based on the
Library.

3. If you copy code from files distributed under the terms of the GNU
General Public Licence or the GNU Library General Public Licence into a
copy of this library, as this licence permits, the exception does not apply
to the code that you add in this way.  To avoid misleading anyone as to the
status of such modified files, you must delete this exception notice from
such code and/or adjust the licensing conditions notice accordingly.
```

The full verbatim text of the GNU Library General Public License, Version 2.0 is provided in [`licenses/LGPL-2.0.txt`](licenses/LGPL-2.0.txt).

---

## `ps5/dist/qremotelan.elf` (`ps5-payload-dev/sdk`)

While the original source file `ps5/main.c` is licensed under the MIT License, the prebuilt binary `ps5/dist/qremotelan.elf` is compiled against the SDK headers (`<ps5/kernel.h>`, `<ps5/mdbg.h>`) and statically links startup/runtime components (`crt1.o`, etc.) from **`ps5-payload-dev/sdk`** (tag `v0.44`, commit `f5d40f0`, distributed in the `ps5-payload-dev/pacbrew-repo` `v0.41.1` toolchain package), which is licensed under **GPL-3.0-or-later**.

Upstream SDK licensing note: files under `include/freebsd` in `ps5-payload-dev/sdk` are licensed under BSD licenses; unless otherwise stated inside a file, the rest of the SDK is licensed under GPL-3.0-or-later.

Accordingly, the combined prebuilt binary `ps5/dist/qremotelan.elf` is distributed under **`GPL-3.0-or-later`**.

- **Upstream SDK**: `ps5-payload-dev/sdk` (tag `v0.44`, commit `f5d40f0`) — Copyright (C) 2023-2024 John Törnblom et al.
- **Corresponding source**:
  - Original payload source: [`ps5/main.c`](ps5/main.c) and [`ps5/Makefile`](ps5/Makefile)
  - Upstream SDK source: <https://github.com/ps5-payload-dev/sdk/releases/tag/v0.44>
  - Packaged toolchain release used to build: <https://github.com/ps5-payload-dev/pacbrew-repo/releases/tag/v0.41.1>
- **Full license text**: [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt)
