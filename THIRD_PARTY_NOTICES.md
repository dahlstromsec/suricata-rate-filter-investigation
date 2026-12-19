# Licensing and attribution

This repository uses the [GNU General Public License version 2 only](LICENSE) (GPL-2.0-only) for the investigation code, patches, documentation and synthetic fixtures, subject to the upstream notices below. The software is distributed without warranty.

## Suricata

[Suricata 8.0.6 source](https://github.com/OISF/suricata/tree/4c28cc1b4ac64f48efdca6ce3e09748227a04a7e) is the base for the patches, focused model and layout probe. The relevant engine files use GPL-2.0-only. The repository includes the upstream COPYING text as [LICENSE](LICENSE).

| Upstream source in `src/` | Original notice | Credited authors |
| --- | --- | --- |
| `detect-engine-threshold.c` | Copyright (C) 2007-2024 Open Information Security Foundation | Breno Silva, Victor Julien |
| `util-threshold-config.c` | Copyright (C) 2007-2023 Open Information Security Foundation | Breno Silva Pinto |
| `util-thash.c`, `decode.h` | Copyright (C) 2007-2024 Open Information Security Foundation | Victor Julien |
| `detect-threshold.h` | Copyright (C) 2007-2024 Open Information Security Foundation | Breno Silva |
| `util-time.h` | Copyright (C) 2007-2013 Open Information Security Foundation | Victor Julien |

Christoffer Dahlström’s November 10, 2026 investigation added the regression fixtures, a candidate expiry change, a focused model and layout comparisons. The December 19, 2026 publication edits made the harness portable, replaced lab addresses, normalized evidence paths and reorganized the documentation. The [patch manifest](patches/manifest.json) records the source differences. The December 19 validation used [8.0.9](https://github.com/OISF/suricata/tree/3bf1a76706146e21f1c0bb3acf97fad2936c9ccd) with a one-line patch context adjustment for its unit-test source. Both source releases carry the same GPLv2 license text.

## Suricata-Verify

The [external Verify framework](https://github.com/OISF/suricata-verify/tree/d246f6e50b8912b2da2f4db9c2656956fa789867) is copyright (C) 2017-2021 Open Information Security Foundation and uses the [MIT license](licenses/Suricata-Verify-MIT.txt). The included test directory contains the investigation’s driver, test definitions and synthetic captures. The framework is obtained separately.

## Issue history

Ruslan Usmanov reported the original defect. Victor Julien implemented the upstream correction. Jason Ish prepared the 8.0.x backport and acknowledged the additional report by Christoffer Dahlström. [Disclosure and public references](docs/disclosure.md)
