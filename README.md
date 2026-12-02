## Hi, I'm Sakari 👋

📝 **New post:** [Fuzzing network daemons: state, time and oracles](https://github.com/SakariLukkari/SakariLukkari/blob/main/posts/2026-12_fuzzing-network-daemons.md) (December 2026)

Network and security specialist from Finland. In my own time I fuzz and harden the open-source software that home and small-office networks run on: routers, DHCP clients and servers, PPP, port mapping, time sync and small embedded protocol stacks.

### What I work on
- **Fuzzing network daemons.** I write in-process libFuzzer/AFL++ harnesses with ASan/UBSan that drive the real request parsers, plus logic oracles for bugs that do not crash.
- **Fixing what I find.** Every report I send comes with a reproducer and a patch, and follows each project's own disclosure policy.
- **Coverage-guided triage.** I use llvm-cov to find code the fuzzers do not reach yet, minimise crashes and confirm them in an isolated lab.

### Contributions
| Project | What | Status |
|---|---|---|
| [miniupnpd](https://github.com/miniupnp/miniupnp) | Fuzz targets for HTTP/SOAP and PCP/NAT-PMP request handling ([#974](https://github.com/miniupnp/miniupnp/pull/974)) | Approved |
| [dhcpcd](https://github.com/NetworkConfiguration/dhcpcd) | Undefined behaviour in option concatenation and DHCPv6 jitter ([#771](https://github.com/NetworkConfiguration/dhcpcd/pull/771)); endless loop when releasing several DHCPv6 addresses ([#772](https://github.com/NetworkConfiguration/dhcpcd/pull/772)) | Under review |
| [ppp](https://github.com/ppp-project/ppp) | NULL EAP type name in the packet printer ([#670](https://github.com/ppp-project/ppp/pull/670)); CBCP option walking ([#671](https://github.com/ppp-project/ppp/pull/671)) | Under review |
| [odhcp6c](https://github.com/openwrt/odhcp6c) | Memory leak when promoting a server candidate ([#183](https://github.com/openwrt/odhcp6c/pull/183)) | Under review |
| [libcsp](https://github.com/libcsp/libcsp) | Packets with the loopback address from another interface loop forever ([#1055](https://github.com/libcsp/libcsp/issues/1055), fix [#1056](https://github.com/libcsp/libcsp/pull/1056)) | Under review |

More will be listed here once fixes are public.


### Tools I use
`AFL++` · `libFuzzer` · `ASan/UBSan` · `llvm-cov` · `Docker` · `C` · `Python` · `Linux networking`

*I work with AI assistance (Claude Code). I run and check every result myself before it goes to a maintainer.*

### Writing
- [Fuzzing network daemons: state, time and oracles](https://github.com/SakariLukkari/SakariLukkari/blob/main/posts/2026-12_fuzzing-network-daemons.md) (December 2026)
