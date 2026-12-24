# original/: written for this project

Everything here was written for this entry. None of it is a port.
Where a program fills the role of a Linux tool, the tool is named for comparison only: each is much smaller than the
original and shares no code with it.

| Folder | Contents | Role on Linux (comparison only) |
|---|---|---|
| `apps/sentinel` | SOME/IP allow-list intrusion detector | Suricata (SOME/IP only here) |
| `apps/pfban` | log follower and ban manager over QNX `pf` | fail2ban |
| `apps/integrity` | file baseline signed with a hybrid post-quantum signature | AIDE |
| `apps/collector` | processes, listeners, connections, accounts, health | osquery |
| `apps/detect` | event queue, log templates, isolation forest (methods from the literature, re-implemented in C) | |
| `apps/actd` | the gate's three root-only responses | polkit helper |
| `apps/memwatch` | containment launcher and memory watchdog | cgroups, earlyoom |
| `apps/gate` | the only path from a suggestion to an action; signed audit chain | |
| `apps/hsmd` | software HSM as a QNX resource manager, one ability per key | |
| `apps/otad`, `apps/uplink` | hybrid-signed A/B updates, hybrid-encrypted telemetry | |
| `apps/advisor`, `apps/modeld` | model jobs with checked answers, model manager | |
| `apps/dashboard`, `apps/tools` | read-only dashboard; laptop tools | |
| `apps/common`, `apps/crypto` | shared code; the one interface to the cryptography | |
| `config/`, `workflows/`, `sim/`, `tests/`, `bench/` | rules and policies, build to evaluation scripts, attack simulators, unit tests, evaluation cases and records | |

The algorithms inside the cryptography are OpenSSL's ([qnx-reuse](../qnx-reuse/README.md)); the model runtime is
llama.cpp ([ports](../ports/README.md)). Build and test: [docs/repository.md](../docs/repository.md).
