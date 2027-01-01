# Falco rules

Generic Falco rules for runtime sensors. Rules are tested in a VM with Falco running, not in a live production environment. The tests include edge cases but do not mimic a live environment. Rules are typically broad on purpose. Tune them and test evasion cases in your own environment.

| Threat | Detects |
|---|---|
| [CVE-2026-145930, Dirty Wrap](threats/CVE-2026-145930/NOTES.md) | Unexpected kernel TLS use, setuid programs read with `splice` |
| [Container escape through core_pattern](threats/container-escape-core-pattern/NOTES.md) | Containers opening, linking to or mounting files that make the kernel run a program on the host |

Each folder has:

- `rule.yaml`: the Falco rules
- `NOTES.md`: what the rules target, tuning suggestions (tailor these to your environment and use case), and test results from a temporary VM

To use one, copy its `rule.yaml` into `/etc/falco/rules.d/`.
