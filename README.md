# Falco rules for recent Linux threats

Generic Falco rules for runtime sensors. Rules tested in a VM with Falco running but not within a live production environment. The VMs use to test include edge cases but do not mimic a live environment. Rules will typically be purposefully broad, test evasion cases within your own environment. 

| Threat | Detects |
|---|---|
| [CVE-2026-145930, Dirty Wrap](threats/CVE-2026-145930/NOTES.md) | Unexpected kernel TLS use, setuid programs read with `splice` |

Each folder has:

- `rule.yaml`: the falco rule
- `NOTES.md`: Intended rule target, suggestions on tuning (must tailor to your environment and use case), and test results from a temp VM.

To use one, copy its `rule.yaml` into `/etc/falco/rules.d/`.
