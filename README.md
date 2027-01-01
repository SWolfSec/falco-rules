# Falco Rules

[![Validate Falco rules](https://github.com/SWolfSec/falco-rules/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/SWolfSec/falco-rules/actions/workflows/validate.yml)

Custom Falco rules for detecting Linux privilege escalation and container escape activity.

Each threat directory includes the rules, references, tuning guidance, known limitations, and test results.

## Rules

| Threat | Detection | MITRE ATT&CK |
|---|---|---|
| [CVE-2026-145930, Dirty Wrap](threats/CVE-2026-145930/NOTES.md) | Unexpected kernel TLS attachment attempts and splice reads of common setuid programs | [T1068](https://attack.mitre.org/techniques/T1068/) |
| [Container escape through core_pattern](threats/container-escape-core-pattern/NOTES.md) | Containers opening kernel helper files for writing, linking to them, or mounting them elsewhere | [T1611](https://attack.mitre.org/techniques/T1611/) |

## Usage

Copy each rule file into `/etc/falco/rules.d/` using a unique filename.

```sh
sudo cp threats/CVE-2026-145930/rule.yaml /etc/falco/rules.d/CVE-2026-145930.yaml
```

Restart Falco to load the rules. The rules are intentionally broad. Review each threat's `NOTES.md` for tuning guidance and test in your environment before deployment.

## Testing

Rules are tested against a running Falco instance in disposable Linux VMs. Tests cover expected alerts, benign activity, and relevant edge cases. Each threat's `NOTES.md` records the environment, results, and limitations.

The testing infrastructure is maintained separately. Production false positive rates have not been measured.
