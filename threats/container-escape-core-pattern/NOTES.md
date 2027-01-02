# Container escape through core_pattern

`/proc/sys/kernel/core_pattern` can name a program for the kernel to run when a process
crashes. The kernel runs it on the host as root, even when the crash was in a container.
A container that can write the file can take over the host.

`modprobe`, `hotplug`, `poweroff_cmd` and `uevent_helper` work the same way and are
covered too.

- Background: https://detection.fyi/elastic/detection-rules/linux/privilege_escalation_container_escape_via_kernel_core_pattern/
- A real case, CVE-2022-0811: https://www.crowdstrike.com/en-us/blog/cr8escape-new-vulnerability-discovered-in-cri-o-container-engine-cve-2022-0811/

## Rules

| Rule | Priority | Alerts when a container |
|---|---|---|
| Container Opened Kernel Helper For Writing | CRITICAL | opens one of these files for writing |
| Container Denied Write To Kernel Helper | WARNING | tries to and is refused |
| Container Aliased Kernel Helper | WARNING | links to or mounts one somewhere else |
| Container Opened Binfmt Register For Writing | WARNING | opens `binfmt_misc/register` for writing |

The official Falco rules cover `release_agent`, a similar escape. Use both.

## Evidence

Each grade is for the attack step a rule watches. **Required** means the attack can't work
without the step. **Common** means known attacks use it, and others may not. **Supporting**
means it adds context and proves little alone. A grade isn't a claim that the rule sees
every case. Scope says what each rule watches.

| Rule | Grade | Why |
|---|---|---|
| Container Opened Kernel Helper For Writing | Required | the escape works by changing one of these settings, and the [kernel documentation](https://docs.kernel.org/admin-guide/sysctl/kernel.html) says a `core_pattern` that starts with a pipe runs a program |
| Container Opened Binfmt Register For Writing | Required | a `binfmt_misc` handler is added by writing to this file |
| Container Aliased Kernel Helper | Supporting | a way to reach the same files by another path |
| Container Denied Write To Kernel Helper | Supporting | a failed attempt, which some normal images may also make |

The grades apply to these techniques only. Other container escapes exist.

## Scope

Detects containers opening these files by path through the `open` family of system calls
and `creat`. It does not cover changes made by processes on the host. The rules need
Falco's container plugin, which is on by default.

## Tuning

Nothing is trusted by default. Core dump collectors that run as privileged containers
change `core_pattern` on purpose. Images that set up multi-arch builds write to
`binfmt_misc/register`. Add the ones you use:

    - list: known_kernel_helper_images
      items: [registry.example.com/core-dump-agent]
      override:
        items: append

    - list: known_binfmt_images
      items: [registry.example.com/binfmt]
      override:
        items: append

Containers that run systemd or sysctl at startup may set off the denied rule.

If an image has more than one name on a host, Falco reports only one of them. List the
name that shows up in the alert.

The false positive rate in production has not been measured.

## Tests

Tested on 2026-12-31 with Falco 0.45.2 (modern eBPF) on Ubuntu 24.04, kernel
6.8.0-163-generic, in Docker containers. No escape was run. The tests open the files
or write back the value that was already there.

| Action | Result |
|---|---|
| Privileged container writes `core_pattern` | alert |
| Same, by relative path, from a folder descriptor, or read-write | alert |
| Same, through `open`, `openat2` or `creat` | alert |
| Same, through a second procfs mount | alert |
| Opens `modprobe` or `poweroff_cmd` for writing | alert |
| Opens a file named like `hotplug` or `uevent_helper` for writing | alert |
| Opens `binfmt_misc/register` for writing | alert |
| Symlinks to `core_pattern` or to `/proc/sys/kernel` | alert |
| Bind mounts `core_pattern` somewhere else | alert |
| Normal container is refused write access (4 ways) | alert |
| Trusted image writes, or is refused | quiet |
| Tries to make a symlink and fails | quiet |
| Reads `core_pattern` | quiet |
| Writes `core_pattern.txt`, or a new file named `core_pattern` | quiet |
| The host writes `core_pattern` | quiet |

`hotplug` and `uevent_helper` were tested by name with stand-in files. The trusted image
test covers the opened and denied rules only.

### Common software

Used normally on 2027-01-01 in the same kind of VM, with nothing trusted. This is one
short run, not a production false positive rate.

| Software | Result |
|---|---|
| Docker 29.1.3, two ordinary containers | quiet |
| Rootless Podman 4.9.3, two ordinary containers | quiet |
| k3s 1.37.4, one node with CoreDNS | quiet |

Core dump collectors and multi-arch build images were not part of this run.

### Performance

Measured on 2027-01-01 in the same kind of VM with 2 CPUs, against Falco's default rules.
Each number is the middle of three runs. Real servers will differ.

| Work | Extra Falco CPU | Events dropped |
|---|---|---|
| 300,000 files opened for writing on the host, as fast as possible | 0.62 microseconds per open | none |
| Same, in a container | 0.85 microseconds per open | none |
| 10 containers, package installs, file hashing | 0.02 seconds or less for each | none |

These rules don't make Falco collect any more system calls than its default rules do.

## Prevention

Don't run privileged containers, and don't mount the host's `/proc` or `/sys` into one.
Docker and Kubernetes mount `/proc/sys` read-only in normal containers.
