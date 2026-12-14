# CI runner sensor - Phase 0 spike kit

Test code for Phase 0 of `docs/products/code-security/CI_RUNNER_SENSOR_PLAN.md`. It is not the product sensor and is not deployed anywhere.

It answers, per runner image:
- which eBPF hooks load;
- which enforcement level works: deny via BPF-LSM, deny via `fmod_ret`, kill, or detect only;
- how fast events reach user space;
- whether DNS can be redirected without restarting systemd-resolved or Docker;
- what the probe costs on real build workloads.

## Layout

| Path | What it is |
|---|---|
| `probe/bpf/probe.bpf.c` | The BPF programs. One CO-RE object, the same for x64 and arm64. Dual GPL-2.0-only or BSD-2-Clause, because it uses GPL-only helpers |
| `probe/*.go` | The `probe` command: `check` (load every program once), `run` (one mode), `dns` (logging DNS forwarder) |
| `scripts/facts.py` | Kernel and runner facts |
| `scripts/primitives.sh` | Runs the probe in audit, kill, deny-fmodret and deny-lsm modes and tries every action |
| `scripts/attempt.py` | The actions: memory read, `process_vm_readv`, file read, connect, UDP send, raw ICMP, SIGTERM |
| `scripts/dns.sh` | DNS redirect test (GitHub-hosted Ubuntu runners only) |
| `scripts/overhead.sh` | Workload timing, probe off and on alternately on the same VM |
| `scripts/report.py` | Builds `REPORT.md` from the job artifacts, and checks each outcome against the expected one |
| `workflow/ci-sensor-phase0.yml` | The GitHub Actions workflow that runs all of it |

## Safety

- **Denied network target:** only 192.0.2.10, a reserved documentation address (TEST-NET-1).
- **Protected file:** a throwaway file the test creates.
- **Protected processes:**
  - on a runner, `Runner.Worker` and `Runner.Listener`, and only against ptrace-ATTACH access (memory reads). `ps` and `/proc/<pid>/stat` are not affected.
  - anywhere else, a stand-in `sleep` process.
- **Memory reads:** 64 bytes, thrown away. Runner memory is never printed, logged or stored.
- **Stopping the probe:**
  - The probe can refuse signals aimed at itself, so it always ends on its own: through the stop file, at `--max-seconds`, or by a watchdog 15 s later.
  - Kernel-generated signals (OOM, VM teardown) still reach it.
- **Everything detaches** when the probe exits.
- **No secrets** are used, and the workflow has `contents: read` only.

## Build

```sh
cd probe
make            # bin/probe for this machine (needs clang, libbpf-dev, Go 1.26+)
make all-arch   # bin/probe-amd64 and bin/probe-arm64
go test ./...
```

## Run locally

This loads BPF programs into the host kernel. They affect only the targets listed under Safety.

```sh
docker run --rm --privileged --pid=host --cgroupns=host --network host \
  -v /sys/fs/cgroup:/sys/fs/cgroup -v /sys/kernel/security:/sys/kernel/security \
  -v "$PWD":/spike:ro -v /tmp/p0:/out python:3.12-slim \
  bash -c 'python3 /spike/scripts/facts.py /out/facts.json; bash /spike/scripts/primitives.sh /spike/probe/bin/probe /out'
mkdir -p /tmp/rep && cp -r /tmp/p0 /tmp/rep/primitives-local
python3 scripts/report.py /tmp/rep /tmp/rep/REPORT.md
```

`dns.sh` and `overhead.sh` are written for GitHub-hosted runners. They need passwordless sudo, systemd-resolved, Docker, git, npm and Go.

## Run on GitHub-hosted runners

1. In the test repository (plan decision D11), keep this folder at `workers/ci-sensor/spike/`. Copy `workflow/ci-sensor-phase0.yml` to `.github/workflows/ci-sensor-phase0.yml`.
2. Push. The workflow starts on push to those paths, or from the Actions tab (workflow_dispatch).
3. Jobs:
   - **build:** compiles the BPF object once and the probe for amd64 and arm64.
   - **primitives** and **dns:** run on `ubuntu-24.04`, `ubuntu-24.04-arm` and `ubuntu-22.04`.
   - **overhead:** runs node, go and docker workloads on `ubuntu-24.04` and `ubuntu-24.04-arm`.
   - **report:** writes `REPORT.md` into the run summary and the `phase0-report` artifact.
4. Copy the report's conclusions into the plan's Phase 0 section.

**Cost:** about 13 runner jobs per run, most under 15 minutes; the overhead jobs take up to about 40.

**Where it runs:** the public test repository `madhavan-atatus/ci-sensor-spike`. Public repositories get standard hosted runners free, and arm64 runners have 4 vCPUs there. Private repositories get 2.

Keep it a test-only copy: no secrets, no customer data, no product code. To refresh it from this repository:

```sh
rsync -a --delete --exclude bin/ --exclude '*.o' --exclude __pycache__ \
  workers/ci-sensor/spike/ ../ci-sensor-spike/workers/ci-sensor/spike/
cp workers/ci-sensor/spike/workflow/ci-sensor-phase0.yml ../ci-sensor-spike/.github/workflows/
```
