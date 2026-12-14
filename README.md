# ci-sensor-spike

A test repository for a CI runner sensor spike. It measures what GitHub-hosted runner kernels allow an eBPF sensor to do while a CI job runs:
- which eBPF hooks load;
- whether an action can be refused (BPF-LSM or `fmod_ret`), only killed, or only detected;
- whether DNS can be redirected without restarting systemd-resolved or Docker;
- what the sensor costs on real builds.

It holds test code only: no secrets, no customer data, and nothing is deployed from it.

## What runs

`.github/workflows/ci-sensor-phase0.yml` runs on every push that touches `workers/ci-sensor/spike/` or the workflow, and from the Actions tab.
- **build:** compiles the BPF object and the probe for amd64 and arm64.
- **primitives** and **dns:** run on `ubuntu-24.04`, `ubuntu-24.04-arm` and `ubuntu-22.04`.
- **overhead:** times node, go and docker workloads on `ubuntu-24.04` and `ubuntu-24.04-arm`.
- **report:** writes `REPORT.md` into the run summary and the `phase0-report` artifact.

**Permissions:** the workflow needs only `contents: read`. It uses no repository secrets, and every action is pinned to a commit SHA.

## Safety on the runner

- **Blocked network target:** only 192.0.2.10, a reserved documentation address.
- **Protected file:** a throwaway file the test creates.
- **Runner memory:** reads of runner process memory are 64 bytes, thrown away and never printed.
- **Stopping:** the probe always exits on its own: stop file, time limit, then a watchdog.

Details are in `workers/ci-sensor/spike/README.md`.
