# M0 LISA footprint

Run on a native Linux host with Docker, cgroup v2, Python 3.11+, curl and nsenter.
Allow at least 6 GiB of RAM for the container in addition to the host OS.
Use `amd64` or `arm64` to match the machine.

```sh
arch=arm64
images/linux/build.sh --target measure-lisa --arch "$arch"
cargo build -p andromeda-testtools --release --locked
sudo tests/footprint/run-footprint.sh --image "andromeda:measure-lisa-$arch" \
    --sampler "$PWD/target/release/andromeda-testtools" --report - > "$PWD/measure-$arch.json"
```

Each run creates a new isolated container, verifies the kernel's CPU, memory and swap
limits, then probes LISA's loopback health endpoint. After 60 seconds it measures idle
PSS, cgroup working set and CPU for 120 seconds, then drives one text conversation
through a local mock OpenAI-compatible upstream. The fixture uses the container's
network namespace and the host cgroup. It requires no provider keys or network.
The report includes the largest 5 ms observation of memory.current during the conversation
and the kernel's lifetime memory.peak through the end of that conversation.
Layer compressed size sums the native platform's exported gzip blobs. Classic Docker
stores export uncompressed layers, which the sampler compresses at gzip level 6.
The report records which measurement was used.
`docker_image_size_bytes` is the Docker engine's inspect size and its accounting
depends on the image store. Use the same engine and store when comparing values.

M0 uses the upstream v0.34.0 source tag and the Node Linux archives pinned in
`integrations/lisa/lisa.lock.toml`. This target measures LISA with a minimal Debian
base. The M1 image adds Andromeda services and the CLI workload suite.
Each native job of the M0 LISA footprint workflow publishes a JSON report.
The `[measure_lisa]` budgets apply 50% headroom to the largest native
observation. The CLI product targets are also enforced. Each calibration
entry links to the underlying architecture report and, for hosted runs, its CI run.

The workflow then measures the cli image as it ships (`measure-daemon.py`):
`andromeda-init` starts the privileged helper, `andromedad` (the v2 kernel, on
the image's `/etc/andromeda/andromedad.toml`) and LISA, in one container on fresh
volumes with the same verified cgroup limits. It waits until
`andromeda --quiet whoami` answers over the control socket, checks that one
`andromedad` runs as the kernel account on that deployment file, and samples
the idle window. Every sample must have the `base`, `kernel` and `harness`
groups; the result is held to `[idle.cli]`: working set, CPU and each group's
PSS, the kernel within 50 MiB (02 §10, T04). Until then the measured daemon was
the v0.1 task API (no `--config`), which is not what ships (T03-17's finding,
2026-12-13). Steady state under load (sessions with full recent-call windows)
follows once T03-17 defines it.

```sh
images/linux/build.sh --target cli --arch "$arch"
sudo python3 tests/footprint/measure-daemon.py --image "andromeda:cli-$arch" \
    --sampler "$PWD/target/release/andromeda-testtools" --commit "$(git rev-parse HEAD)"
```
