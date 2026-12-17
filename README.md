# BaseSCOPE: Tuning Into the Hidden State Vulnerabilities of Cellular Basebands

Artifact of the NDSS 2027 paper. The artifact appendix is in `appendix/`.

## Requirements

- x86-64 Linux, Docker >= 24 usable without sudo
- 8 cores, 16 GB RAM, 40 GB disk
- network access during `setup`

Tested on two machines:

| CPU | cores | RAM | OS | Docker |
|---|---|---|---|---|
| Intel Core i7-8700 | 12 | 53 GB | Ubuntu 26.04 | 29.6 |
| Intel Core i7-1270P | 16 | 15 GB | Ubuntu 24.04 | 29.1 |

## Run

```sh
cd ae
./ae.sh setup        # build images, ~1.5 h
./ae.sh e1_learning  # C1, ~26 h
./ae.sh e2_coverage  # C2, ~25 h
./ae.sh e3_vulns     # C3, ~30 min
./ae.sh e4_state     # C4, ~2 h
```

`./ae.sh all` runs all four. Optional during `e2_coverage`: `sudo sysctl -w kernel.core_pattern=core`.

## Claims

| | claim | paper | experiment |
|---|---|---|---|
| C1 | learned state machines: UDX710 286 states, OAI 50, srsUE 28, UERANSIM 99 | RQ1, Table learning results | `e1_learning` |
| C2 | BaseSCOPE reaches the highest coverage | RQ2, Figure result | `e2_coverage` |
| C3 | X1 to X13 on the UDX710 and the open-source memory-safety findings reproduce | RQ3, Tables bugs found | `e3_vulns` |
| C4 | each vulnerability triggers in a subset of learned states | RQ3, State column | `e4_state` |

## Options

| variable | effect |
|---|---|
| `AE_SCALE=quick\|ae\|paper` | budgets: `quick` ~1.5 h total, `ae` default, `paper` 24 h x 5 runs |
| `AE_FUZZ_REPS=<n>` | runs per e2 cell |
| `AE_FUZZ_ONLY="srsue/stateless oai/stateless_nocov"` | rerun selected e2 cells |
| `AE_VULNS=X3,X11` | replay selected UDX710 findings |
| `AE_JOBS`, `AE_CPUS`, `AE_BUILD_JOBS` | parallel campaigns, cores used, compile jobs |

## Results

- `ae/results/e2_coverage/plot.pdf` (Figure result)
- `ae/results/<experiment>/`

## Clean up

```sh
./ae.sh clean
```

## License

GPLv3. The open-source UEs keep their own licenses. The UDX710 firmware in
`udx710/qemu-quectel-rehost.tar.gz` is proprietary.
