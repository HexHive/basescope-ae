# udx710

| path | content |
|---|---|
| `qemu-quectel-rehost.tar.gz` | QEMU rehost of the UNISOC UDX710 firmware, built by `docker/qemu.Dockerfile` |
| `learning/nr_state_probes.py` | state annotation used when learning the UDX710, mounted by `docker-compose.yml` |

Rehost revision: `qemu-quectel-rehost` branch `somefuzz` at `472971b7ad`, plus commits
`56698a40d4 4b6da3d699 e63821da13 bad8a3852e 514369d5fa 82640ae735 3d3f6ec14d 544f79dd38
2225d143f3 3b959355cf 633f87f24d`. Recorded in the tarball as `.rehost-commit`.
AFL++: `737998f8fa`, pinned in `docker/qemu.Dockerfile`.
