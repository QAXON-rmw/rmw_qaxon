# Bundled QKD beta profiles

These profiles provide the two QuKayDee SAE identities used by the Qaxon
two-host beta test. They are not selected by a normal build.

A normal build selects neither identity:

```bash
colcon build --packages-select rmw_qaxon
```

Select SAE 1 on the first QKD host:

```bash
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=1
```

Select SAE 2 on the second QKD host:

```bash
colcon build --packages-select rmw_qaxon \
  --cmake-args -DQAXON_QKD_ROLE=2
```

CMake installs only the selected profile under `share/rmw_qaxon/qkd`. After
sourcing the workspace, select QKD with:

```bash
export RMW_IMPLEMENTATION=rmw_qaxon
export QAXON_SECURITY_MODE=qkd
```

Select the standard mode instead with:

```bash
export RMW_IMPLEMENTATION=rmw_qaxon
export QAXON_SECURITY_MODE=classic
```

The included SAE certificates expire on 2027-07-24. These credentials are
beta test fixtures and are not suitable for production identity provisioning.
Replace them with host-specific credentials before exposing the repository or
using it outside the beta account. Build a production profile with
`qaxon_qkd_provision` (or an explicit `QAXON_QKD_*` configuration) and set
`QAXON_QKD_REQUIRE_PRODUCTION=1` to reject the bundled beta profiles.

Pre-session QKD key-announcement/ACK/error datagrams require authentication by
default: set the same shared `QAXON_QKD_CONTROL_KEY_FILE` (mode `0600`, at
least 16 bytes) on both hosts, or configure TLS credentials so QAXON signs them.
`QAXON_QKD_ALLOW_UNAUTHENTICATED_CONTROL=1` is an explicit simulator-only
opt-out used by the interactive demo script when no key is configured.

For Docker, select the profile while building the image:

```bash
docker build -f docker/Dockerfile \
  --build-arg ROS_DISTRO=humble \
  --build-arg QAXON_QKD_ROLE=1 \
  -t rmw_qaxon:humble-qkd-sae1 .
```

Build a second image with `QAXON_QKD_ROLE=2` for the other isolated endpoint.
