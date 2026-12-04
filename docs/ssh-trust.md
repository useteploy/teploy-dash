# Dash SSH trust and service keys

Create a dedicated Ed25519 service key on each Dash deployment host. Use a
separate Dash instance and key for each managed host if your isolation policy
requires one identity per target. A fleet Dash instance uses its configured
service identity for the servers assigned to that instance. Keep personal
SSH keys and agent sockets outside the container.

1. Create `/deployments/dash/volumes/ssh-key` on the Dash deployment host with
   mode 0700. As the account that owns that directory, generate a key with
   `ssh-keygen -t ed25519 -f /deployments/dash/volumes/ssh-key/id_ed25519`.
   Use mode 0600 for the private key. For unattended startup with the mounted
   key, provision an unencrypted dedicated key and restrict access to the
   deployment host and management network.
2. On each managed host, install only the public key in the authorized keys
   of the Dash service account. Limit that account to the permissions needed
   for the Dash operations it will run. Set the host and user in Dash's
   `/root/.teploy/servers.yml`.
3. Obtain the server's public host keys and SHA-256 fingerprints from its
   console or an authenticated inventory. If you collect candidates with
   `ssh-keyscan -p PORT HOST`, compare each fingerprint using
   `ssh-keygen -lf candidate -E sha256` before adding it to `known_hosts`.
   Enroll the exact hostname or IP used by Dash and use
   `[host]:port` for nonstandard ports. Install the authenticated entries
   in the deployment host's `ssh-key/known_hosts` before starting Dash.
   Update the file atomically and keep it readable by the container user.

The template mounts `ssh-key` read-only at `/root/.ssh`. Both Dash and its
delegated Teploy commands use `/root/.ssh/known_hosts`. Keep the key and
enrolled trust store in this volume. Dash still writes state to
`/var/teploy-dash` and configuration to `/root/.teploy`.
Port 3456 binds to loopback by default. Reach it over an authenticated
management tunnel, or set `bind` to the deployment host's management IP.

Production Dash image releases must pin the first signed strict-capable
teploy-cli release (`v0.1.57` or later) and its independently verified archive
SHA-256 for each architecture. Set the release repository variables
`TEPLOY_CLI_VERSION`, `TEPLOY_CLI_SHA256_AMD64` and
`TEPLOY_CLI_SHA256_ARM64` to those pins. For a direct Docker build, pass
`--build-arg TEPLOY_VERSION=TAG` and `--build-arg TEPLOY_SHA256=HEX`.
For a local staging build, package a compiled Linux `teploy` at the root of a
tar.gz named `teploy.tar.gz` and pass `--build-context teploy-input=DIR`
with the same digest arg.
Both Dockerfiles verify the archive before extraction and assert
`teploy version --ssh-strict` during build. Dash also checks the installed CLI
at startup and before delegation, and sets `TEPLOY_SSH_STRICT=1` on each call.

The Dash integration test compiles the adjacent `teploy-cli` checkout and uses
a loopback SSH server. Set `TEPLOY_TEST_CLI_SOURCE` for another checkout and
`TEPLOY_TEST_LEGACY_CLI` to an absolute path to a legacy CLI (such as
`v0.1.56`) to also test legacy rejection. CI provisions both fixtures from
`ci/strict-cli.pin` and fails closed if either is missing.

## Break glass after a host-key change

Pause Dash actions for the affected host. Use the managed host's console or
another authenticated channel to confirm the incident or planned change.
Compare the new fingerprint with that independently obtained value. Replace
only that host's affected entries in the deployment host's `known_hosts`,
preserving the other hosts, and record the old and new fingerprints.

From the Dash deployment host, verify with the enrolled store before resuming
actions.

```sh
ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=yes \
  -o GlobalKnownHostsFile=none \
  -o UserKnownHostsFile=/deployments/dash/volumes/ssh-key/known_hosts \
  -i /deployments/dash/volumes/ssh-key/id_ed25519 -p PORT USER@HOST true
```

A successful Dash host check and delegated read-only operation complete the
recovery. For a compromised service key, revoke the corresponding public key
on every affected host before provisioning a replacement.
