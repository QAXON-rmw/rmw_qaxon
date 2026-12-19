# Bundled qaxon-rustls

Qaxon includes the `qaxon-rustls` fork as a Git subtree under
`third_party/qaxon-rustls`. The imported snapshot is commit
`545f1f6d2ca6d32e0daa3c0683998ab6e4c63b37`, based on rustls 0.23.40, and adds
the narrow TLS 1.3 external-PSK API required by QKD mode, including
`psk_dhe_ke` support combining the external PSK with an ephemeral hybrid
X25519+ML-KEM-768 key share.

Cargo applies the local fork through the `[patch.crates-io]` entry in
`qaxon_core/Cargo.toml`. A normal clone of Qaxon therefore contains the complete
fork; no second clone or SSH deploy key is needed.

## Updating the fork

Develop rustls changes in the upstream `qaxon-rustls` repository first. Then,
from the Qaxon repository, import the reviewed commit:

```bash
git remote add qaxon-rustls ssh://git@github.com/ssancd03/qaxon-rustls.git
git fetch qaxon-rustls
git subtree pull --prefix=third_party/qaxon-rustls qaxon-rustls main --squash
```

Review the resulting upstream commit before merging it. After updating, run
the Rust and ROS test suites, and commit the subtree update together with the
lockfile.
