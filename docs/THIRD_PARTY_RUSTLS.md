# Bundled rustls-qaxon

QAXON includes the `rustls-qaxon` fork as a Git subtree under
`third_party/rustls-qaxon`. The imported snapshot is commit
`545f1f6d2ca6d32e0daa3c0683998ab6e4c63b37`, based on rustls 0.23.40, and adds
the narrow TLS 1.3 external-PSK API required by QKD mode.

Cargo applies the local fork through the `[patch.crates-io]` entry in
`qaxon_core/Cargo.toml`. A normal clone of QAXON therefore contains the complete
fork; no second clone or SSH deploy key is needed.

## Updating the fork

Develop rustls changes in the upstream `rustls-qaxon` repository first. Then,
from the QAXON repository, import the reviewed commit:

```bash
git remote add rustls-qaxon ssh://git@github.com/ssancd03/rustls-qaxon.git
git fetch rustls-qaxon
git subtree pull --prefix=third_party/rustls-qaxon rustls-qaxon main --squash
```

Review the resulting upstream commit before merging it. After updating, run
the Rust and ROS test suites, and commit the subtree update together with the
lockfile.
