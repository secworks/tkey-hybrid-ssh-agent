# OpenSSH hybrid authentication on physical TKey

The prototype agent loaded its embedded hybrid device app on a physical
TKey in loader mode, using the agent's USS prefix and a one-time user USS.

A temporary OpenSSH 10.7p2 server listened on loopback with an ephemeral
Ed25519 host key. It allowed only `ssh-mldsa87-p384` for user authentication
and used the composite public key exported by the agent.

One touch authorized both component signatures on the TKey. The server
logged `Accepted publickey` for `MLDSA87-P384`, and the remote test command
returned `HYBRID_SSH_LOGIN_OK`.

The test agent and server were stopped, and the one-time USS and temporary
host private key were deleted.
