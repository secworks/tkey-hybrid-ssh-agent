# tkey-hybrid-ssh-agent

Prototype SSH agent for Tillitis TKey using ML-DSA-87 and ECDSA P-384.
The agent exposes one `ssh-mldsa87-p384` identity. TKey performs both
signature operations after a single touch per signing request.

## Build and test

Use Go 1.25 or later on a system with Unix-domain sockets.

```sh
make
make test
```

The build verifies the SHA-256 of the embedded
[tkey-hybrid-signer device image](cmd/tkey-hybrid-ssh-agent/device-app/README.md).
The software test uses OpenSSH 10.7p1 public regression fixtures to
check the agent's public key and signature wire encodings. It exercises
listing and signing over an agent connection with a simulated device.

## Run

Reconnect TKey to start it in loader mode, then run:

```sh
agent_dir=$(mktemp -d)
./build/tkey-hybrid-ssh-agent -agent-path "$agent_dir/agent.sock"
```

Leave the agent running. In a second terminal, set `SSH_AUTH_SOCK` to
the socket path printed by the agent. With OpenSSH 10.7 or later:

```sh
ssh-add -L > hybrid.pub
ssh -o IdentitiesOnly=yes -i hybrid.pub user@host
```

The server must support `ssh-mldsa87-p384` and have the exported public
key in `authorized_keys`. Touch TKey when it flashes green.

The agent loads the embedded app at startup with the USS prefix
`tkey-hybrid-ssh-agent:v1:mldsa87-p384` and a zero-byte separator.
`-uss-file FILE` appends the file's raw bytes. Reconnect TKey before
restarting the agent so it can load its SSH identity. The same running
agent can handle multiple signing requests. Use `-device` to select
a serial port when automatic detection is ambiguous.
