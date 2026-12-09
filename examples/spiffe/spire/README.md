# SPIRE lab: verify what a real SPIRE issues

This example starts a SPIRE 1.16.0 server and one agent in containers, registers two workloads, and checks what SPIRE issues with the library's own verifiers.
It needs Docker, and the library's dependencies installed.

```sh
bash examples/spiffe/spire/check.sh
```

The run takes about two minutes, most of it waiting for the server's next authority, and removes everything it made.
It prints one line per check and exits 1 if any check fails.

## The parts

| File | What it does |
| --- | --- |
| `check.sh` | Runs the whole lab: builds and packs the library, starts SPIRE, runs `client.mjs` and `verify.mjs`, and tears the lab down. |
| `up.sh` | Starts the server and the agent, registers the workloads and fetches their SVIDs. `up.sh --rotate` waits for the next WIT authority, and `up.sh --down` removes the containers, the volume and the network. |
| `client.mjs` | The workload's side. It reads the agent's Workload API with `connectWorkloadApi` from `@kya-os/mcp/spiffe/workload-api`, installed from the packed package with no gRPC package, and verifies the X.509-SVID, the JWT-SVID, the WIT-SVID and the bundles it is answered. |
| `verify.mjs` | The verifier's side. It verifies the JWT-SVID and the WIT-SVID with its proof, checks the binding of an agent to the workload by its deployment credential, and verifies a WIT issued after the server's authorities rotate. |
| `server.conf`, `agent.conf` | The SPIRE configuration: one trust domain, `lab.example`, with keys in memory and an agent that joins by token. |

What `up.sh` writes holds each workload's private key, so a folder it makes is `0700` and every file `0600`.
The SPIRE images and the Node image are pinned by digest.

The reference for the Workload API client is [src/integrations/spiffe/README.md](../../../src/integrations/spiffe/README.md).
