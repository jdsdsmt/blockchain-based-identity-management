# Blockchain-Based Identity Management

A minimal reference architecture for a Decentralized Identity (DID) system built on a local
EVM testnet. It deploys an `IdentityRegistry` smart contract to a local Anvil node and exposes
it through a Node.js authentication server, with an interactive client wallet and optional
k6 load testing.

Everything runs in Docker. The entire stack is one command away.

## Quick start

From the project root:

```bash
# 1. Provide the deployer private key. Anvil default account #0 ships funded, so it works out of the box:
cp .env.example .env

# 2. Build and launch every service (blockchain, deployer, redis, auth server, client wallet):
docker compose up --build -d
```

Check that everything is healthy:

```bash
docker compose ps
```

Health of the auth server (returns `{"status":"ok"}` once the contract has been deployed):

```bash
curl -s http://localhost:3000/health
```

Stop everything (and remove the persistent volumes):

```bash
docker compose down -v
```

### Running the client wallet CLI

The wallet connects to the auth server and local Anvil RPC node, and reads the deployment metadata written by the deployer.
With the stack running, invoke `wallet` commands directly via `docker exec`:

```bash
# Generate a secp256k1 keypair, persist /app/data/wallet.json, and register the DID on-chain:
docker exec did-client-wallet wallet register --metadata "CLI Wallet v1"

# Request a challenge from auth-server, sign it with the local key, verify, and store /app/data/session.json:
docker exec did-client-wallet wallet login

# Access GET /api/protected-resource using the stored session JWT:
docker exec did-client-wallet wallet fetch-resource

# Display the stored DID, address, and live on-chain registration status:
docker exec did-client-wallet wallet info
```

Or open a shell inside the wallet container:

```bash
docker exec -it did-client-wallet sh
wallet help
```

> Note: use `docker exec`, not `docker compose exec`. With Compose v5, `compose exec` does not
> resolve services built from source, while plain `docker exec` works as expected.

## Architecture

### System components

```mermaid
flowchart LR
    subgraph Client["Client Host / Container"]
        CLI["Wallet CLI\ndid-client-wallet\n(register | login | fetch-resource | info)"]
        LocalFiles[("wallet.json & session.json\n/app/data")]
    end

    subgraph Server["Auth & Resource Server (did-auth-server)"]
        AuthAPI["Auth Endpoints\nPOST /auth/challenge\nPOST /auth/verify"]
        ProtectedAPI["Protected API\nGET /api/protected-resource\n(HS256 JWT middleware)"]
    end

    subgraph Infra["Backing Services (did-net)"]
        Redis[("Redis Nonce Store\ndid-redis\n60s TTL")]
        Anvil["Anvil EVM + IdentityRegistry\ndid-blockchain"]
        Deployer["Contract Deployer\ndid-contract-deployer"]
        DeployMeta[("deployment.json\nshared volume")]
    end

    CLI <--> LocalFiles
    CLI -- "1. register DID" --> Anvil
    CLI -- "2. challenge & verify" --> AuthAPI
    CLI -- "5. Bearer JWT" --> ProtectedAPI

    AuthAPI -- "3. SET / GETDEL nonce" --> Redis
    AuthAPI -- "4. isAuthorizedSigner()" --> Anvil

    Deployer -- "forge create" --> Anvil
    Deployer -- "writes address" --> DeployMeta
    DeployMeta -. "reads address" .-> AuthAPI
    DeployMeta -. "reads address" .-> CLI

    classDef client fill:#dbeafe,stroke:#2563eb,stroke-width:1.5px,color:#0f172a
    classDef server fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#0f172a
    classDef store fill:#fef3c7,stroke:#d97706,stroke-width:1.5px,color:#0f172a
    classDef chain fill:#ede9fe,stroke:#7c3aed,stroke-width:1.5px,color:#0f172a
    classDef deploy fill:#f1f5f9,stroke:#64748b,stroke-width:1.5px,color:#0f172a

    class CLI,LocalFiles client
    class AuthAPI,ProtectedAPI server
    class Redis,DeployMeta store
    class Anvil chain
    class Deployer deploy
```

### Authentication & on-chain lookup flow

```mermaid
sequenceDiagram
    autonumber
    participant Wallet as Client Wallet CLI
    participant Server as Auth Server
    participant Redis as Redis
    participant Chain as IdentityRegistry on Anvil

    Note over Wallet,Chain: Phase 1 - On-Chain Registration
    Wallet->>Chain: register(did, signerAddress, metadata)
    Chain-->>Wallet: Transaction receipt + active DID record

    Note over Wallet,Chain: Phase 2 - Challenge-Response Login
    Wallet->>Server: POST /auth/challenge (did)
    Server->>Redis: SET challenge:nonce (32-byte CSPRNG, 60s TTL)
    Server-->>Wallet: 200 OK (nonce, expiresIn, domain, issuedAt)
    Note right of Wallet: Sign EIP-191 challenge with local secp256k1 key
    Wallet->>Server: POST /auth/verify (did, nonce, signature)
    Server->>Redis: GETDEL challenge:nonce (atomic single-use burn)
    Server->>Server: Recover signer address from EIP-191 signature
    Server->>Chain: isAuthorizedSigner(did, recoveredAddress)
    Chain-->>Server: true (DID active & signer matches)
    Server-->>Wallet: 200 OK (HS256 JWT, 15m TTL)

    Note over Wallet,Chain: Phase 3 - Protected Resource Access
    Wallet->>Server: GET /api/protected-resource (Authorization: Bearer JWT)
    Server->>Server: Verify HS256 JWT (exp, iss/aud=domain, sub=DID)
    Server-->>Wallet: 200 OK (did, resource, data)
```

## API endpoints

`did-auth-server` exposes the following HTTP endpoints on port `3000`:

| Method & Path | Purpose |
|---|---|
| `GET /health` | Readiness probe returning `{"status":"ok"}`. |
| `POST /auth/challenge` | Accepts `{"did": "..."}`, stores a 32-byte CSPRNG nonce in Redis (`60s` TTL), and returns `{ nonce, expiresIn, domain, issuedAt }`. |
| `POST /auth/verify` | Accepts `{ did, nonce, signature }`, atomically consumes the nonce (`GETDEL`), recovers the EIP-191 signer, verifies `IdentityRegistry.isAuthorizedSigner(did, signer)`, and issues an `HS256` JWT (`15m` TTL). |
| `GET /api/protected-resource` | Protected sample endpoint guarded by `authMiddleware`; requires a valid `Authorization: Bearer <token>` JWT bound to `AUTH_DOMAIN` and a valid DID `sub`. |

## Containers

| Container | Service | Image | Purpose |
|---|---|---|---|
| `did-blockchain` | blockchain | `ghcr.io/foundry-rs/foundry:latest` | Local EVM testnet running **Anvil** on port 8545. |
| `did-contract-deployer` | contract-deployer | `ghcr.io/foundry-rs/foundry:latest` | One-shot deployer. Compiles and deploys `IdentityRegistry.sol` to Anvil via `deploy.sh`, writing contract metadata to `deployment.json`. Exits on success. |
| `did-redis` | redis | `redis:7-alpine` | Nonce store used for single-use challenge replay prevention. |
| `did-auth-server` | auth-server | built from `./server` | Node.js/Express service exposing `/health`, `/auth/challenge`, `/auth/verify`, and `/api/protected-resource`. Connects to Redis, Anvil RPC, and `deployment.json`. |
| `did-client-wallet` | client-wallet | built from `./client` | TypeScript CLI wallet invoked via `docker exec` (`register`, `login`, `fetch-resource`, `info`). |
| `...benchmarks-1` (test profile) | benchmarks | `grafana/k6:latest` | Optional load test against the auth server. Only runs with the `test` profile. |

## Project layout

```
.
├── contracts/                  # Solidity + Foundry smart contracts
│   ├── deploy.sh               # Automated Forge deployer writing deployment.json
│   ├── foundry.toml
│   ├── src/IdentityRegistry.sol
│   └── test/IdentityRegistry.t.sol
├── server/                     # Auth & protected resource server (Express)
│   ├── Dockerfile
│   ├── package.json
│   ├── src/
│   │   ├── index.js
│   │   ├── challenge.js
│   │   ├── verify.js
│   │   ├── authMiddleware.js
│   │   └── protected.js
│   └── test/
├── client/                     # CLI client wallet (TypeScript)
│   ├── Dockerfile
│   ├── package.json
│   ├── tsconfig.json
│   ├── src/
│   │   ├── index.ts
│   │   ├── auth.ts
│   │   ├── config.ts
│   │   ├── keyfile.ts
│   │   ├── registry.ts
│   │   ├── session.ts
│   │   └── storage.ts
│   └── test/
├── tests/                      # Automated security & load tests
│   ├── package.json
│   ├── security_suite.js       # Live adversarial security verification suite
│   └── k6/
│       └── auth_load_test.js
├── docker-compose.yaml
└── .env.example
```

## Adversarial security test suite

With the Docker Compose stack running (`docker compose up --build -d` and `/health` returning `ok`), run the live adversarial security suite in [tests/security_suite.js](tests/security_suite.js) from the host:

```bash
cd tests
npm install
npm test
```

> Note: the full suite takes a little over a minute because it waits for the 60-second challenge nonce TTL to expire. To skip the expiry wait during quick iteration:
>
> ```bash
> SKIP_EXPIRY=1 npm test
> ```

What the suite verifies against the live stack (Anvil, `IdentityRegistry`, Redis, and `auth-server`):

1. **Baseline:** Newly registered DID logs in (`200`), accesses `/api/protected-resource` with the returned JWT (`200`), and is denied when the token is missing or tampered (`401`).
2. **Altered signature & MITM relay:** Rejects signatures with a flipped byte in `r` or `v`, signatures over a modified nonce, and signatures bound to a different domain (`401`).
3. **Invalid key:** Rejects challenges signed by an unregistered keypair, another user's key, or an unregistered DID (`401`).
4. **Replay & cross-DID reuse:** Rejects resubmission of an already-verified `{ did, nonce, signature }` payload and attempts to use another DID's nonce (`401`).
5. **Expired nonce:** Rejects a valid signature submitted after the 60-second Redis TTL elapses (`401`).

Optional environment overrides for `tests/security_suite.js`: `AUTH_SERVER_URL` (default `http://localhost:3000`), `RPC_URL` (default `http://localhost:8545`), `CONTRACT_ADDRESS`, `DEPLOYMENT_FILE`, `EXPIRY_WAIT_SECONDS` (default `62`), and `SKIP_EXPIRY`.

### Unit and smart-contract tests (optional)

```bash
# Auth server unit tests
cd server && npm install && npm test

# Client wallet unit tests
cd client && npm install && npm test

# Smart contract tests (requires Foundry locally and the forge-std submodule)
git submodule update --init --recursive
cd contracts && forge test
```

> Note: `contracts/test/IdentityRegistry.t.sol` depends on the `contracts/lib/forge-std` git submodule. If you cloned without `--recurse-submodules`, run `git submodule update --init --recursive` before `forge test`. If you downloaded a GitHub source ZIP (which omits git submodules), `forge test` will fail with `Source "forge-std/Test.sol" not found` unless `contracts/lib/forge-std` is populated, while `docker compose up --build -d` still succeeds because `IdentityRegistry.sol` does not import `forge-std`.

## Load testing (optional)

The k6 benchmark runs behind a Compose **profile** so it doesn't start with the default stack.
Start the base stack first, then run the test:

```bash
docker compose up --build -d                          # start base stack
docker compose --profile test up                      # run the k6 load test
docker compose --profile test down                    # stop the k6 container
```

The test targets the auth server's `/health` endpoint, spins up 5 virtual users for 30 seconds,
and exits when it finishes.

## Configuration

- The contract deployer reads `PRIVATE_KEY` from your `.env` file (see `.env.example`).
  This is the well-known Anvil default account #0, which is funded by Anvil itself and is safe
  to use on a local testnet. **Replace it with a key you generate before any non-local use.**
- The private key is passed to the deployer as an **environment variable**, never in the process
  command line. `.env` is git-ignored — never commit it.
- Environment variables for `auth-server`: `PORT`, `RPC_URL`, `REDIS_URL`, `DEPLOYMENT_FILE`, `AUTH_DOMAIN` (defaults to `auth-server`), and `JWT_SECRET` (if unset, a random 32-byte secret is generated at startup, which invalidates active tokens across restarts).
- Environment variables for `client-wallet`: `AUTH_SERVER_URL`, `RPC_URL`, `DEPLOYMENT_FILE`, `KEYFILE_PATH`, and `SESSION_PATH`.

## Core deliverables vs. limitations & future extensions

### Core deliverables (implemented)

- `IdentityRegistry.sol` on-chain DID registry (`register`, `rotateSigner`, `updateMetadata`, `transferOwnership`, `revoke`, `resolve`, `isAuthorizedSigner`).
- Challenge-response authentication server (`POST /auth/challenge`, `POST /auth/verify`) with Redis single-use nonce storage (`GETDEL`, 60s TTL), domain binding, EIP-191 signature recovery, and `HS256` JWT issuance (`15m` TTL).
- JWT authentication middleware (`authMiddleware`) protecting `GET /api/protected-resource`.
- TypeScript CLI client wallet (`register`, `login`, `fetch-resource`, `info`).
- Containerized Docker Compose stack and automated adversarial security suite (`tests/security_suite.js`).

### Known limitations

- **Local ephemeral testnet:** `did-blockchain` runs Anvil without persistent block storage across container recreation, and `wallet register` calls `anvil_setBalance` to self-fund gas—which works only on Anvil and not on public EVM networks.
- **Development secrets & plaintext local keys:** `.env.example` uses Anvil's public default account `#0` key, `JWT_SECRET` defaults to an ephemeral per-run secret when unset, and the CLI stores the raw secp256k1 private key and JWT in `0600` JSON files (`wallet.json`, `session.json`) without passphrase encryption.
- **Unencrypted local HTTP:** Services communicate over plain HTTP on the local Docker bridge network; production deployment requires a TLS-terminating reverse proxy.
- **Stateless JWT window:** Once issued, an `HS256` JWT remains valid until its 15-minute `exp` claim even if the DID is revoked or its signer is rotated on-chain mid-session, because `authMiddleware` verifies the JWT without re-querying the contract on every API call.
- **Partial CLI lifecycle coverage:** `IdentityRegistry.sol` implements `rotateSigner`, `updateMetadata`, `transferOwnership`, and `revoke`, whereas the `wallet` CLI currently exposes `register`, `login`, `fetch-resource`, and `info`.
- **No HTTP rate limiting:** `/auth/challenge` and `/auth/verify` rely on Redis TTLs and single-use nonces without IP or per-DID rate limiting.

### Optional future extensions (out of core scope)

- **Zero-Knowledge Proofs (ZKPs):** Privacy-preserving credential/attribute verification so clients can prove authorization without revealing their DID or public address.
- **Browser extension / Web3 wallet integration:** EIP-1193 wallet support (e.g., MetaMask) as a browser frontend alongside the CLI wallet.
- **Key lifecycle CLI & hardened key management:** CLI commands for `rotateSigner` and `revoke`, passphrase-encrypted keystores or hardware wallet signing, TLS termination, and token revocation/introspection.

## Notes

- The `contract-deployer` is a one-shot service: it deploys the contract, writes `deployment.json`,
  and exits successfully. To redeploy, bring the stack down and up again (`docker compose down -v && docker compose up --build -d`).

## Contributions

### Jordan Dooley

- Initialized repository, Docker Compose stack (`docker-compose.yaml`), and project documentation (`README.md`, architecture diagrams, and demo runbook).
- Built and integrated the automated smart contract deployment pipeline (`contracts/deploy.sh` and `contract-deployer` service).
- Implemented the TypeScript CLI client wallet (`client/`), including secp256k1 keypair generation, on-chain DID registration, `login` challenge-signing, `fetch-resource`, `info`, and unit tests.
- Implemented DID-bound `HS256` JWT authentication middleware (`server/src/authMiddleware.js`) and the protected sample API (`server/src/protected.js` — `GET /api/protected-resource`) with unit tests.

### Maddie Hartel

- Implemented the `IdentityRegistry.sol` smart contract (`register`, `rotateSigner`, `updateMetadata`, `transferOwnership`, `revoke`, `resolve`, `isAuthorizedSigner`) and Foundry unit tests (`contracts/test/IdentityRegistry.t.sol`).
- Implemented the challenge generation endpoint (`POST /auth/challenge` in `server/src/challenge.js`) with CSPRNG nonces, domain binding, and Redis TTL replay protection, plus unit tests.
- Implemented the signature verification and JWT issuance endpoint (`POST /auth/verify` in `server/src/verify.js`) with atomic `GETDEL` nonce consumption, EIP-191 signer recovery, and on-chain `IdentityRegistry` lookup, plus unit tests.
- Built the automated adversarial security verification suite (`tests/security_suite.js`) covering baseline auth, tampered signatures/MITM domain, invalid/unregistered keys, replay/cross-DID attacks, and expired nonces.

