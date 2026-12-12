# Ephemeral Chat

One-to-one real-time chat. Claim a username + PIN, send a request to `@someone`,
they accept, you chat. When the chat ends, everything is gone.

## What is stored

Only one SQLite table (`users.db`): `username`, `pin_hash` (bcrypt), `created_at`.
No messages, no history, no media. Online users, requests, rooms and messages
live only in server RAM and are discarded on end/disconnect/restart.

## Run

Requires Node 22.13+ (uses built-in `node:sqlite`).

    npm install
    npm start          # http://localhost:3000
    npm test           # end-to-end test

Open two browser windows (one normal, one private), register two usernames,
and connect them.

## Environment variables

- `PORT` (default 3000)
- `JWT_SECRET` (set a long random string in production)
- `DB_PATH` (default `./users.db`)

## Behavior

- Username: 3-20 letters/numbers/underscore, case-insensitive unique.
- 5 failed logins per IP+username locks login for 10 minutes.
- One active session per username (a new login kicks the old one).
- A user in a chat is "busy"; no third party can join.
- End Chat, closing the tab, or disconnecting destroys the room for both sides.

## Deploying

Put it behind HTTPS (Render, Railway, Fly, or Caddy/nginx) so WebSockets run over WSS.
Use a single server instance: online users and rooms are in that process's RAM.
If you later scale to multiple instances, move the RAM maps to Redis with the
Socket.io Redis adapter.

## Encryption (Post-Quantum E2EE)

Every chat session establishes an ephemeral **Post-Quantum End-to-End Encrypted** channel in the browser before any message can be sent:

- **Key Exchange**: Hybrid **X-Wing (`ML-KEM-768` [NIST FIPS 203] + `X25519`)** via `@noble/post-quantum`.
- **Key Derivation**: **HKDF-SHA256** bound to the ephemeral `roomId`.
- **Message Cipher**: **AES-256-GCM** (Web Crypto API) with a fresh 96-bit random IV per message and sequence-bound AAD (`roomId | sender | seq`) to prevent replay/reordering.
- **Safety Code**: Both peers see a shared transcript fingerprint in the chat header to verify no MITM.
- **Zero-Knowledge Relay**: The server only relays `pqc_pubkey`, `pqc_kem_ct`, and encrypted `{ iv, ct, seq }` payloads; it never sees plaintext messages. Keys and messages are wiped when the chat ends.
