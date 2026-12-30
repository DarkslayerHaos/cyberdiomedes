# Cyber Diomedes

Cyber Diomedes is a small end-to-end encrypted console chat written in C++20. A relay server delivers packets between clients and cannot read them. There is no chat history: messages live on screen and disappear when you close the client.

It is a learning and hobby project, not production software, and it has not been independently audited.

## How it works

The project builds two programs:

- **`diomedes-server`**: a relay. It authenticates clients, tracks who is online and forwards packets. It stores nothing on disk.
- **`diomedes-client`**: owns your identity and contacts, and does all the chat cryptography.

Your **ID** is the first 128 bits of the SHA-256 hash of your ML-DSA public key. Nicknames are only labels.

All traffic between client and server goes through TLS 1.3. The server creates a self-signed certificate on first run, and clients trust it only by its SHA-256 fingerprint. TLS hides IDs, nicknames and keys from the network; end-to-end encryption hides messages from the server.

### Login

1. The client sends its ML-DSA public key.
2. The server replies with a random 32-byte challenge.
3. The client signs it, and the server verifies the signature.

### Chat

1. `/chat` sends a signed request with a fresh ML-KEM public key.
2. The other client checks that the key matches the ID and that the signature is valid.
3. `/accept` encapsulates a secret and returns it, signed.
4. Both sides derive one key per direction with HKDF-SHA512.
5. Messages are sent with XChaCha20-Poly1305 and a counter that rejects replays.

Session keys are wiped when the chat ends.

## Cryptography

| Purpose | Algorithm |
|---|---|
| Identity and signatures | ML-DSA-87 (OpenSSL) |
| Key encapsulation | ML-KEM-1024 (OpenSSL) |
| Key derivation | HKDF-SHA512 (OpenSSL) |
| Messages and profile | XChaCha20-Poly1305 (libsodium) |
| Password hashing | Argon2id (libsodium) |
| Transport | TLS 1.3, ML-DSA-87 certificate, X25519MLKEM768 key exchange (OpenSSL) |

## Requirements

- C++20 compiler (developed with `g++` on MSYS2 `ucrt64`)
- OpenSSL 3.5 or newer
- libsodium
- Asio (standalone)

```sh
pacman -S mingw-w64-ucrt-x86_64-{gcc,make,openssl,libsodium,asio}
```

## Building

```sh
make
```

## Usage

Start the server, then one client per user:

```sh
./diomedes-server
./diomedes-client
```

On first use, the client asks for a password and creates your profile. Share your ID with your contacts through a channel you trust.

| Command | Description |
|---|---|
| `/id` | Show your ID |
| `/add <nick> <id>` | Save a contact |
| `/remove <nick>` | Delete a contact |
| `/contacts` | List contacts and who is online |
| `/chat <nick\|id>` | Ask someone to chat |
| `/requests` | List pending chat requests |
| `/accept [n\|nick\|id]` | Accept a request |
| `/deny [n\|nick\|id]` | Decline a request |
| `/cancel` | Stop waiting for an answer |
| `/leave` | Leave the current chat |
| `/block [n\|nick\|id]` | Ignore someone |
| `/unblock <nick\|id>` | Undo a block |
| `/private on\|off` | Accept requests from contacts only |
| `/help` | List commands |
| `/quit` | Exit |

`n` is the number shown in `/requests` and `nick` is one of your contacts. The argument can be omitted when there is only one pending request. Up to 20 requests can be pending.

The client runs full screen. Use the arrow keys, `Home`, `End` and `Delete` to edit, and `PageUp`/`PageDown` to scroll the chat. Messages are cleared when the chat ends.

## Configuration

Both files are created next to the executable on first run.

`server.ini`:

```ini
[network]
bind = 127.0.0.1
port = 5000

[limits]
max_connections = 256
max_per_ip = 2
rate_limit = 50
```

Use `bind = 0.0.0.0` on a LAN or VPS. `max_per_ip = 0` disables the per-address limit.

`client.ini`:

```ini
host = 127.0.0.1
port = 5000
fingerprint = AA:BB:CC:...
```

Copy the fingerprint from `fingerprint.txt` or from the server panel. If it is missing or does not match, the client sends nothing and exits.

### Server files

On first run the server creates `server.crt`, `server.key` and `fingerprint.txt` next to the executable. Never share or commit `server.key`. To replace the certificate, delete the three files, restart the server and send the new fingerprint to your users.

### Inviting someone

Send them `diomedes-client` and a `client.ini` with your public host, port and fingerprint, through a channel you trust. They do not need any server file.

### Testing over the internet with ngrok

Run `ngrok tcp 5000` next to the server, then put the host and port it shows into each `client.ini`. All clients reach the server from the same local address, so set `max_per_ip = 0`.

## Profile

Your private key, contacts, block list and settings are stored encrypted in:

- Windows: `%APPDATA%\CyberDiomedes\<nick>.bin`
- Linux: `~/.cyberdiomedes/<nick>.bin`

There is no password recovery. If you lose the file or the password, you need a new ID.

## Server limits

256 connections, 2 per IP address by default, 50 packets per second per connection, 64 KiB per packet and a 60 second idle timeout. Logs go to the screen only and contain no IDs or IP addresses.

## Security notes

- **Verify IDs.** Encryption only protects you if the ID you added really belongs to that person.
- **Metadata is visible.** The server operator can see who talks to whom. A network observer cannot see IDs or content, but still sees IP addresses, timing and packet sizes.
- **Endpoints matter.** A compromised computer can read messages, and the other person can always copy them.
- **Not audited.** Do not rely on it for sensitive communication.

Cyber Diomedes is provided as-is, without guarantees of maintenance, security or fitness for any particular purpose.
