# Syntecxhub Encrypted Chat App

A concurrent TCP chat application that encrypts every message with AES-256-GCM.

## Requirements

- Python 3.10 or newer
- PyCryptodome

## Setup

```powershell
cd D:\Syntecxhub\Syntecxhub_Encrypted_Chat_App
python -m pip install -r requirements.txt
python server.py --generate-key
```

Copy `chat.key` securely to every chat user. Keep it private and do not commit it.

## Run

Start the server:

```powershell
python server.py --host 127.0.0.1 --port 5000 --key chat.key --log chat.log
```

Start a client in separate terminals:

```powershell
python client.py Alice --host 127.0.0.1 --port 5000 --key chat.key
python client.py Bob --host 127.0.0.1 --port 5000 --key chat.key
```

Type a message and press Enter. Use `/quit` to disconnect.

### Run in VS Code's integrated terminal

One server and two client terminals can be opened on the same computer:

1. Open the project in VS Code.
2. Open the terminal with **Ctrl + `**.
3. In terminal 1, start the server:

   ```powershell
   cd D:\Syntecxhub\Syntecxhub_Encrypted_Chat_App
   python server.py --host 127.0.0.1 --port 5000 --key chat.key --log chat.log
   ```

4. Click the **+** button in the Terminal panel to create terminal 2, then start Alice:

   ```powershell
   cd D:\Syntecxhub\Syntecxhub_Encrypted_Chat_App
   python client.py Alice --host 127.0.0.1 --port 5000 --key chat.key
   ```

5. Click **+** again to create terminal 3, then start Bob:

   ```powershell
   cd D:\Syntecxhub\Syntecxhub_Encrypted_Chat_App
   python client.py Bob --host 127.0.0.1 --port 5000 --key chat.key
   ```

All three terminals stay on the same computer and connect through `127.0.0.1`.
Use one terminal for the server and a separate terminal for each chat user.

### Connect from another computer on your local network

Run the server on the host computer, listening on its network interfaces:

```powershell
python server.py --host 0.0.0.0 --port 5000 --key chat.key --log chat.log
```

Find that computer's local IPv4 address with `ipconfig`. Allow inbound TCP port
5000 through Windows Firewall only on a trusted private network. On each other
computer, copy the same `chat.key` securely and connect using the server
computer's local IPv4 address instead of `127.0.0.1`:

```powershell
python client.py Alice --host 192.168.1.25 --port 5000 --key chat.key
```

Replace `192.168.1.25` with the server computer's actual local IPv4 address.
Do not expose this demo server directly to the public internet.

## Security Design

- AES-256-GCM provides confidentiality and authentication.
- A cryptographically random 96-bit nonce is generated for every message.
- Each client uses the same pre-shared 256-bit key.
- The server relays encrypted packets and does not write plaintext to `chat.log`.
- The log records join/leave events and SHA-256 hashes of ciphertext rather than message text.
- TCP carries length-prefixed JSON packets containing Base64 nonce, ciphertext, and authentication tag.

## Network Key Distribution

This project uses a pre-shared key for simplicity. Distribute `chat.key` through a secure, out-of-band channel. This implementation is suitable for a local demonstration; a production system should use an authenticated key exchange or public-key protocol.

## Tests

```powershell
python -m unittest -v test_crypto.py
```
