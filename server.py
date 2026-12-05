import argparse
import hashlib
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

from crypto_utils import create_key, load_key, save_key
from protocol import receive_packet, send_packet


clients: dict[str, socket.socket] = {}
clients_lock = threading.Lock()


def log_event(log_path: Path, event: str) -> None:
    timestamp = datetime.now(timezone.utc).isoformat()
    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(f"{timestamp} {event}\n")


def broadcast(packet: dict, sender: str, log_path: Path) -> None:
    envelope = dict(packet)
    envelope["sender"] = sender
    encrypted_bytes = envelope["ciphertext"].encode("ascii")
    digest = hashlib.sha256(encrypted_bytes).hexdigest()
    log_event(log_path, f'MESSAGE sender={sender} ciphertext_sha256={digest}')

    with clients_lock:
        recipients = list(clients.items())

    stale = []
    for name, sock in recipients:
        try:
            send_packet(sock, envelope)
        except (OSError, BrokenPipeError):
            stale.append(name)

    for name in stale:
        remove_client(name)


def remove_client(name: str) -> None:
    with clients_lock:
        sock = clients.pop(name, None)
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def handle_client(sock: socket.socket, address: tuple[str, int], log_path: Path) -> None:
    name = "unknown"
    try:
        registration = receive_packet(sock)
        if not registration or registration.get("type") != "join":
            send_packet(sock, {"type": "error", "message": "First packet must be join"})
            return

        name = str(registration.get("name", "")).strip()[:24]
        if not name:
            send_packet(sock, {"type": "error", "message": "Name cannot be empty"})
            return

        with clients_lock:
            if name in clients:
                send_packet(sock, {"type": "error", "message": "Name is already in use"})
                return
            clients[name] = sock

        log_event(log_path, f"JOIN name={name} address={address[0]}:{address[1]}")
        send_packet(sock, {"type": "system", "message": f"Welcome, {name}"})

        while True:
            packet = receive_packet(sock)
            if packet is None:
                break
            if packet.get("type") != "message":
                continue
            if not all(field in packet for field in ("nonce", "ciphertext", "tag")):
                send_packet(sock, {"type": "error", "message": "Invalid encrypted message"})
                continue
            broadcast(packet, name, log_path)
    except (ConnectionResetError, OSError, ValueError) as exc:
        log_event(log_path, f"ERROR name={name} detail={type(exc).__name__}")
    finally:
        remove_client(name)
        if name != "unknown":
            log_event(log_path, f"LEFT name={name}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypted TCP chat server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--key", default="chat.key")
    parser.add_argument("--log", default="chat.log")
    parser.add_argument("--generate-key", action="store_true")
    args = parser.parse_args()

    key_path = Path(args.key)
    if args.generate_key:
        save_key(key_path, create_key())
        print(f"Generated shared key: {key_path}")

    if not key_path.exists():
        raise SystemExit(f"Key file not found: {key_path}. Use --generate-key first.")

    key = load_key(key_path)
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((args.host, args.port))
        server.listen()
        print(f"Encrypted chat server listening on {args.host}:{args.port}")
        print(f"Shared key: {key_path}")

        while True:
            sock, address = server.accept()
            thread = threading.Thread(
                target=handle_client,
                args=(sock, address, log_path),
                daemon=True,
            )
            thread.start()


if __name__ == "__main__":
    main()
