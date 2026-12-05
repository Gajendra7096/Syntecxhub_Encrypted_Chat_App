import argparse
import socket
import threading

from crypto_utils import decrypt_message, encrypt_message, load_key
from protocol import receive_packet, send_packet


def receive_messages(sock: socket.socket, key: bytes) -> None:
    try:
        while True:
            packet = receive_packet(sock)
            if packet is None:
                print("\nDisconnected from server.")
                return

            packet_type = packet.get("type")
            if packet_type == "error":
                print(f"\nServer error: {packet['message']}")
            elif packet_type == "system":
                print(f"\n{packet['message']}")
            elif packet_type == "message":
                try:
                    text = decrypt_message(key, packet)
                    print(f"\n{packet.get('sender', 'unknown')}: {text}")
                except (ValueError, KeyError):
                    print("\n[Warning: unable to authenticate/decrypt message]")
    except (ConnectionResetError, OSError, ValueError):
        print("\nConnection closed.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypted TCP chat client")
    parser.add_argument("name")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--key", default="chat.key")
    args = parser.parse_args()

    key = load_key(args.key)
    with socket.create_connection((args.host, args.port), timeout=10) as sock:
        sock.settimeout(None)
        send_packet(sock, {"type": "join", "name": args.name})
        threading.Thread(
            target=receive_messages,
            args=(sock, key),
            daemon=True,
        ).start()

        print("Connected. Type /quit to exit.")
        while True:
            try:
                text = input("> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not text:
                continue
            if text == "/quit":
                break
            packet = encrypt_message(key, text)
            packet["type"] = "message"
            send_packet(sock, packet)


if __name__ == "__main__":
    main()
