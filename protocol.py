import json
import socket
from typing import Any


def send_packet(sock: socket.socket, packet: dict[str, Any]) -> None:
    payload = json.dumps(packet, separators=(",", ":")).encode("utf-8")
    header = len(payload).to_bytes(4, "big")
    sock.sendall(header + payload)


def receive_packet(sock: socket.socket) -> dict[str, Any] | None:
    header = recv_exact(sock, 4)
    if header is None:
        return None
    length = int.from_bytes(header, "big")
    if length > 1_048_576:
        raise ValueError("Packet exceeds maximum allowed size")
    payload = recv_exact(sock, length)
    if payload is None:
        return None
    packet = json.loads(payload.decode("utf-8"))
    if not isinstance(packet, dict):
        raise ValueError("Packet must be a JSON object")
    return packet


def recv_exact(sock: socket.socket, length: int) -> bytes | None:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            return None
        chunks.extend(chunk)
    return bytes(chunks)
