"""
Low-level framing helpers for sending length-prefixed blobs over a TCP socket.

Every frame on the wire is: [4-byte big-endian length][payload bytes].
This matches the build_message output (which already prefixes a 4-byte length)
and lets the receiver and the MITM proxy read exactly one message at a time.
"""

import struct


def send_frame(sock, frame_with_len: bytes):
    """frame_with_len already starts with its own 4-byte length prefix
    (as produced by secure_message.build_message). Just send it all."""
    sock.sendall(frame_with_len)


def recv_exactly(sock, n: int) -> bytes:
    """Read exactly n bytes or raise ConnectionError if the peer closes."""
    chunks = []
    got = 0
    while got < n:
        chunk = sock.recv(n - got)
        if not chunk:
            raise ConnectionError("Peer closed the connection")
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def recv_frame(sock) -> bytes:
    """Read one full frame. Returns the frame WITHOUT the outer 4-byte length
    (i.e. the bytes you pass to secure_message.parse_message)."""
    (length,) = struct.unpack(">I", recv_exactly(sock, 4))
    return recv_exactly(sock, length)
