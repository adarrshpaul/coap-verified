from typing import List, Optional, Tuple

Options = List[Tuple[int, bytes]]
RawRequest = Tuple[int, List[str], List[str], Options, bytes]
Peer = Tuple[str, int]

def accept(
    data: bytes, http: bool, recognize: List[int]
) -> Tuple[str, Optional[bytes], Optional[RawRequest]]: ...
def respond(
    request: bytes,
    http: bool,
    recognize: List[int],
    code: int,
    options: Options,
    payload: bytes,
    message_id: int,
) -> bytes: ...
def encode(
    msg_type: int, code: int, message_id: int, token: bytes, options: Options, payload: bytes
) -> bytes: ...
def decode(data: bytes) -> Tuple[int, int, int, bytes, Options, bytes]: ...

class UdpEndpoint:
    def __init__(self, secret: int, recognize: List[int], max_body: int, verify_addresses: bool) -> None: ...
    def receive(
        self, peer: Peer, data: bytes, now: int
    ) -> Tuple[str, Optional[bytes], Optional[RawRequest], int]: ...
    def complete(
        self, id: int, code: int, options: Options, payload: bytes, now: int
    ) -> Optional[Tuple[Peer, bytes]]: ...
    def observers(self) -> List[Tuple[int, RawRequest]]: ...
    def notify(
        self, id: int, code: int, options: Options, payload: bytes, now: int
    ) -> Optional[Tuple[Peer, bytes]]: ...
    def next_deadline(self) -> Optional[int]: ...
    def poll(self, now: int) -> List[Tuple[Peer, bytes]]: ...
