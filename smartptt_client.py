"""
SmartPTT Radioserver Monitoring Client (Pure Python, Zero External Dependencies).

Implements the exact WCF net.tcp protocol stack observed in SmartPTT Enterprise:
  - Transport: TCP (net.tcp://<host>:<port>/RS)
  - Framing:   MC-NMF (.NET Message Framing Protocol, Duplex Mode, Binary Session Encoding 0x08)
  - Encoding:  MC-NBFX / MC-NBFSE (.NET Binary Format XML with In-Band String Table)
  - Session:   WS-ReliableMessaging (CreateSequence, Sequence, SequenceAcknowledgement, AckRequested)
  - Service:   IRadioService (InitState, SendMessage, ReceiveMessage)
  - Payload:   SmartPTT JSON messages (server_objects:0, monitoring:0)
"""

import json
import socket
import struct
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Low-level MC-NMF & MC-NBFX encoding helpers
# ---------------------------------------------------------------------------

def encode_mbint(value: int) -> bytes:
    """Encode a non-negative integer as a 7-bit MultiByteInt31 (LEB128)."""
    if value < 0:
        raise ValueError("MultiByteInt31 cannot be negative")
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def read_mbint_from_stream(recv_exact: Callable[[int], bytes]) -> int:
    """Read a MultiByteInt31 directly from a byte stream."""
    val = 0
    shift = 0
    while True:
        b = recv_exact(1)[0]
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val
        shift += 7


def read_mbint_from_bytes(buf: bytes, pos: int) -> Tuple[int, int]:
    """Read a MultiByteInt31 from a bytes buffer starting at pos."""
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def encode_dict_table(strings: List[str]) -> bytes:
    """Encode the MC-NBFSE in-band string table header for a SizedEnvelopeRecord."""
    if not strings:
        return b"\x00"
    table = bytearray()
    for s in strings:
        b = s.encode("utf-8")
        table.extend(encode_mbint(len(b)))
        table.extend(b)
    return encode_mbint(len(table)) + bytes(table)


def encode_str_with_end(text: str) -> bytes:
    """Encode a UTF-8 string followed by closing the parent XML element (MC-NBFX)."""
    b = text.encode("utf-8")
    n = len(b)
    if n == 0:
        return b"\xa9"  # EmptyTextWithEndElement
    if n <= 0xFF:
        return bytes([0x99, n]) + b  # Chars8TextWithEndElement
    if n <= 0xFFFF:
        return b"\x9a" + struct.pack("<H", n) + b + b"\x01"  # Chars16Text + EndElement
    return b"\x9c" + struct.pack("<I", n) + b + b"\x01"  # Chars32Text + EndElement


def encode_int_with_end(val: int) -> bytes:
    """Encode an integer element text with EndElement (MC-NBFX)."""
    if val == 0:
        return b"\x81"  # ZeroTextWithEndElement
    if val == 1:
        return b"\x83"  # OneTextWithEndElement
    if -128 <= val <= 127:
        return b"\x89" + struct.pack("<b", val)  # Int8TextWithEndElement
    if -32768 <= val <= 32767:
        return b"\x8b" + struct.pack("<h", val)  # Int16TextWithEndElement
    return b"\x8d" + struct.pack("<i", val)  # Int32TextWithEndElement


def encode_int_attr(val: int) -> bytes:
    """Encode an integer attribute value without EndElement (MC-NBFX)."""
    if val == 0:
        return b"\x80"  # ZeroText
    if val == 1:
        return b"\x82"  # OneText
    if -128 <= val <= 127:
        return b"\x88" + struct.pack("<b", val)  # Int8Text
    if -32768 <= val <= 32767:
        return b"\x8a" + struct.pack("<h", val)  # Int16Text
    return b"\x8c" + struct.pack("<i", val)  # Int32Text


def wrap_nmf_envelope(new_dict_strings: List[str], xml_payload: bytes) -> bytes:
    """Wrap binary XML + optional in-band dictionary strings into an NMF SizedEnvelopeRecord (0x06)."""
    body = encode_dict_table(new_dict_strings) + xml_payload
    return b"\x06" + encode_mbint(len(body)) + body


def parse_sequence_number(xml_bytes: bytes) -> Optional[int]:
    """Extract WS-RM <r:MessageNumber> from a binary XML SOAP header, if present."""
    # Pattern: 55 3e 1e 00 82 55 1e ad <16-byte GUID> 55 40 <int_with_end>
    marker = b"\x55\x3e\x1e\x00\x82\x55\x1e\xad"
    idx = xml_bytes.find(marker)
    if idx == -1:
        return None
    pos = idx + len(marker) + 16
    if pos + 2 >= len(xml_bytes):
        return None
    if xml_bytes[pos:pos + 2] != b"\x55\x40":
        return None
    pos += 2
    code = xml_bytes[pos]
    pos += 1
    if code == 0x81:
        return 0
    if code == 0x83:
        return 1
    if code == 0x89 and pos + 1 <= len(xml_bytes):
        return struct.unpack("<b", xml_bytes[pos:pos + 1])[0]
    if code == 0x8B and pos + 2 <= len(xml_bytes):
        return struct.unpack("<h", xml_bytes[pos:pos + 2])[0]
    if code == 0x8D and pos + 4 <= len(xml_bytes):
        return struct.unpack("<i", xml_bytes[pos:pos + 4])[0]
    if code == 0x8F and pos + 8 <= len(xml_bytes):
        return struct.unpack("<q", xml_bytes[pos:pos + 8])[0]
    return None


def extract_json_messages(xml_bytes: bytes) -> Optional[List[Dict[str, Any]]]:
    """
    Extract SmartPTT JSON message array from a binary XML ReceiveMessage envelope.
    Handles Chars8 (0x98/0x99), Chars16 (0x9a/0x9b), and Chars32 (0x9c/0x9d).
    """
    idx = xml_bytes.find(b'[{"identifier"')
    if idx == -1:
        return None
    # Decode starting at idx using json raw_decode so trailing MC-NBFX EndElement bytes (0x01) are ignored
    text = xml_bytes[idx:].decode("utf-8", errors="ignore")
    try:
        obj, _ = json.JSONDecoder().raw_decode(text)
        if isinstance(obj, list):
            return obj
    except json.JSONDecodeError:
        return None
    return None


# ---------------------------------------------------------------------------
# SmartPTT Client
# ---------------------------------------------------------------------------

class SmartPTTClient:
    """Pure-Python WCF net.tcp client for SmartPTT Radioserver monitoring."""

    def __init__(
        self,
        host: str,
        port: int = 8888,
        endpoint_path: str = "/RS",
        login: str = "Administrator",
        password_hash: str = "",
        api_key: str = "",
        operator_name: str = "Administrator",
        client_name: str = "PythonMonitor",
        location: str = "{UNKNOWN_LOCATION}",
        client_type: str = "Desktop",
        version: str = "9.16.103.490 Enterprise",
        client_id: Optional[str] = None,
        timeout: float = 15.0,
    ):
        self.host = host
        self.port = port
        self.via = f"net.tcp://{host}:{port}{endpoint_path}"
        self.login = login
        self.password_hash = password_hash
        self.api_key = api_key
        self.operator_name = operator_name
        self.client_name = client_name
        self.location = location
        self.client_type = client_type
        self.version = version
        self.client_id = client_id or str(uuid.uuid4())
        self.timeout = timeout

        self.sock: Optional[socket.socket] = None
        self.client_seq_guid: bytes = uuid.uuid4().bytes_le
        self.server_seq_guid: Optional[bytes] = None
        self.c2s_seq: int = 0
        self.s2c_max_seq: int = 0
        self.send_message_dict_sent: bool = False
        self.s2c_dict: List[str] = []
        self.promise_counter: int = 2

    # --- Low-level Socket I/O ---

    def _recv_exact(self, n: int) -> bytes:
        assert self.sock is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Server closed TCP connection")
            buf.extend(chunk)
        return bytes(buf)

    def _send_all(self, data: bytes) -> None:
        assert self.sock is not None
        self.sock.sendall(data)

    def recv_envelope(self, timeout: Optional[float] = None) -> Tuple[List[str], bytes]:
        """
        Read the next MC-NMF SizedEnvelopeRecord (0x06) from the server.
        Returns (new_dict_strings, xml_bytes).
        """
        assert self.sock is not None
        prev_timeout = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            while True:
                rec_type = self._recv_exact(1)[0]
                if rec_type == 0x06:  # SizedEnvelopeRecord
                    payload_len = read_mbint_from_stream(self._recv_exact)
                    body = self._recv_exact(payload_len)
                    dict_len, pos = read_mbint_from_bytes(body, 0)
                    dict_end = pos + dict_len
                    new_strings: List[str] = []
                    while pos < dict_end:
                        slen, pos = read_mbint_from_bytes(body, pos)
                        s = body[pos:pos + slen].decode("utf-8", errors="replace")
                        pos += slen
                        new_strings.append(s)
                        self.s2c_dict.append(s)
                    return new_strings, body[dict_end:]
                elif rec_type == 0x07:  # EndRecord
                    raise ConnectionError("Received NMF EndRecord from server")
                elif rec_type == 0x08:  # FaultRecord
                    flen = read_mbint_from_stream(self._recv_exact)
                    fault = self._recv_exact(flen).decode("utf-8", errors="replace")
                    raise RuntimeError(f"Received NMF FaultRecord: {fault}")
                else:
                    raise RuntimeError(f"Unexpected NMF record type: 0x{rec_type:02x}")
        finally:
            self.sock.settimeout(prev_timeout)

    # --- Connection & WS-RM Handshake ---

    def connect(self) -> None:
        """Open TCP socket, send MC-NMF Duplex Preamble, and perform WS-RM CreateSequence."""
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.settimeout(self.timeout)

        # 1. MC-NMF Preamble: Ver 1.0, Mode Duplex (2), Via, Encoding BinarySession (8), PreambleEnd (0x0c)
        via_bytes = self.via.encode("utf-8")
        preamble = (
            b"\x00\x01\x00"
            b"\x01\x02"
            b"\x02" + encode_mbint(len(via_bytes)) + via_bytes
            + b"\x03\x08"
            b"\x0c"
        )
        self._send_all(preamble)

        ack = self._recv_exact(1)[0]
        if ack != 0x0B:
            raise RuntimeError(f"Expected MC-NMF PreambleAck (0x0b), got 0x{ack:02x}")

        # 2. WS-RM CreateSequence (adds via as in-band string 0x01)
        msg_id = uuid.uuid4().bytes_le
        xml = (
            b"\x56\x02\x0b\x01s\x04\x0b\x01a\x06"
            b"\x56\x08"
            b"\x44\x0a\x1e\x00\x82\xab\x9a\x05"  # Action: CreateSequence
            b"\x44\x1a\xad" + msg_id              # MessageID
            + b"\x44\x0c\x1e\x00\x82\xab\x01"     # To: dict[0x01] (via)
            b"\x01"                               # </Header>
            b"\x56\x0e"                           # <Body>
            b"\x42\x98\x05\x0a\x20"               # <CreateSequence xmlns="...rm">
            b"\x42\x94\x05\x44\x2a\xab\x14\x01"   # <AcksTo><Address>anonymous</Address></AcksTo>
            b"\x42\xb2\x05\x42\x1e\xad" + self.client_seq_guid + b"\x01"  # <Offer><Identifier>...</Identifier></Offer>
            b"\x01\x01\x01"                       # </CreateSequence></Body></Envelope>
        )
        self._send_all(wrap_nmf_envelope([self.via], xml))

        # Read CreateSequenceResponse and extract server_seq_guid (following 42 1e ad)
        _, resp_xml = self.recv_envelope()
        idx = resp_xml.find(b"\x42\x1e\xad")
        if idx == -1 or idx + 3 + 16 > len(resp_xml):
            raise RuntimeError("Failed to parse server sequence Identifier from CreateSequenceResponse")
        self.server_seq_guid = resp_xml[idx + 3:idx + 19]

    def send_ack(self, upper: int) -> None:
        """Send WS-RM SequenceAcknowledgement for incoming server messages 1..upper."""
        xml = (
            b"\x56\x02\x0b\x01s\x04\x0b\x01r\x20\x0b\x01a\x06"
            b"\x56\x08"
            b"\x55\x2e"                           # <r:SequenceAcknowledgement>
            b"\x55\x1e\xad" + self.client_seq_guid
            + b"\x55\x30\x06\x34\x82\x06\x32" + encode_int_attr(upper) + b"\x01"
            + b"\x43\x05netrm\x36\x0b\x05netrm\x38\x89\x08\x01"  # <netrm:BufferRemaining>8</...>
            b"\x44\x0a\x1e\x00\x82\xab\x3a"       # Action: SequenceAcknowledgement
            b"\x44\x0c\x1e\x00\x82\xab\x01"       # To: via
            b"\x01"                               # </Header>
            b"\x56\x0e\x01\x01"                   # <Body/></Envelope>
        )
        self._send_all(wrap_nmf_envelope([], xml))

    def send_ack_requested(self) -> None:
        """Send WS-RM AckRequested heartbeat to keep the session alive."""
        assert self.server_seq_guid is not None
        xml = (
            b"\x56\x02\x0b\x01s\x04\x0b\x01r\x20\x0b\x01a\x06"
            b"\x56\x08"
            b"\x55\x90\x05\x55\x1e\xad" + self.server_seq_guid + b"\x01"
            + b"\x44\x0a\x1e\x00\x82\xab\x92\x05"  # Action: AckRequested
            b"\x44\x0c\x1e\x00\x82\xab\x01"        # To: via
            b"\x01"
            b"\x56\x0e\x01\x01"
        )
        self._send_all(wrap_nmf_envelope([], xml))

    # --- SmartPTT Service Calls ---

    def init_state(self) -> Dict[str, Any]:
        """
        Call IRadioService/InitState to authenticate and establish SmartPTT client session.
        Returns parsed summary of InitStateResponse (status, version, monitoring enabled, etc.).
        """
        assert self.server_seq_guid is not None
        self.c2s_seq += 1
        assert self.c2s_seq == 1

        # Add 18 in-band strings (IDs 0x03 .. 0x25 odd)
        init_dict = [
            "http://tempuri.org/IRadioService/InitState",       # 0x03
            "InitState",                                         # 0x05
            "http://tempuri.org/",                               # 0x07
            "clientState",                                       # 0x09
            "http://schemas.datacontract.org/2004/07/Common",    # 0x0b
            "http://www.w3.org/2001/XMLSchema-instance",         # 0x0d
            "ApiKey",                                            # 0x0f
            "Id",                                                # 0x11
            "IsScadaEnabled",                                    # 0x13
            "Location",                                          # 0x15
            "Login",                                             # 0x17
            "Name",                                              # 0x19
            "OperatorName",                                      # 0x1b
            "Password",                                          # 0x1d
            "Type",                                              # 0x1f
            "Version",                                           # 0x21
            "VoIPListenPort",                                    # 0x23
            "VoIPSSRC",                                          # 0x25
        ]

        msg_id = uuid.uuid4().bytes_le
        voip_port = 18501
        voip_ssrc = int.from_bytes(uuid.uuid4().bytes[:4], "little") & 0x7FFFFFFF

        xml = (
            b"\x56\x02\x0b\x01s\x04\x0b\x01r\x20\x0b\x01a\x06"
            b"\x56\x08"
            b"\x55\x90\x05\x55\x1e\xad" + self.server_seq_guid + b"\x01"
            + b"\x55\x3e\x1e\x00\x82\x55\x1e\xad" + self.server_seq_guid + b"\x55\x40\x83\x01"
            + b"\x44\x0a\x1e\x00\x82\xab\x03"         # Action: InitState
            b"\x44\x1a\xad" + msg_id
            + b"\x44\x2c\x44\x2a\xab\x14\x01"         # ReplyTo: anonymous
            b"\x44\x0c\x1e\x00\x82\xab\x01"           # To: via
            b"\x01"                                   # </Header>
            b"\x56\x0e"                               # <Body>
            b"\x42\x05\x0a\x07"                       # <InitState xmlns="http://tempuri.org/">
            b"\x42\x09\x0b\x01b\x0b\x0b\x01i\x0d"     # <clientState xmlns:b="..." xmlns:i="...">
            b"\x45\x0f" + encode_str_with_end(self.api_key)
            + b"\x45\x11" + encode_str_with_end(self.client_id)
            + b"\x45\x13\x85"                         # IsScadaEnabled = false
            + b"\x45\x15" + encode_str_with_end(self.location)
            + b"\x45\x17" + encode_str_with_end(self.login)
            + b"\x45\x19" + encode_str_with_end(self.client_name)
            + b"\x45\x1b" + encode_str_with_end(self.operator_name)
            + b"\x45\x1d" + encode_str_with_end(self.password_hash)
            + b"\x45\x1f" + encode_str_with_end(self.client_type)
            + b"\x45\x21" + encode_str_with_end(self.version)
            + b"\x45\x23\x8b" + struct.pack("<h", voip_port)
            + b"\x45\x25\x8d" + struct.pack("<i", voip_ssrc)
            + b"\x01\x01\x01\x01"                     # </clientState></InitState></Body></Envelope>
        )
        self._send_all(wrap_nmf_envelope(init_dict, xml))

        # Wait for InitStateResponse (may be preceded by a SequenceAcknowledgement)
        while True:
            new_strings, resp_xml = self.recv_envelope()
            seq = parse_sequence_number(resp_xml)
            if seq is not None and seq > self.s2c_max_seq:
                self.s2c_max_seq = seq
                self.send_ack(self.s2c_max_seq)
            if "http://tempuri.org/IRadioService/InitStateResponse" in new_strings or b"InitStateResponse" in resp_xml or seq == 1:
                # Parse key info from InitStateResponse
                reject_none = b"None" in resp_xml[-200:]
                return {
                    "ok": reject_none,
                    "response_size": len(resp_xml),
                    "client_id": self.client_id,
                    "server_seq_guid": str(uuid.UUID(bytes_le=self.server_seq_guid)),
                    "client_seq_guid": str(uuid.UUID(bytes_le=self.client_seq_guid)),
                }

    def send_json(self, messages: List[Dict[str, Any]]) -> None:
        """Send a list of SmartPTT JSON command objects via IRadioService/SendMessage."""
        assert self.server_seq_guid is not None
        self.c2s_seq += 1

        new_dict: List[str] = []
        if not self.send_message_dict_sent:
            new_dict = [
                "http://tempuri.org/IRadioService/SendMessage",  # 0x27 (39)
                "SendMessage",                                    # 0x29 (41)
                "data",                                           # 0x2b (43)
            ]
            self.send_message_dict_sent = True

        json_str = json.dumps(messages, separators=(",", ":"))
        xml = (
            b"\x56\x02\x0b\x01s\x04\x0b\x01r\x20\x0b\x01a\x06"
            b"\x56\x08"
            b"\x55\x3e\x1e\x00\x82\x55\x1e\xad" + self.server_seq_guid
            + b"\x55\x40" + encode_int_with_end(self.c2s_seq) + b"\x01"
            + b"\x44\x0a\x1e\x00\x82\xab\x27"         # Action: SendMessage
            b"\x44\x0c\x1e\x00\x82\xab\x01"           # To: via
            b"\x01"                                   # </Header>
            b"\x56\x0e"                               # <Body>
            b"\x42\x29\x0a\x07"                       # <SendMessage xmlns="http://tempuri.org/">
            b"\x42\x2b" + encode_str_with_end(json_str)
            + b"\x01\x01\x01"                         # </SendMessage></Body></Envelope>
        )
        self._send_all(wrap_nmf_envelope(new_dict, xml))

    def next_messages(self, timeout: Optional[float] = 5.0) -> Optional[List[Dict[str, Any]]]:
        """
        Wait for the next incoming SmartPTT JSON messages (ReceiveMessage).
        Automatically acknowledges WS-RM sequence numbers.
        Returns None on timeout.
        """
        deadline = time.monotonic() + (timeout or self.timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                _, xml_bytes = self.recv_envelope(timeout=remaining)
            except socket.timeout:
                return None

            seq = parse_sequence_number(xml_bytes)
            if seq is not None and seq > self.s2c_max_seq:
                self.s2c_max_seq = seq
                self.send_ack(self.s2c_max_seq)

            msgs = extract_json_messages(xml_bytes)
            if msgs is not None:
                return msgs

    # --- High-level Monitoring Helpers ---

    def init_monitoring(self) -> Dict[str, Any]:
        """Initialize server_objects:0 and monitoring:0 subsystems."""
        self.send_json([{"identifier": "server_objects:0/initialization_request", "payload": {}}])
        self.send_json([{"identifier": "monitoring:0/initialization_request", "payload": {}}])

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            msgs = self.next_messages(timeout=deadline - time.monotonic())
            if not msgs:
                continue
            for m in msgs:
                if m.get("identifier") == "monitoring:0/initialization_response":
                    return m.get("payload", {})
        raise TimeoutError("Timed out waiting for monitoring:0/initialization_response")

    def request_monitoring_snapshot(
        self,
        topology: bool = True,
        events: bool = True,
        air_monitoring_filter: Optional[List[str]] = None,
        detailed_statistic_filter: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Subscribe to monitoring and wait for the initial monitoring:0/monitoring_frame snapshot.
        """
        self.promise_counter += 1
        req = {
            "identifier": "monitoring:0/monitoring_request",
            "payload": {
                "promise_id": self.promise_counter,
                "topology": topology,
                "events": events,
                "air_monitoring_filter": air_monitoring_filter if air_monitoring_filter is not None else ["*"],
                "detailed_statistic_filter": detailed_statistic_filter if detailed_statistic_filter is not None else ["*"],
            },
        }
        self.send_json([req])

        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            msgs = self.next_messages(timeout=deadline - time.monotonic())
            if not msgs:
                continue
            for m in msgs:
                if m.get("identifier") == "monitoring:0/monitoring_frame":
                    return m.get("payload", {})
        raise TimeoutError("Timed out waiting for initial monitoring:0/monitoring_frame")

    def request_diagnostic_data(self, device_id: str) -> None:
        """Request live diagnostic metrics for a specific repeater/device (as in get_data_monitoring.pcapng)."""
        self.send_json([
            {
                "identifier": "monitoring:0/diagnostic_data_request",
                "payload": {"device_id": device_id},
            }
        ])

    def close(self) -> None:
        """Close the TCP connection cleanly."""
        if self.sock:
            try:
                self.sock.sendall(b"\x07")  # NMF EndRecord
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
