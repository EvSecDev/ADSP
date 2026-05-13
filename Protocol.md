# Authenticated Datagram Signaling Protocol (ADSP) Specification

## Introduction

A minimal unidirectional protocol supporting limited size ASCII text messages and symmetric cryptography.

Operates over User Datagram Protocol (UDP) or Transmission Control Protocol (TCP) port `1818`.

Specifically, this protocol requires no receiver-to-sender data flow.

Examples of protections offered:

- Reduce the effectiveness of packet replay attacks through authenticated timestamps and receiver-enforced freshness validation.
- Prevent adversaries-in-the-middle from reading messages that contain sensitive data.
- Prevent adversaries-in-the-middle from conducting targeted denial of service attacks against messages matching certain text.

### Security Considerations

This protocol is designed to minimize information leakage and forgery in the presence of an active or passive adversary.

Strict parsing, randomized padding, and fragment verification are intended to mitigate some forms of traffic analysis, message forgery, and targeted denial-of-service attacks.

Failure to enforce all MUST and MUST NOT requirements defined in this document may result in loss of confidentiality, message integrity, or availability.

## Conventions Used in This Document

The key words “MUST”, “MUST NOT”, “REQUIRED”, “SHOULD”, “SHOULD NOT”, “RECOMMENDED”, “MAY”, and “OPTIONAL” in this document are to be interpreted as described in RFC 2119 and RFC 8174.

`Message` refers to text payload sent or received.

`NUL`, `Null-Byte`, or `null terminator` refers to the byte sequence represented as `\0` or `0x00`.

`NXTLEN` or `next length` refers to the field representing the total byte length of the next field not including the field's null terminator.

`Authenticated Encryption with Associated Data` (`AEAD`) is an encryption scheme which simultaneously assures the data confidentiality and authenticity.

## Cryptographic Details

This protocol only supports the use of `ChaCha20Poly1305` AEAD cipher.

The Inner payload MUST be encrypted using `ChaCha20Poly1305`.

The Version field SHOULD be included as Additional Authenticated Data (AAD).

The Timestamp field MUST be supplied as Additional Authenticated Data (AAD).

The Nonce field MUST be supplied as the AEAD nonce parameter and MUST NOT be encrypted.

The authentication tag MUST be appended to the final packet payload.

## Packet Payload Layout

```text
Outer (Unencrypted):
----------------------------------
|         Preamble (21B)         |
| 1 Byte  |  8 Bytes  | 12 Bytes |
| Version | Timestamp |  Nonce   |
----------------------------------

Inner (Encrypted):
-------------------------------------------------------
|           DATA (8B - 803B)           |   TRAILER    |
| 2 Bytes |  5-800 Bytes  |   1 Byte   | 50-150 Bytes |
| NXTLEN  |    Message    | NUL (0x00) |   Padding    |
-------------------------------------------------------

Outer (Unencrypted):
------------
| 16 bytes |
| MAC Tag  |
------------
```

### Preamble

#### Version

A 1 byte field denoting the protocol version identifier.

#### Timestamp

A 64-bit unsigned integer representing epoch timestamp.
Value is stored in an 8-byte field.

Epoch MUST be in milliseconds.

#### Nonce

Nonce values are randomly generated and MUST not be reused for multiple packets or messages.

Nonce values MUST be generated using a cryptographically secure pseudorandom number generator.

### Data

#### NXTLEN

`NXTLEN` field is the byte length of the message in each packet's ciphertext.
It is presented by a 16-bit unsigned integer.

#### Message

`Message` field is the ASCII-only text payload.

Message payload bytes MUST be within the inclusive range 0x20 through 0x7E.

Non-Printable-ASCII is the only supported text to reduce attack surface of handling and parsers from upstream and downstream.

Invalid length is less than 5 bytes or more than 800 bytes.

Invalid lengths received from remotes should be discarded immediately.

Implementations MUST reject locally generated messages with invalid lengths and MUST NOT transmit them.

#### Null terminator

The `NUL` terminator acts as a structural consistency check in addition to NXTLEN validation.

All messages MUST be terminated with a `NUL` byte (0x00).

Any message received that is not followed by a `NUL` byte MUST be discarded immediately.

All serialized payloads must have a `NUL` byte appended to the message.

#### Padding

A random length (within the defined range) of random bytes MUST be included at the end of every message and MUST be varied per packet.

Both the length and the content of the padding MUST be obtained from a cryptographic pseudorandom source.

Padding bytes are not semantically meaningful and MUST be ignored after successful payload parsing.

Padding is intended solely to reduce payload length correlation.

## Error Handling

Unless otherwise specified, any violation of a MUST or MUST NOT requirement defined in this specification SHALL result in immediate discard of the entire packet or message without further processing.

Implementations MUST NOT attempt partial recovery from malformed packets.

## Serialization/Deserialization

`NXTLEN` and `NUL` termination MUST be mutually consistent, disagreement is a fatal error.

`NXTLEN` represents the length of the immediate next field as represented by a single 16 bit integer.
This field does not include the null terminator of the field.
The field should be read up to the specified length and the next byte in the payload MUST be checked for the null terminator.

If the null terminator is not present immediately following the field, the receiver MUST discard the entire packet.

If any encountered `NXTLEN` field is zero, the packet MUST be discarded.

All integer and floating-point values MUST be encoded in big-endian byte order.
Signed-ness is determined solely by the associated Type field, if applicable.

Packet payloads less than the sum of the minimum protocol field lengths MUST be considered invalid and immediately discarded.

## Network Framing

All packet payloads MUST fit within the known MTU of the sending network for both TCP and UDP transports.

When transported over TCP, exactly one packet MUST be sent per TCP connection. The receiver MUST treat EOF as end-of-packet framing.

## Time Window Validity

Receivers MUST reject packets whose Timestamp value differs from local system time by more than the implementation-defined acceptance window.

The default RECOMMENDED acceptance window is +/- 15 seconds.

## Replay Protections

Receivers SHALL maintain a cache of recently observed packet identifiers for the duration of the accepted timestamp validity window.

Replay cache SHOULD be bound to process lifetime. Implementations MAY persist the cache on disk.

Cache growth SHALL be bounded by time to limit infinite growth.

Packets containing duplicate Version, Timestamp, Nonce, and Ciphertext combinations within the acceptance window MUST be discarded.

### Packet Identifier

Packet identifiers MUST be computed using SHA-256 over the concatenation of Version, Timestamp, Nonce, and Ciphertext fields in wire order.
