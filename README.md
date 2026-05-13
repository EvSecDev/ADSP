# Authenticated Datagram Signaling Protocol (ADSP)

A minimal protocol for sending small one-way messages securely over a network.

Meant for a simple signaling programs where one-time messages are sent to a remote receiver for triggering actions, running commands, etc.

For details about the protocol specifically, see `Protocol.md`.

## Intended Use Cases

This program is intended for small authenticated signaling messages where:

- Low protocol complexity is preferred
- One-way communication is sufficient
- Packet loss tolerance is acceptable
- Message confidentiality is required
- Messages naturally fit within a single network packet

Example use cases include:

- Remote automation triggers
- Stateless command signaling
- Embedded device notifications
- Lightweight orchestration systems
- Secure UDP-based event dispatch

## Non-Goals

This program is not intended to provide:

- Interactive bidirectional sessions
- Reliable delivery guarantees
- Packet retransmission
- Ordered message delivery
- Perfect resistance to traffic analysis
- Forward secrecy
- Large payload transport
- Stream multiplexing
- Key exchange or key negotiation

## Operational Assumptions

This program assumes:

- Sender and receiver clocks are reasonably synchronized
- A pre-shared symmetric encryption key exists
- Messages fit within the path MTU

## Usage

Two (wrapper) functions provide the simplest interface for use:

- Create() - Using a string message and creating raw bytes to use directly with any transport layer protocol
- Extract() - Extracting message from raw bytes from any transport layer protocol

To get the version id needed for `Create()`, use function `ShowRegisteredVersions()` and pick one (newest is best).

Note:

Caller-provided encryption key lifetime is the responsibility of the caller.

It is used once and never copied internally. Ensure that the slice is properly handled after use with the wrapping functions.

## Example

The repository also includes a simple CLI utility that can be used to test out the networking use of the protocol (UDP only).

Compile from root of the repository using command `go build cmd/messager/messager.go`.

Use `./messager -h` for help using the utility.

## Debugging

When using a protocol version directly, i.e. using `protocol/v1`, and using the protocol builder directly, there is a debug function available to help inspect state.

After each step in create or extract, you can call `protocol.DumpState()` with an io.Writer (i.e. os.Stdout) to get the full internal details at that moment.
