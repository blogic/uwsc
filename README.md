# uwsc - WebSocket client module for ucode

## Overview

uwsc provides WebSocket client functionality for ucode scripts as a loadable
module. It supports secure WebSocket connections (wss://), message
fragmentation, custom CA certificates and automatic reconnects. The wss://
transport is built on OpenSSL.

The code originates from the client half of the uwsd tree and is maintained
here as a standalone project. All symbols carry a `uwsc_` / `UWSC_` prefix so
the module can coexist with uwsd in the same process.

## Building

```bash
cmake -B build
make -C build
```

Dependencies: libubox, libucode, OpenSSL (libssl, libcrypto).

Install with `make -C build install`; the module is placed in `lib/ucode/`
relative to the install prefix.

## ucode API

### Import the Module

```javascript
import * as ws from 'uwsc';
```

### Functions

#### ws.connect(url, options)

Establishes a WebSocket connection to the specified URL.

**Parameters:**
- `url` (string): WebSocket URL (ws:// or wss://)
- `options` (object, optional):
  - `connection_timeout` (number): Connection timeout in milliseconds (default: 30000)
  - `ping_timeout` (number): Ping interval in milliseconds (default: 15000)
  - `idle_timeout` (number): Milliseconds of inbound silence before the
    connection is torn down (default: 60000). An explicit `0` disables the
    timer entirely.
  - `reconnect_timeout` (number): Reconnect interval in milliseconds
    (default: 0, meaning automatic reconnection is **disabled**). Set a
    non-zero value to enable it.
  - `ssl_verify` (bool): Verify the certificate chain and that the
    certificate names the host of the URL, as a DNS name or, for an address
    literal, as an IP address (default: true)
  - `ca_cert` (string): Path to a custom CA certificate **file**, for
    servers with a private CA. It replaces the system trust store; the
    host name is still verified.
  - `protocol` (string): WebSocket subprotocol to negotiate
  - `user_agent` (string): User-Agent header (default: "uwsc/1.0")
  - `on_connect` (function): Called when connection is established
  - `on_reconnect` (function): Called when connection is re-established after disconnect
  - `on_disconnect` (function): Called when connection is closed, including on
    a close initiated by the server
  - `on_error` (function): Called on errors with error message
  - `on_recv` (function): Called when message is received with message object
  - `on_drain` (function): Called when the send buffer has been fully flushed

Every option is type checked and a mismatch makes `connect()` return `null`
without further explanation, so pass integers (not floats) for the timeouts and
real booleans for `ssl_verify`.

**Returns:** Connection object or null on failure

**Message object structure:**
```javascript
{
    data: "message content",  // The actual message data
    binary: false             // true for binary, false for text
}
```

#### connection.send(data, binary)

Sends a message through the WebSocket connection.

**Parameters:**
- `data` (string): Message to send. ucode strings carry their own length, so
  arbitrary binary payloads including embedded NUL bytes are sent intact. An
  object or array is serialised to JSON instead.
- `binary` (bool, optional): Send as binary frame (default: false for text)

**Returns:** true on success, false on failure

**Note:** Large messages (>16KB) are automatically fragmented into smaller chunks.

**Note:** The outgoing buffer is a fixed 64KB. A producer faster than the socket
should watch `connection.pending()` and resume from the `on_drain` callback
rather than relying on the `false` return, which arrives only once bytes have
already been refused.

#### connection.close(code, reason)

Closes the WebSocket connection gracefully.

**Parameters:**
- `code` (number, optional): Close code (default: 1000)
- `reason` (string, optional): Close reason

**Returns:** true on success, false on failure

#### connection.state()

Gets the current connection state.

**Returns:** String state: "disconnected", "pending", "resolving", "connecting", "ssl_handshake", "upgrading", "handshake", "connected", "closing", "error", or "unknown"

#### connection.receive()

Synchronously receives a message (blocking operation).

**Returns:** Message object or null if no message available

#### connection.is_connected()

Checks if connection is in connected state.

**Returns:** true if connected, false otherwise

#### connection.pending()

Gets the number of bytes sitting unflushed in the send buffer.

**Returns:** Byte count, 0 when the buffer is empty or there is no connection.

Together with the `on_drain` callback this is the backpressure signal for a
producer that can outrun the socket:

```javascript
let conn = ws.connect(url, {
    on_recv: ...,
    on_drain: function(conn) {
        source_resume();
    }
});

// in the producer
conn.send(chunk, true);
if (conn.pending() > 32768)
    source_pause();
```

## Connection lifetime

`connect()` pins the connection so uloop can keep driving it after the script
drops its reference. A script may therefore ignore the return value entirely
and still receive callbacks.

`close()` releases that pin. After it, the connection lives exactly as long as
the script's own references to it, and is reclaimed once those go. A closed
connection never connects or reconnects again, including when `close()` is
called before the initial connect has run or while a reconnect is pending.

The release is deferred to the next event loop iteration, because `close()` is
commonly called from inside a callback whose C frames are still using the
connection. A closed connection object stays safe to call: `state()`,
`pending()` and `is_connected()` keep working, and `send()` returns false.

`close()` releases the pin even when there is nothing left to shut down, such
as a connection abandoned before it finished connecting, or one whose client an
error has already torn down. It returns false in those cases, but the release
still happens.

A connection that is never explicitly closed stays pinned. Call `close()` when
you are finished with one.

## Examples

### Basic Echo Client

```javascript
#!/usr/bin/env ucode

import * as ws from 'uwsc';
import * as uloop from 'uloop';

uloop.init();

let conn = ws.connect("wss://echo.websocket.org/", {
    on_connect: function(conn) {
        print("Connected!\n");
        conn.send("Hello, WebSocket!");
    },

    on_recv: function(conn, message) {
        printf("Received: %s\n", message.data);
        conn.close(1000, "Done");
    },

    on_disconnect: function(conn) {
        print("Disconnected\n");
        uloop.end();
    },

    on_error: function(conn, error) {
        printf("Error: %s\n", error);
        uloop.end();
    }
});

if (conn) {
    uloop.run();
}
```

### Private CA

```javascript
let conn = ws.connect("wss://192.168.1.1:8443/ws", {
    ca_cert: "/path/to/server-ca.pem",
    on_connect: function(conn) {
        print("Connected; the server certificate names 192.168.1.1\n");
    }
});
```

### Binary Message Handling

```javascript
let conn = ws.connect(url, {
    on_recv: function(conn, message) {
        if (message.binary) {
            printf("Binary message (%d bytes)\n", length(message.data));
            // Process binary data
        } else {
            printf("Text message: %s\n", message.data);
        }
    }
});

// Send binary data
let binary_data = "...";  // Binary string
conn.send(binary_data, true);
```

### Protocol Negotiation

```javascript
let conn = ws.connect(url, {
    protocol: "chat",
    on_connect: function(conn) {
        print("Connected with protocol negotiation\n");
        // Note: Negotiated protocol information not currently accessible via API
    }
});
```
