# ruxyd-http3

HTTP/3 framing and QPACK without a dynamic table, without input or output: you feed it
the bytes of each QUIC stream in order, it returns heads, content, trailers, control
events and error codes. It has no dependencies and contains no `unsafe` code.

**It works with any server and any QUIC implementation** that gives you the ordered bytes
of each stream, such as quinn. The crate owns no sockets, timers or runtime and does not
depend on the ruxyd web server.

```toml
[dependencies]
ruxyd-http3 = "0.1"
```

```rust
use ruxyd_http3::{HeadersFrame, Limits, RequestStream, qpack};

let mut frame = HeadersFrame::with_capacity(128);
qpack::begin(frame.section());
for (name, value) in [
    (":method", "GET"), (":scheme", "https"),
    (":authority", "example.test"), (":path", "/hello"),
] {
    qpack::field(frame.section(), name.as_bytes(), value.as_bytes());
}
let wire = frame.finish();
let mut stream = RequestStream::new(Limits::default());
let (used, head) = stream.feed_counted(&wire, true).expect("valid stream");
assert_eq!(used, wire.len());
assert_eq!(head.expect("complete head").path(), Some(b"/hello".as_slice()));
```

`cargo run --example stream` shows split input and content with credit.

## Using it

- Use one parser per QUIC stream. Pass the bytes after the head, found with the length
  that `feed_counted` consumed, to `BodyStream`.
- `BodyStream::next` delivers as much content as the credit you give. Call `finish` at
  the end of the stream; an end within a frame is the connection error `H3_FRAME_ERROR`.
- Handle errors as follows, then drop the parser. Content already delivered is not
  taken back.

| Error | Action |
| --- | --- |
| `Connection` | Close the QUIC connection with the given code |
| `Malformed` | Reset the stream with `H3_MESSAGE_ERROR` |
| `Incomplete` | Reset the stream with `H3_REQUEST_INCOMPLETE` |
| `TooLarge` | Answer 431 or reset the stream |

`Head::field` returns the first value of a field; use `Head::fields` to see all.
`Head::fields_with_sensitive` and `BodyStream::trailer_sensitive` tell which fields must
never be indexed. Cookie lines are joined with `; `. `qpack::decode` alone checks only
compression, not the fields of a request.

## Limits

| `Limits` | Default |
| --- | --- |
| Encoded field section | 32 KiB |
| Decoded field section (name, value and 32 bytes for each field) | 32 KiB |
| Fields of a section | 128, pseudo-header fields and each Cookie line included |
| Known control frame | 4 KiB |
| Frames in a row without progress (`MAX_NO_PROGRESS_FRAMES`) | 1024 |

Lengths are checked before memory is reserved. The limits count content, not spare
capacity: a reused `qpack::Fields` keeps its memory. Share one `NoProgressBudget` between
all streams of a connection through the `*_with_budget` calls, so that changing streams
does not reset the count; exceeding it is `H3_EXCESSIVE_LOAD`.

Browsers send some characters unescaped that RFC 3986 does not allow in a target, such as
the brackets in `?a[]=1`. By default such a request is malformed. Set
`Limits::browser_targets` to `true` to accept them.

## Your part

- Stream roles and IDs, and at most one control, QPACK encoder and QPACK decoder stream
  per connection. `ControlStream` checks GOAWAY, MAX_PUSH_ID and CANCEL_PUSH.
- Connection and stream counts, flow control, deadlines and total memory. Empty and bound
  the event vector you pass to `ControlStream::feed`.
- That the content matches `Head::content_length`, and its total size. The parser has
  already refused invalid and repeated lengths.
- Certificate scope, the scheme and the meaning of responses.
- Valid lowercase names, values and status for the encoding helpers, the peer's field
  section limit, and lengths up to `varint::MAX`. A server's GOAWAY ID is a multiple of 4
  and never grows.

## Scope

DATA, HEADERS, SETTINGS, GOAWAY, control and unidirectional streams and priority values of
[RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html);
[QPACK](https://www.rfc-editor.org/rfc/rfc9204.html) with capacity 0, so static references
and literals, decoding Huffman too. Not included: the client role, the dynamic table,
server push and extended CONNECT.

The static table and Huffman codes are generated from the text of RFC 9204 and RFC 7541.

## Versions and license

0.1.x keeps its public API; an incompatible change, a higher minimum Rust version
included, makes 0.2. Rust 1.88 or newer, edition 2024. BSD 2-Clause (`LICENSE`).

It was written for the [ruxyd](https://github.com/ruxyd/ruxyd) web server, which is
an example of a complete integration.

Report vulnerabilities privately through the **Security** tab of the
[repository](https://github.com/ruxyd/ruxyd-http3).
