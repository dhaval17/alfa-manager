Real client handshakes for the website-log tests (`src/sites.rs`), captured
on a development machine by pointing the clients at local listeners for
made-up names (no real sites, no personal data):

- `curl-tls.bin`: curl 8.18 (OpenSSL 3.5) TLS ClientHello for `curl.example`
- `chrome-tls.bin`: Chrome TLS ClientHello for `tls.example` (about 2 KB:
  post-quantum key share, so it spans two TCP segments)
- `chrome-quic-*.bin`: Chrome's first QUIC Initial datagrams for
  `quic.example` (the ClientHello split across packets, then a resend)
