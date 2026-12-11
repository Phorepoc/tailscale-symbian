> A small Tailscale client written in plain C99, so it can run on legacy systems that the official client will never support.
>
> — [tailscale-symbian](https://github.com/Phorepoc/tailscale-symbian)

phetaild joins your own tailnet through a [Headscale](https://headscale.net) server and opens a SOCKS5 proxy on
`127.0.0.1:1055`. An app that speaks SOCKS5 can then reach your other machines from the phone, by name or by address,
with the traffic carried over WireGuard and relayed through DERP. The connection to the control server and the relays
uses TLS 1.2 or 1.3, with the server's certificate pinned. It reconnects by itself when the network drops.

This is an early prototype without a screen of its own: phetaild is a command-line program. You give it the server, a
short-lived pre-auth key and the certificate's SHA-256 (on the command line, or in a text file with `--args`). `socksget`
is a small test program that fetches a page through the proxy. Direct connections between peers, IPv6 and the official
tailscale.com server aren't there yet, and nobody has audited the protocol code, so don't use it for anything that
needs strong guarantees.
