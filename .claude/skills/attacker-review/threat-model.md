# Attackers and assets (UltraTon)

Assets: network position of the host (SSRF into loopback/private/metadata), process resources (memory, sockets, timers, CPU), credentials in requests (Authorization, cookies, proxy auth, bodies), integrity of responses, internal-network information (oracles).

Attackers:
- A1 URL/options author: controls the URL string, headers, body, baseUrl-relative paths, query.
- A2 hostile server: controls every response byte, redirects, HTTP/2 frames/settings/push/goaway/ping, TLS cert, slowloris, SSE/WebSocket frames.
- A3 DNS: rebinding, mixed A/AAAA, odd answers, TTL games.
- A4 configured proxy: CONNECT/SOCKS5 answers, resolve:'proxy', auth challenges.
- A5 supply chain / install scripts.
Trusted: the developer configuring the client, OS resolver, Node itself, explicit operator opt-ins (permitReservedIps, proxy, allowPlainHttp).
