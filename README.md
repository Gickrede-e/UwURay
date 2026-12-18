## About

UwURay is a fork of [Xray-core](https://github.com/XTLS/Xray-core) with a few custom changes not merged upstream.

## Fork features

- Extended BitTorrent sniffer
- Improved HTTP sniffing
- Stable outbound selection by account email with the `userHash` balancer strategy
- Switched .dat files from `XTLS/Xray-rules-dat` to `MetaCubeX/meta-rules-dat`
- ~REALITY min client version check removed~
- Added `requireMlkem768` option for REALITY (default **false**)
- Added a workflow to build Linux binaries for releases
- Allowed VLESS/Trojan outbounds without encryption

### Upgrading from the November 2026 fork

Upgrade both ends of XMC and XDrive connections together. Their wire formats changed. Move legacy `vnext` or `servers` entries into the outbound's flat `settings`. For VLESS and VMess, replace outbound `mux` with `settings.multiplex`. The connection limits are now `maxInnerConns` and `xudpMaxInnerConns`.

Go integrations need to migrate imports from the removed `features` tree. Upstream also removed `bytespool.GetPool`. Use `bytespool.Alloc` and `bytespool.Free` and request the full size you need. The minimum allocation dropped from 2048 to 1024 bytes.

#### XMC with Yggdrasil

Yggdrasil authenticates players. The client also checks the server's public key before joining a session. Use the final HTTPS API URL on both ends. Redirects, embedded credentials, query strings and fragments are rejected.

Generate a persistent RSA key pair once on the server. Run these commands in an empty private directory with OpenSSL 3.

```sh
umask 077
openssl genrsa -out xmc.pem 3072
openssl rsa -in xmc.pem -traditional -outform DER | openssl base64 -A -out xmc-private.b64
openssl rsa -in xmc.pem -pubout -outform DER | openssl base64 -A -out xmc-public.b64
```

In the `settings` of the `xmc` TCP mask, put the file contents in the following fields alongside `yggdrasil`.

| Side | Field | Value |
| --- | --- | --- |
| Server | `rsaPrivateKey` | `xmc-private.b64` (base64 PKCS#1 DER) |
| Client | `rsaPublicKey` | `xmc-public.b64` (base64 PKIX DER) |

Keep `xmc.pem` and `xmc-private.b64` on the server. Distribute the public key over a trusted channel. Only clients set `yggdrasil.username` and `yggdrasil.password`. Old unpinned Yggdrasil configurations will fail validation. Password-based XMC without Yggdrasil keeps its existing key derivation.

### BitTorrent over UDP

The `bittorrent` detector recognizes the [UDP signatures used by VNM](https://github.com/lib4u/vnm/blob/4a1926a7df0105fdd054666cf7b1a06926762c0c/internal/infrastructure/nftables/render_p2p.go#L49-L68) for uTP connection requests, DHT messages and UDP tracker connect requests. Data packets alone cannot identify an established uTP transfer.

Enable inbound payload sniffing with `"sniffing": { "enabled": true }` and keep `metadataOnly` off. If your `bittorrent` rule already sends both TCP and UDP to a blackhole, it covers these packets too. Leave `bittorrent` out of `destOverride`.

To block only UDP, add this rule before any catch-all route. Replace `deny` with the tag of your `blackhole` outbound.

```json
{ "network": "udp", "protocol": ["bittorrent"], "outboundTag": "deny" }
```

Initial detection uses the normal routing rules. On an open UDP link, the detector also checks individual packets in both directions, on all ports. It drops a matching packet only when the first applicable rule explicitly matches the protocol and points directly to a blackhole. Earlier exceptions still apply.

These later checks skip forced routes and do not rerun Lua scripts, select balancers or send webhooks. Only packets sent by the client can mark a user or populate the peer cache.

### Encrypted BitTorrent

Besides plain signatures, sniffing reports encrypted BitTorrent, matched by a `"protocol": ["bittorrent"]` rule:

- `bittorrent-cache`: TCP of unknown content to a peer the same user talked BitTorrent to in the last 10 minutes.
- `bittorrent-mse`: MSE/PE shaped TCP to a bare IP on a non-well-known port, from a user caught with strong BitTorrent evidence in the last hour. While marked, that user's other encrypted TCP to such destinations (Shadowsocks, obfs4, MTProto proxies) is matched too.

Users are told apart by email (client IP for inbounds without one). Accounts carrying other people's traffic are never marked:

- the bridge account `bridge_user`, which Xray sees as email `34` (its Remnawave user ID). Its flows are neither marked nor cached. Set the `XRAY_BITTORRENT_BRIDGE` environment variable to use another email, or set it empty for no bridge account;
- keys online from more than 8 IPs count as shared and are exempt from `bittorrent-mse`; this needs `"statsUserOnline": true` in the policy.

A plain HTTP request with a browser `User-Agent` (starting with `Mozilla/`) is never evidence and its destination is not cached, so a web page cannot get a user marked.

### User-hashed outbound selection

`userHash` maps each authenticated account's raw, case-sensitive `email` to an outbound in a sorted tag pool. Give each account a unique, nonempty email. Different emails can share an exit; duplicate emails share the same assignment. Selection stays stable across connections and restarts with the same email and pool. Adding, removing, or renaming pool tags can redistribute users.

Merge this routing fragment into your configuration, placing its TCP/UDP rule after existing rules that must take priority:

```json
{
  "routing": {
    "balancers": [
      {
        "tag": "client-exits",
        "selector": ["exit-"],
        "strategy": { "type": "userHash" }
      }
    ],
    "rules": [
      { "network": "tcp,udp", "balancerTag": "client-exits" }
    ]
  }
}
```

Each selected outbound must already have a stable public egress IP. There is no health-based failover: an unavailable chosen exit stays selected. Missing email or an empty pool uses the configured `fallbackTag`, or the default outbound when none is configured. Explicit balancer overrides take precedence.

Lua routing scripts can select the same mapping with `router.PickOutbound("client-exits", user)`, using the `user` argument supplied to `HandleRoute`.

## Usage with [Remnanode](https://github.com/remnawave/node)

Set `CUSTOM_CORE_URL` in Remnanode:

- **x86-64:**
```env
CUSTOM_CORE_URL=https://github.com/MakostaDev/UwURay/releases/latest/download/Xray-linux-64
```
- **ARM64 (aarch64):**
```env
CUSTOM_CORE_URL=https://github.com/MakostaDev/UwURay/releases/latest/download/Xray-linux-arm64-v8a
```

Then restart the container:
```bash
docker compose down remnanode && docker compose up -d remnanode && docker compose logs -f remnanode
```

## Donation

- **TRX(Tron)/USDT: `TGJetncBrGCQmkwpz9hfWDX5wv89ia6WqY`**
- **TON(GRAM)/USDT: `UQA5x7v29RmYeBRIn_7ifX9Tk1HavjZJduiH8-oPe7tC6B4L`**
- **BTC: `bc1q0am0h4l9arx3agcfntnkjm399t62vc9f8x0f0a`**
- **SOL/USDT/USDC: `865FJALSh6rUxQAFyVAd3A6nfp22ZhwzZugG71q6phgL`**
- **ETH/USDT/USDC: `0x34cEC6fCE7F607D24191F606c23DDB72A3857BFc`**

## Recommended tools

[![Remnawave](https://github.com/user-attachments/assets/a22d34ae-01ee-441c-843a-85356748ed1e)](https://docs.rw)

## License

[Mozilla Public License Version 2.0](https://github.com/MakostaDev/UwURay/blob/main/LICENSE)
