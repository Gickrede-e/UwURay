# UwURay

UwURay is a fork of [Xray-core](https://github.com/XTLS/Xray-core) based on [MakostaDev/UwURay](https://github.com/MakostaDev/UwURay). It adds BitTorrent detection on active UDP sessions and stable outbound selection by account.

[Download Linux binaries](https://github.com/Gickrede-e/UwURay/releases/latest) · [Remnawave Node setup](#remnawave-node) · [License](LICENSE)

## Fork features

- **BitTorrent detection** recognizes TCP handshakes, HTTP trackers, uTP connection requests, DHT messages and UDP tracker connections.
- **HTTP sniffing** extracts the host, request path and headers for routing.
- **Stable outbound selection** uses the `userHash` strategy to assign an exit by account email.
- **Geodata** comes from [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat).
- **REALITY** supports `requireMlkem768`, which defaults to `false`.
- **VLESS and Trojan** allow outbound connections without transport encryption.
- **Linux releases** include binaries and checksums for x86-64 and ARM64.

### BitTorrent routing

Enable payload sniffing on the inbound with `"sniffing": { "enabled": true }` and keep `metadataOnly` off. To block BitTorrent only on selected inbounds, add a rule like this to `routing.rules` before your catch-all rule. Replace `public-in` with your inbound tag and `BLOCK` with the tag of your blocking outbound.

```json
{ "inboundTag": ["public-in"], "protocol": ["bittorrent"], "outboundTag": "BLOCK" }
```

The `bittorrent` rule matches direct signatures and both encrypted traffic indicators below.

| Protocol | When it matches |
| --- | --- |
| `bittorrent-cache` | The detector cannot identify a TCP connection, but it saw the same user send BitTorrent traffic to that IP and port in the last 10 minutes. |
| `bittorrent-mse` | The detector saw strong BitTorrent evidence for the user in the last hour. A new TCP connection to an eligible public IP and port resembles an MSE/PE handshake. |

**False positives are possible.** While a user is marked, `bittorrent-mse` can also match encrypted connections such as Shadowsocks, obfs4 and MTProto proxies.

The `inboundTag` filter limits where the rule applies. User marks and cached peers are shared across inbounds by account email, falling back to the client IP when no email is available.

- **Shared keys.** With `"statsUserOnline": true` in the user’s policy, accounts connected from more than eight IPs at once are exempt from `bittorrent-mse`.
- **Browser requests.** HTTP requests with a `User-Agent` starting with `Mozilla/` neither mark the user nor add the destination to the peer cache.

### User-hashed outbound selection

`userHash` maps the account’s case-sensitive `email` to a sorted list of outbound tags. The same email selects the same exit across connections and restarts while the tag list stays unchanged. Different accounts can share an exit. Adding, removing or renaming tags can change assignments.

Give each account a unique, nonempty email. In this example, the balancer selects outbounds whose tags start with `exit-`. Place the TCP/UDP rule after any rules that should take priority.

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

If users need a consistent public IP, choose exits with fixed addresses. `userHash` keeps the selected exit even if it goes offline.

An explicit balancer override takes priority. If the email or pool is empty, UwURay uses `fallbackTag` when configured and otherwise uses the default outbound.

Lua routing scripts can call `router.PickOutbound("client-exits", user)` with the `user` argument from `HandleRoute`.

## Remnawave Node

Set `CUSTOM_CORE_URL` in the [Remnawave Node](https://github.com/remnawave/node) container’s environment. Choose the line for your server’s architecture.

**x86-64 (amd64)**

```env
CUSTOM_CORE_URL=https://github.com/Gickrede-e/UwURay/releases/latest/download/Xray-linux-64
```

**ARM64 (aarch64)**

```env
CUSTOM_CORE_URL=https://github.com/Gickrede-e/UwURay/releases/latest/download/Xray-linux-arm64-v8a
```

From the directory containing your Compose file, recreate the `remnanode` service and check its startup logs.

```sh
docker compose up -d --force-recreate remnanode
docker compose logs -f remnanode
```

## Donations

| Network | Assets | Address |
| --- | --- | --- |
| TRON | TRX, USDT | `TGJetncBrGCQmkwpz9hfWDX5wv89ia6WqY` |
| TON | TON (GRAM), USDT | `UQA5x7v29RmYeBRIn_7ifX9Tk1HavjZJduiH8-oPe7tC6B4L` |
| Bitcoin | BTC | `bc1q0am0h4l9arx3agcfntnkjm399t62vc9f8x0f0a` |
| Solana | SOL, USDT, USDC | `865FJALSh6rUxQAFyVAd3A6nfp22ZhwzZugG71q6phgL` |
| Ethereum | ETH, USDT, USDC | `0x34cEC6fCE7F607D24191F606c23DDB72A3857BFc` |

## Recommended tools

[![Remnawave](https://github.com/user-attachments/assets/a22d34ae-01ee-441c-843a-85356748ed1e)](https://docs.rw)

## License

[Mozilla Public License 2.0](LICENSE)
