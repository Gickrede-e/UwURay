# UwURay

UwURay — форк [Xray-core](https://github.com/XTLS/Xray-core) на базе [MakostaDev/UwURay](https://github.com/MakostaDev/UwURay). Здесь можно выборочно блокировать торренты, назначать каждому пользователю постоянный выход и настраивать маршруты по заголовкам и пути HTTP-запроса.

[Скачать для Linux](https://github.com/Gickrede-e/UwURay/releases/latest) · [Настроить Remnawave Node](#remnawave-node) · [Лицензия](LICENSE)

## Как блокировать торренты у обычных пользователей и не трогать трафик моста

Допустим, на выходной ноде у вас два входа. К `users-in` подключаются обычные пользователи, каждый со своим ключом. На `bridge-in` приходит трафик с других нод. У каждой из них своя учётка, а за ней могут сидеть десятки людей.

Если один человек запустит раздачу, метку может получить весь мост. Поэтому я бы проверял торренты на первой ноде, пока ещё видно, кто именно подключился. Тогда на выходной ноде достаточно проверять только `users-in`.

Пример `config.json`. Порт `1080` пропускает обычные запросы и блокирует BitTorrent. Порт `1081` играет роль моста и пропускает весь трафик напрямую.

```json
{
  "inbounds": [
    {
      "tag": "users-in",
      "listen": "127.0.0.1",
      "port": 1080,
      "protocol": "socks",
      "settings": { "udp": true },
      "sniffing": { "enabled": true }
    },
    {
      "tag": "bridge-in",
      "listen": "127.0.0.1",
      "port": 1081,
      "protocol": "socks",
      "settings": { "udp": true },
      "sniffing": { "enabled": false }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "BLOCK", "protocol": "blackhole" }
  ],
  "routing": {
    "rules": [
      {
        "inboundTag": ["users-in"],
        "protocol": ["bittorrent"],
        "outboundTag": "BLOCK"
      }
    ]
  }
}
```

### Что меняют `inboundTag` и `sniffing`

`inboundTag` ограничивает действие конкретного правила. Если на `bridge-in` нужен разбор доменов, там тоже можно включить `sniffing`. Блокировка выше по-прежнему коснётся только `users-in`, но ядро начнёт учитывать трафик моста при работе с метками и кэшем. Чтобы этого избежать, в примере на мосту стоит `"enabled": false`.

На `users-in` оставьте `metadataOnly` выключенным. Иначе ядро не увидит содержимое пакетов. Писать `bittorrent` в `destOverride` не нужно. Его место — в `protocol` у правила маршрутизации.

Фильтр распознаёт начало TCP-соединения BitTorrent, обращения к HTTP-трекерам, запросы на подключение по uTP, сообщения DHT и запросы к UDP-трекерам.

Первый UDP-пакет может быть самым обычным, а уже второй — запросом к трекеру. UwURay продолжает проверять пакеты в обе стороны уже после выбора маршрута. Если первое подходящее правило по протоколу ведёт в `blackhole`, ядро отбрасывает только совпавший пакет. Остальной трафик на том же сокете продолжает идти. Если ядро пропустило начало обмена по uTP, по остальным пакетам оно не всегда узнает торрент.

## Как закрепить выход за пользователем с помощью `userHash`

У Анны один профиль на телефоне и ноутбуке. Дома она сидит через Wi-Fi, в дороге переключается на мобильную сеть. Хочется, чтобы внешний IP при этом оставался прежним.

Для этого задайте пользователю постоянный `email`, например `anna@example.org`. В VLESS это поле у клиента в `settings.clients`. Регистр важен. Другому пользователю задайте отдельный `email`.

`userHash` сортирует теги выходов и по `email` выбирает один из них. Перезапуск ядра на выбор не влияет. Несколько человек могут попасть на один сервер. А если добавить, убрать или переименовать выход, часть пользователей сменит сервер.

Допустим, в `outbounds` уже есть `exit-de`, `exit-nl` и `direct`. В `selector` достаточно указать общий префикс `exit-`. Добавьте балансировщик в `routing.balancers`, а правило для TCP и UDP — в конец `routing.rules`, после блокировок и исключений.

```json
{
  "routing": {
    "balancers": [
      {
        "tag": "client-exits",
        "selector": ["exit-"],
        "strategy": { "type": "userHash" },
        "fallbackTag": "direct"
      }
    ],
    "rules": [
      { "network": "tcp,udp", "balancerTag": "client-exits" }
    ]
  }
}
```


## Маршрутизация по HTTP

В обычном HTTP ядро видит метод, путь и заголовки запроса. Скажем, на `files.example.org` нужно блокировать только запросы `GET` к файлам в `/backup/`. Для этого в `routing.rules` перед общим маршрутом добавьте ещё одно правило.

```json
{
  "inboundTag": ["users-in"],
  "protocol": ["http"],
  "attrs": {
    "host": "(?i)^files[.]example[.]org(:[0-9]+)?$",
    ":method": "^GET$",
    ":path": "^/backup/"
  },
  "outboundTag": "BLOCK"
}
```

В `attrs` используются регулярные выражения. Должны совпасть все три условия. Например, `GET /backup/copy.zip` на этом хосте попадёт в `BLOCK`, а `GET /photos/copy.zip` пройдёт. Учитывается первый запрос в соединении. В HTTPS путь и заголовки зашифрованы, так что там этот способ не сработает.

## Что ещё есть в форке

**REALITY.** По умолчанию `requireMlkem768` выключен. Если задать `"requireMlkem768": true` в серверном `streamSettings.realitySettings`, подключиться к прокси смогут только клиенты, которые предлагают `X25519MLKEM768` в начале TLS-соединения. Сначала проверьте, поддерживают ли это ваши клиенты.

**VLESS и Trojan.** Если две ноды уже связаны защищённым туннелем, на выходе можно указать `"security": "none"` в `streamSettings`. Для VLESS добавьте `"encryption": "none"` рядом с `id` в настройках выхода, а на принимающей ноде — `"decryption": "none"` в `settings` входа. Оставьте `flow` пустым с обеих сторон. В этой схеме `xtls-rprx-vision` не работает.

**Геоданные.** Форк берёт `geoip.dat` и `geosite.dat` из [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat). Для правил вроде `"ip": ["geoip:ru"]` нужен первый файл, для `"domain": ["geosite:cn"]` — второй. При ручной установке их проще всего положить рядом с `xray`.

## Remnawave Node

В [релизах UwURay](https://github.com/Gickrede-e/UwURay/releases/latest) лежат готовые сборки Linux и файлы `.dgst` с контрольными суммами. Ссылки ниже ведут на последний релиз. В ветке `main` уже могут быть изменения, которые в него ещё не вошли.

На сервере с [Remnawave Node](https://github.com/remnawave/node) выполните `uname -m`. Выберите одну строку под свою архитектуру и добавьте её в список `environment` сервиса `remnanode` рядом с `NODE_PORT` и `SECRET_KEY`.

**x86_64 (amd64)**

```yaml
- CUSTOM_CORE_URL=https://github.com/Gickrede-e/UwURay/releases/latest/download/Xray-linux-64
```

**aarch64 (arm64)**

```yaml
- CUSTOM_CORE_URL=https://github.com/Gickrede-e/UwURay/releases/latest/download/Xray-linux-arm64-v8a
```

Из каталога с файлом Compose пересоздайте контейнер и посмотрите логи.

```sh
docker compose up -d --force-recreate remnanode
docker compose logs -f remnanode
```

При удачной загрузке в логе появится `custom core downloaded and installed successfully`, а следом — версия запущенного ядра.

## Поддержать проект

| Сеть | Валюта | Адрес |
| --- | --- | --- |
| TRON | TRX, USDT | `TGJetncBrGCQmkwpz9hfWDX5wv89ia6WqY` |
| TON | TON (GRAM), USDT | `UQA5x7v29RmYeBRIn_7ifX9Tk1HavjZJduiH8-oPe7tC6B4L` |
| Bitcoin | BTC | `bc1q0am0h4l9arx3agcfntnkjm399t62vc9f8x0f0a` |
| Solana | SOL, USDT, USDC | `865FJALSh6rUxQAFyVAd3A6nfp22ZhwzZugG71q6phgL` |
| Ethereum | ETH, USDT, USDC | `0x34cEC6fCE7F607D24191F606c23DDB72A3857BFc` |

## Полезные ссылки

[![Remnawave](https://github.com/user-attachments/assets/a22d34ae-01ee-441c-843a-85356748ed1e)](https://docs.rw)

## Лицензия

[Mozilla Public License 2.0](LICENSE)
