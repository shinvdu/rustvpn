# Запуск клиентского демона в сетевом пространстве имён

[English](../en/netns-client.md) | [中文](../zh/netns-client.md) | **Русский**

Клиентский демон RustVPN управляет устройством TAP, маршрутами, DNS и (опционально)
nftables. В Linux всё это локально для пространства имён, поэтому `rustvpn-clientd`
может работать внутри одноразового сетевого пространства имён, не затрагивая хост.
Это удобно для CI, развёртываний sidecar/в контейнерах и для проверки правил
kill-switch без риска для связности хоста.

Два существующих флага делают это безопасным:

| Флаг | Назначение |
|---|---|
| `-socket PATH` | Использовать явный Unix-socket вместо `/run/rustvpn-client/client.sock`. |
| `-no-host-dns` | Не вызывать `resolvectl`; DNS в пространстве имён/контейнере обеспечивает вызывающая сторона. |

`-socket` уже поддерживался; `-no-host-dns` — дополнительный и по умолчанию выключен,
поэтому обычное поведение хоста не меняется.

## Переиспользуемый дымовой скрипт

[`scripts/netns-client-smoke.sh`](../../scripts/netns-client-smoke.sh) создаёт
временное пространство имён и пару veth, запускает демон с `-no-host-dns` и сравнивает
`ip route`, `/etc/resolv.conf` и список интерфейсов хоста до и после. Он никогда не
трогает `govpn-server`, `tap10`, `wg0` или любое существующее правило NAT/файрвола.
Всё удаляется при выходе (в том числе при сбое).

```bash
# Только проверка изоляции (profile/сервер не нужен)
sudo ./scripts/netns-client-smoke.sh

# С клиентским profile, сервер которого доступен по 192.0.2.1 из пространства имён
sudo -E RUSTVPN_PROFILE=/path/office.yaml \
     RUSTVPN_CLIENTD=target/debug/rustvpn-clientd \
     RUSTVPN_CLIENT=target/debug/rustvpn-client \
     ./scripts/netns-client-smoke.sh
```

Скрипт пропускается с кодом выхода `77`, если запущен не от root или `ip` недоступен.
Он не откатывается молча к сети хоста.

## Ручной рецепт

```bash
ip netns add vpncli
ip link add veth0 type veth peer name veth1
ip link set veth1 netns vpncli
ip -n vpncli link set lo up
ip -n vpncli link set veth1 up
ip addr add 192.0.2.1/24 dev veth0 && ip link set veth0 up
ip -n vpncli addr add 192.0.2.2/24 dev veth1
ip -n vpncli route add default via 192.0.2.1

# явный socket + DNS оставить вызывающей стороне
ip netns exec vpncli rustvpn-clientd \
  -socket /tmp/rsvpn.sock -no-host-dns -idle-timeout 30 &
ip netns exec vpncli rustvpn-client status --json --socket /tmp/rsvpn.sock

# Проверить TAP и туннель изнутри пространства имён
ip netns exec vpncli ip addr show rsvpn-gui
ip netns exec vpncli ping -c3 10.88.0.1

# Остановить и очистить
kill %1
ip netns del vpncli
ip link del veth0
```

## DNS в пространстве имён

`-no-host-dns` намеренно не трогает резолвер. Обеспечьте DNS одним из способов:

- запустить резолвер внутри пространства имён (например, `dnsmasq`, привязанный к
  адресу veth) и записать его адрес в `/etc/resolv.conf` пространства имён;
- передать DNS-сервер туннеля рабочей нагрузке напрямую; или
- внедрить `/etc/resolv.conf` через bind mount в контейнере.

Profile полного туннеля в пространстве имён по-прежнему требует записи DNS в profile
(проверка не меняется); `-no-host-dns` лишь пропускает вызов `resolvectl` на стороне хоста.

## Kill switch и MSS clamp внутри пространства имён

Обе функции используют локальные для пространства имён таблицы nftables, имена которых
привязаны к экземпляру демона (короткий хеш пути IPC-socket):

- `inet rustvpn_killswitch_<hash>` — kill switch полного туннеля, включается через
  `kill_switch: true`;
- `inet rustvpn_mss_<hash>` — опциональный TCP MSS clamp.

Поскольку сетевое пространство имён имеет собственное состояние nftables, тесты и CI
могут включить `kill_switch: true` и выполнять проверки утечек, не затрагивая хост.
**Не** запускайте тесты kill-switch на хосте вне одноразового пространства имён.
Привязка к экземпляру не даёт двум демонам RustVPN в одном пространстве имён удалять
таблицы друг друга; их можно перечислить:

```bash
ip netns exec vpncli nft list tables | grep rustvpn_
```

Profile полного туннеля в пространстве имён можно проверить:

```bash
ip netns exec vpncli curl -s --max-time 5 https://example.invalid
# Ожидается, что запрос пойдёт через туннель, а не через реальный адрес хоста.
ip netns exec vpncli nft list tables | grep rustvpn_killswitch_
```

## Пример контейнера

```bash
docker run --rm \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  -v /run/rustvpn-client:/run/rustvpn-client \
  rustvpn-clientd -socket /run/rustvpn-client/client.sock -no-host-dns
```

Дайте контейнеру собственное сетевое пространство имён и сделайте туннельный интерфейс
единственным выходом, если нужна маршрутизация только через контейнер. Действуют те же
флаги `-socket` и `-no-host-dns`; при отсутствии обоих флагов поведение хоста по
умолчанию не меняется.