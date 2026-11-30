# mtproxy_checker3

Минимальный чекер MTProto-прокси. **Никаких зависимостей** — только стандартная библиотека Python:
без scapy, без Npcap, без nmap, без прав администратора.

## Как работает

1. **TCP connect** к каждому прокси — обычный сокет, ядро само отправляет SYN.
2. **Рукопожатие MTProto** по типу секрета:
   - `32 hex` — obfuscated2 + `req_pq_multi` → ждём `resPQ` от дата-центра Telegram;
   - `dd…` — то же в режиме padded intermediate;
   - `ee…` — fake TLS: ClientHello с подписью `HMAC(secret, hello)` и проверка
     ответной подписи ServerHello (подделать, не зная секрет, нельзя).

Если режим не подошёл, перебираются остальные (abridged → intermediate → dd) на новом соединении.

## Уникальность: `IP:порт:секрет`

После DNS полные дубли отбрасываются: один и тот же `IP:порт:секрет` под разными именами хостов
проверяется один раз, а все имена сохраняются в колонке `aliases` в CSV.

Склейка по одному `IP:порт` **специально не делается**: на одном сокете живёт десятки независимых
прокси с разными секретами (в текущих списках — до 140 на адрес), и проверка одного секрета ничего
не говорит про остальные.

Скрипт печатает статистику: сколько хостов резолвилось, сколько уникальных IP, сколько уникальных
`IP:порт`, сколько целей `IP:порт:секрет` и сколько дублей убрано. В конце — сколько рабочих прокси
и сколько уникальных IP среди них.

## Файлы

| Файл | Что |
|---|---|
| `mtproxy_checker3.py` | сам чекер (~470 строк, без зависимостей) |
| `config.json` | настройки (создаётся при первом запуске) |
| `run.cmd` | запуск двойным щелчком |
| `mtproxy3_ok.txt` | ссылки `t.me/proxy` рабочих прокси |
| `mtproxy3_ips.txt` | IP-адреса + строки маршрутов MikroTik |
| `mtproxy3_check.csv` | рабочие прокси: время TCP, режим, сервер, `aliases`, ссылка |

## config.json

```json
{
  "threads": 5,
  "tcp_timeout": 5.0,
  "mt_timeout": 8.0,
  "route_interface": "vpn_vds2",
  "sources": [
    "https://raw.githubusercontent.com/tgmtproxy/telegram-mtproto-proxy-list/main/proxies.txt",
    "https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt"
  ]
}
```

| Ключ | Смысл |
|---|---|
| `threads` | сколько потоков (по умолчанию **5**) |
| `tcp_timeout` | таймаут TCP-соединения, сек |
| `mt_timeout` | таймаут рукопожатия MTProto, сек |
| `route_interface` | шлюз-интерфейс MikroTik |
| `sources` | список URL со списками прокси |

Важно про `threads`: при 5 потоках полный прогон идёт долго (около 10–15 минут), потому что каждая
мёртвая цель ждёт таймаута. Для быстрой проверки поднимите до 32–64 — станет ~2 минуты.

## Запуск

```powershell
run.cmd                 :: обычный запуск
run.cmd --limit 200     :: только первые 200 записей
python mtproxy_checker3.py --limit 200
```

## mtproxy3_ips.txt

```
# mtproto_ok: 8 IP (verified MTProto handshake)
91.107.244.252
...

# MikroTik: Winbox -> Terminal, paste the block below
/ip route add dst-address=91.107.244.252/32 gateway=vpn_vds2 comment="mtproto"
```

Убрать маршруты потом: `/ip route remove [find comment="mtproto"]`.

## Отличия от checker2

| | checker2 | checker3 |
|---|---|---|
| SYN-скан, Npcap, scapy | есть (или движок tcp) | нет |
| TTL в сортировке | есть | нет, сортировка по времени TCP |
| Потоки | 32 | из конфига, по умолчанию 5 |
| Зависимости | scapy + Npcap | нет |
| Код | ~870 строк | ~470 строк |
