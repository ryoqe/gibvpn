# GibVPN Smart 3.0.58

- Исправлен отказ Chrome в `3.0.57`: локальный SOCKS relay в `chrome_route.py` переведён с удалённого в Xray `26.12.31` формата `settings.servers` на плоский `settings` (`address`, `port`). Из-за этой ошибки порт `chrome-warp` не поднимался и весь трафик Chrome уходил в недоступный прокси.
- Переведены на плоский формат `settings` остальные outbound-протоколы в `builder.py`: VMess, Trojan и Shadowsocks (полная совместимость с Xray `26.12.31`).
