# GibVPN Smart 3.0.57

- Обновлён движок Xray-core с `26.7.28` до `26.12.31` (с проверенной контрольной суммой SHA-256 и свежими базами `geoip.dat` / `geosite.dat`).
- Переведён формат VLESS outbound на плоский `settings` (`address`, `port`, `id`, `encryption`, `flow`), обязательный для Xray 26.12.31 (убрано устаревшее поле `settings.vnext`, при этом чтение старых форматов сохранено для совместимости).
- Добавлена поддержка параметра `fm` (`streamSettings.finalmask`) из VLESS-ссылок подписки — фрагментация TLS ClientHello для обхода DPI теперь передаётся в Xray так же, как в мобильных клиентах.
- Добавлена поддержка `alpn` для TLS, поля `extra` для XHTTP и нового поля `host` в `wsSettings` вместо устаревшего `headers.Host`.
