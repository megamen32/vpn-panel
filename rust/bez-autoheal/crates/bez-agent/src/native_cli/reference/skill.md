---
name: bezvpn
description: Управляет BezVPN на этом компьютере командой bezvpn. Используйте, когда сайт или API не открывается, отвечает «недоступно в вашей стране» или обрывается по таймауту, и когда просят пустить сайт через VPN, напрямую или через другую страну. Use when a site or API is blocked, times out or is unavailable in this region.
---

Полное руководство вшито в программу и подходит к установленной версии. Прочитайте его до первого изменения:

```sh
bezvpn help full
```

Коротко: `bezvpn status` показывает состояние, `bezvpn site example.com` показывает путь сайта, `bezvpn site example.com vpn` его меняет, `bezvpn site example.com default` возвращает как было. Файлы в папке BezVPN руками не правьте: клиент собирает их заново.
