<p align="center">
  <img src="docs/screenshots/logo.png" alt="" width="110">
</p>

<h1 align="center">MySafeAI</h1>

<p align="center">Русский · <a href="README.en.md">English</a></p>

<p align="center">
  <strong>Локальная защита AI-приложений и сайтов в браузере</strong><br>
  Локальная проверка внешнего IP через VPN и при прямом подключении. Пауза приложений до подтверждения адреса.
</p>

<p align="center">
  <a href="https://github.com/in-devp/MySafeAI/releases/latest"><img alt="Скачать MySafeAI" src="https://img.shields.io/github/v/release/in-devp/MySafeAI?label=%D0%A1%D0%BA%D0%B0%D1%87%D0%B0%D1%82%D1%8C&amp;style=for-the-badge&amp;color=7967c9"></a>
  <a href="LICENSE"><img alt="Лицензия MIT" src="https://img.shields.io/badge/%D0%BB%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-MIT-62b99c?style=for-the-badge"></a>
  <a href="https://go.payred.io/d/16fa8e70c3da3d4586d39b8f820b4e928f7275ccfc255b33"><img alt="Поддержать проект через PayRed" src="https://img.shields.io/badge/%D0%BF%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B0%D1%82%D1%8C-PayRed-d7889f?style=for-the-badge"></a>
</p>

<p align="center">
  <a href="https://github.com/in-devp/MySafeAI/actions/workflows/ci.yml"><img alt="CI macOS, Windows и Ubuntu" src="https://github.com/in-devp/MySafeAI/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/in-devp/MySafeAI/actions/workflows/extra-platforms.yml"><img alt="CI Arch Linux и FreeBSD" src="https://github.com/in-devp/MySafeAI/actions/workflows/extra-platforms.yml/badge.svg?branch=main"></a>
</p>

<p align="center">
  <a href="#скачать">Скачать</a> ·
  <a href="#как-работает-защита">Возможности</a> ·
  <a href="#интерфейс">Интерфейс</a> ·
  <a href="docs/guide.md">Руководство</a> ·
  <a href="#поддержать-проект">Поддержать</a>
</p>

## Скачать

| Система | Apple Silicon / ARM64 | Intel / AMD x64 |
| --- | --- | --- |
| **macOS 14+** | [ZIP](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-macOS-arm64.zip) | [ZIP](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-macOS-x64.zip) |
| **Windows 10+** | [ZIP](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Windows-arm64.zip) | [ZIP](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Windows-x64.zip) |
| **Ubuntu 26.04** | [DEB](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Linux-arm64.deb) · [TAR.GZ](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Linux-arm64.tar.gz) | [DEB](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Linux-x64.deb) · [TAR.GZ](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Linux-x64.tar.gz) |
| **Arch Linux** | — | [PKG.TAR.ZST](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Arch-x64.pkg.tar.zst) |
| **FreeBSD 15.1** | — | [TAR.GZ](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-FreeBSD-amd64.tar.gz) |

[Все релизы](https://github.com/in-devp/MySafeAI/releases) · [SHA-256](https://github.com/in-devp/MySafeAI/releases/latest/download/SHA256SUMS.txt)

**Расширение для браузера:** [Chrome / Edge / Brave / Chromium](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Browser-Chromium.zip) · [Firefox](https://github.com/in-devp/MySafeAI/releases/latest/download/MySafeAI-Browser-Firefox.zip) · [Установка](docs/browser-extension.md). В этом выпуске устанавливается вручную; для обычного Firefox доступна временная загрузка до подписания дополнения Mozilla.

<details>
<summary><strong>Как установить</strong></summary>

- **macOS** — распакуйте ZIP, перенесите `MySafeAI.app` в «Программы» и откройте оттуда. Сборка подписана ad-hoc, macOS может запросить подтверждение в «Конфиденциальность и безопасность».
- **Windows** — распакуйте ZIP и запустите `MySafeAI-Desktop.exe`. Приложению нужен Microsoft WebView2 Runtime.
- **Ubuntu** — установите DEB командой `sudo apt install ./MySafeAI-Linux-*.deb` и откройте приложение из меню.
- **Arch Linux** — установите пакет командой `sudo pacman -U ./MySafeAI-Arch-x64.pkg.tar.zst` и откройте приложение из меню.
- **FreeBSD** — установите зависимости командой `sudo pkg install gtk4 webkit2-gtk_60 glib-networking`, распакуйте архив и запустите `./mysafeai` в графическом сеансе.

</details>

## Интерфейс

<table>
  <tr>
    <th>macOS · обзор защиты</th>
    <th>Arch Linux · работа в фоне</th>
  </tr>
  <tr>
    <td valign="top"><img src="docs/screenshots/macos.png" alt="Окно MySafeAI на macOS с подтверждённым VPN, внешним IP и проверками IPv4, IPv6 и DNS" width="430"></td>
    <td valign="top"><img src="docs/screenshots/arch.png" alt="Настройки MySafeAI на Arch Linux с включённым режимом «Только в трее»" width="390"></td>
  </tr>
</table>

На скриншоте macOS использован демонстрационный IP.

## Как работает защита

- **Подтверждение IP.** Один HTTPS-источник на каждую доступную версию IP проверяет адрес через VPN, Wi-Fi или Ethernet. По умолчанию используется ipify. MySafeAI предлагает разрешить новый адрес и держит выбранные приложения и их дочерние процессы на паузе до подтверждения. Команда `mysafeai run -- codex` проверяет подключение перед запуском.
- **Управление защитой.** Защиту можно отключить до ручного включения или приостановить на 15 минут. MySafeAI остаётся открытым. Время окончания паузы сохраняется при перезапуске, а при возобновлении MySafeAI заново проверяет подключение.
- **Правила подключения.** Прямые IP разрешаются отдельно. Для каждого приложения можно выбрать автоматический режим, «Только VPN», проверку маршрута до сервиса или системный прокси с PAC. Правила поддерживают IP, подсети CIDR, страны и доверенные локальные сети.
- **Диагностика.** Проверка утечек сравнивает прямой и системный выход, проверяет IPv6 и маршруты DNS. События хранятся в локальном журнале.
- **AI-сайты в браузере.** Расширение отдельно защищает ChatGPT/OpenAI, Claude, Cursor и Gemini/AI Studio. Оно получает состояние приложения через Native Messaging и блокирует новые запросы выбранных сервисов, пока подключение не подтверждено. Остальные сайты работают; системный прокси не меняется. [Подключение и ограничения](docs/browser-extension.md).
- **Свои сайты и язык.** Добавляйте до 50 собственных доменов в расширении, включая их поддомены. В приложении и расширении доступны русский, английский и автоматический выбор языка системы.
- **Режим «Только в трее».** Окно можно скрыть, пока защита работает. На macOS значок в строке меню открывает компактную панель. На Linux и FreeBSD нужен системный трей с поддержкой StatusNotifierItem.

MySafeAI работает локально, без аккаунта. Сервисы проверки IP видят адрес своих запросов. Маршруты DNS проверяются локально, внешний тест через bash.ws включается отдельно. Процессная защита реагирует на изменения маршрута и результаты проверок. WebRTC остаётся вне охвата диагностики и блокировки расширения. Сетевую блокировку пакетов при обрыве обеспечивает VPN-клиент с собственным kill switch.

### Что изменилось в 0.4.8

На macOS откройте **Настройки → Строка меню** и включите **«Показывать внешний IP в строке меню»**. Выберите IPv4 или IPv6. Правый клик по значку показывает время последней успешной проверки и позволяет скопировать адрес. [Подробнее](docs/releases/0.4.8.md).

### Что изменилось в 0.4.7

MySafeAI распознаёт типичные адреса Fake-IP и проверяет внешний IP отдельно. Если рабочий VPN обслуживает только внутренние домены, его DNS больше не мешает проверять ChatGPT на другом туннеле при наличии явных правил Split DNS. [Подробности и ограничения](docs/releases/0.4.7.md).

### Что изменилось в 0.4.6

На macOS защита продолжает работать, если после закрытия по таймеру приложение ещё числится в системе. Журнал показывает время до секунды и этап сбоя. Подтверждение IP учитывает тип подключения и выбранное правило. [Подробности выпуска](docs/releases/0.4.6.md).

### Что изменилось в 0.4.5

На macOS обновления локального IPv6 для AirDrop и Continuity больше не останавливают приложения, если эти интерфейсы не используются для маршрутизации. [Подробности выпуска](docs/releases/0.4.5.md).

### Что изменилось в 0.4.4

На macOS окно подтверждения IP открывается поверх полноэкранных приложений. Если текущий IP не удалось проверить, карточка показывает последний известный адрес с отдельной пометкой. [Подробности выпуска](docs/releases/0.4.4.md).

### Что изменилось в 0.4.3

Проверка IP один раз повторяет запрос к тому же источнику после временного сетевого сбоя. Это уменьшает число коротких пауз при работающем VPN. [Подробности выпуска](docs/releases/0.4.3.md).

### Что изменилось в 0.4.2

Расширение отзывает временное разрешение, даже если MySafeAI запретил доступ прямо во время его применения браузером. [Подробности выпуска](docs/releases/0.4.2.md).

### Что изменилось в 0.4.1

Проверка подключения использует один HTTPS-источник для каждой доступной версии IP. По умолчанию это ipify. Если настроен свой источник, MySafeAI использует его первым. [Подробности выпуска](docs/releases/0.4.1.md).

### Что изменилось в 0.4.0

Windows повторно использует сведения о том же экземпляре процесса и снимки потоков уже остановленных программ. Проверка маршрута больше не перечисляет все адаптеры для каждого адреса; сохранена область действия IPv6 DNS. Медленные DNS/PAC и IP-сервисы проверяются независимо и не задерживают подтверждение других приложений. Добавлены расширения браузера и локальный компонент связи для macOS, Windows, Linux/Arch и FreeBSD. [Подробности выпуска](docs/releases/0.4.0.md).

[Настройка защиты, диагностика и сборка из исходников](docs/guide.md)

## Поддержать проект

MySafeAI бесплатный, исходный код открыт по лицензии [MIT](LICENSE). Можно поддержать разработку добровольным донатом через [PayRed](https://go.payred.io/d/16fa8e70c3da3d4586d39b8f820b4e928f7275ccfc255b33) или поставить звезду репозиторию.

[Сообщить об ошибке или предложить улучшение](https://github.com/in-devp/MySafeAI/issues/new)
