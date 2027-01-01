# ЭЦП Токен

Бесплатное приложение для подписи документов на iPhone, Android, Mac и Windows. Подходит ИП и руководителям ООО, у которых уже есть Рутокен с ключом и сертификатом. Регистрация не нужна.

Выберите один или несколько файлов, подключите Рутокен и подтвердите подписание. Закрытый ключ остаётся на токене. Для проверки входящей подписи токен не нужен.

[Сайт приложения](https://ravelin-ai.ru/digital-signature/) · [Как установить](https://ravelin-ai.ru/digital-signature/#release) · [Вопросы и ответы](https://ravelin-ai.ru/digital-signature/#faq)

## Скачать

| Платформа | Установка | Подключение |
| --- | --- | --- |
| iPhone · iOS 16.2 и новее | [App Store](https://apps.apple.com/ru/app/id6852271131) | NFC или USB |
| Android 8 и новее · ARM | [Google Play](https://play.google.com/store/apps/details?id=ru.ravelin_ai.ecptoken) · [RuStore](https://www.rustore.ru/catalog/app/ru.ravelin_ai.ecptoken) | NFC или USB Host |
| macOS 14 и новее · Apple Silicon и Intel | [Скачать DMG](https://ravelin-ai.ru/digital-signature/mac/EcpToken-Mac-Universal.dmg) | USB |
| Windows 10 и 11 · x64 · бета | [Скачать EXE](https://ravelin-ai.ru/digital-signature/windows/Ravelin.EcpToken-win-Setup.exe) · [Драйвер Рутокена](https://www.rutoken.ru/support/download/windows/) | USB |

Для подписания нужен Рутокен ЭЦП 3.0 с ключом ГОСТ Р 34.10-2012 на 256 бит и действующим сертификатом. Для работы по NFC эту технологию должны поддерживать и телефон, и токен. Приложение не выпускает сертификаты.

## Что отправить получателю

- **Отсоединённая подпись.** Отправьте исходный документ и файл `.sig` вместе. Если у получателя уже есть неизменённый оригинал, хватит одной подписи.
- **Присоединённая подпись.** Отправьте один файл `.sig`. Внутри него уже есть документ.

Формат выбирайте по требованиям получателя. Проверка соответствия подписи файлу сама по себе не устанавливает квалифицированный статус подписи.

## Как устроено приложение

| Исходники | Что можно проверить |
| --- | --- |
| [iPhone и общий код для Apple](clients/Podpis/) | [Обмен с токеном](clients/Podpis/App/Token.m), [проверка подписи](clients/Podpis/App/Verification.m), [защита PIN](clients/Podpis/App/SavedPIN.swift) |
| [Android](clients/Android/) | [USB и NFC](clients/Android/app/src/main/java/ru/ravelin_ai/ecptoken/Rutoken.java), [контейнер подписи](clients/Android/app/src/main/java/ru/ravelin_ai/ecptoken/Cades.java), [биометрия](clients/Android/app/src/main/java/ru/ravelin_ai/ecptoken/SavedPin.java) |
| [Mac](clients/Mac/) | [Подписание и экспорт](clients/Mac/Workflow.swift), [Touch ID](clients/Mac/TouchPIN.swift), [обновления](clients/Mac/UpdateDriver.swift) |
| [Windows](clients/Windows/) | [USB](clients/Windows/Core/Usb.cs), [Windows Hello](clients/Windows/Core/HelloPin.cs), [обновления](clients/Windows/Core/WindowsUpdates.cs) |
| Встроенный сервер MCP | [Mac](clients/Mac/MCPService.swift) и [Windows](clients/Windows/Core/McpServer.cs). Владелец подтверждает подписание в приложении. |

Сохранение PIN включается по желанию. Для каждого нового подписания всё равно нужны сам Рутокен и подтверждение владельца. Документы обрабатываются на устройстве. Для проверки отзыва сертификатов и обновлений приложения могут потребоваться сетевые запросы.

[Сборка и тесты](BUILDING.md) · [Сообщить о проблеме безопасности](SECURITY.md)

## Лицензия

Собственный код приложения и тестов доступен по [лицензии MIT](LICENSE). Сторонние библиотеки и ресурсы сохраняют лицензии своих авторов. Библиотеки Рутокена загружаются отдельно при сборке. См. [соглашение Рутокена](https://download.rutoken.ru/License_Agreement.pdf), уведомления для [Apple](clients/Podpis/App/ThirdPartyNotices.txt) и [Android](clients/Android/app/src/main/assets/ThirdPartyNotices.txt).
