# Короткое автозаполнение в Chrome

`chrome_flash_autofill` — отдельная операция Windows Bridge v3 для короткого нативного клика в обычной вкладке текущего профиля Chrome. Операция использует штатный допуск `set_desktop_mode` для точного окна и уже одобренное подключение Chrome в Universal Hub.

## Почему нужен видимый шаг

| Маршрут | Результат аудита |
|---|---|
| `owner_chrome_hidden` и Universal Hub | `Target.createTarget({hidden:true})` создаёт цель без окна Chrome. Bridge проверяет отсутствие окна при открытии. У цели нет HWND и кадра оконного композитора. Для нативного шага нужна обычная вкладка того же профиля. |
| DOM, `Input.dispatchMouseEvent` и Playwright | Эти вызовы доставляют действие странице. В коде и протоколе нет подтверждённого способа через них вызвать и завершить нативное автозаполнение Google Password Manager в безоконной цели. |
| UIA и Win32 без фокуса | UIA Invoke и сообщения Win32 требуют существующего элемента или HWND. Репозиторий не подтверждает, что они запускают менеджер паролей Chrome без активации вкладки. |
| Offscreen HWND и отдельный Windows Desktop | Окно вне экрана само по себе не даёт интерактивного фокуса и доступной точки клика. `SendInput` применяется на активном input desktop. Bridge запрещает переключаться на отдельный desktop ради ввода. |

[CDP Target.createTarget](https://chromedevtools.github.io/devtools-protocol/tot/Target/#method-createTarget) · [CDP Browser.getWindowForTarget](https://chromedevtools.github.io/devtools-protocol/tot/Browser/#method-getWindowForTarget) · [CDP Input.dispatchMouseEvent](https://chromedevtools.github.io/devtools-protocol/tot/Input/#method-dispatchMouseEvent) · [Chromium PopupViewViews](https://chromium.googlesource.com/chromium/src/+/4814d8d756e9867e20ab452292b15ca7db155263/chrome/browser/ui/views/autofill/popup/popup_view_views.cc) · [Win32 OpenInputDesktop](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-openinputdesktop)

## Вызов

1. Откройте страницу входа в обычной вкладке нужного профиля Chrome и оставьте её выбранной в своём окне. Окно можно свернуть. `owner_chrome_hidden.preflight` с `connect_ws: true` использует действующие разрешения Hub и Chrome. Сам вызов вспышки подключение не открывает.
2. Используйте `set_desktop_mode` с обычным согласием владельца и `targets: [{"hwnd": <число>}]`. Передайте те же `agent_id`, `task_id` и выданный `mode_generation` в запросе ниже. `click` и необязательный `submit_click` задаются экранными координатами Windows для восстановленного окна. В окне с одной подходящей вкладкой достаточно имени хоста. При нескольких кандидатах на том же хосте передайте CDP `target_id` нужной обычной вкладки.
3. Вызовите Bridge RPC `durable_call` с постоянным `request_key`. Пример аргументов:

```json
{
  "op": "chrome_flash_autofill",
  "request_key": "login-entry-01",
  "agent_id": "agent",
  "task_id": "login-task",
  "args": {
    "agent_id": "agent",
    "task_id": "login-task",
    "mode_generation": 1,
    "target_hwnd": 12345,
    "host": "login.example.test",
    "warn_ms": 2500,
    "click": [480, 320],
    "submit_click": [480, 420]
  }
}
```

`warn_ms` задаёт задержку от передачи Toast в Windows до переключения окна. По умолчанию 2500 мс, допустимы 1000–5000 мс. Системные параметры уведомлений могут скрыть баннер. При ошибке отправки Toast ввод отменяется. Помощник запускается с `CREATE_NO_WINDOW` и при первом использовании регистрирует идентификатор уведомлений `FF.WindowsBridge` для текущего пользователя Windows. На экране действует штатное уведомление Bridge с кнопкой **Стоп**. [Microsoft Desktop Toast](https://learn.microsoft.com/en-us/windows/win32/shell/quickstart-sending-desktop-toast)

Bridge проверяет доступность интерактивного desktop, сохраняет активное окно и курсор, поднимает только окно из допуска и сверяет активную вкладку и HTTPS origin. Клики проходят через `SendInput` после проверки, что экранная точка принадлежит области страницы целевого окна. Целевой бюджет ввода составляет около 500 мс. Время решения Windows о фокусе и восстановления видно в `visible_ms`.

Сабмит выполняется только по указанной точке и только при наличии CSS-признака `input[type=password]:autofill` в главном документе. Если Chrome открывает список учётных записей или требует подтверждение Windows Hello, одного клика может быть недостаточно. Операция оставляет выбор и подтверждение владельцу. Квитанция подтверждает отправку клика и состояние восстановления. Для подтверждения входа проверьте состояние страницы отдельно.

При выходе из операции Bridge возвращает свёрнутому или скрытому Chrome его исходное состояние, восстанавливает окно и курсор. Если владелец уже начал работать на ПК, Bridge уступает ему фокус и курсор. `CHROME_FLASH_DESKTOP_UNAVAILABLE` означает блокировку, отключённую сессию или отсутствие интерактивного desktop. `CHROME_FLASH_TARGET_WINDOWLESS` означает безоконную цель. При `CHROME_FLASH_RESTORE_INCOMPLETE` причина указана в `cleanup_errors`. После таймаута запросите `request_status` с тем же ключом и сверьте состояние страницы перед повторным действием.
