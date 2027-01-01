# Mord — Русский (ru-RU)

brand-subtitle = Тюремщик Небесных Камер
sidebar-section = Орлиное Гнездо
nav-sky-cells = Небесные камеры
nav-warrants = Ордера
nav-cell-keys = Ключи сети
nav-dungeon-log = Журнал
engine-kernel-enforcing = Режим ядра активен
engine-bridge-enforcing = Мост активен
language-label = Язык

page-apps-title = Небесные камеры
page-profiles-title = Сохранённые ордера
page-interfaces-title = Ключи сети и интерфейсы
page-engine-title = Движок и журнал
apps-subtitle = В камерах: { $running } • ключей готово: { $configured }
profiles-subtitle = Сохранённых ордеров: { $count }
interfaces-subtitle = Настроено: { $configured } • не настроено: { $unconfigured }
btn-tray = Трей
btn-refresh = Обновить
btn-cage-app = В камеру

kpi-prisoners = Приложений в камерах
kpi-keys-ready = Ключей готово
kpi-scoped-dns = Собственный DNS
kpi-enforcement = Режим изоляции
kpi-kernel-mode = Режим ядра
kpi-bridge-mode = Режим моста
kpi-dns-sub = Интерфейсы с DNS-серверами
kpi-total-tracked = Всего отслеживается: { $count }
kpi-vpn-up = Активных VPN: { $count }
panel-managed-apps = Запущенные приложения и активные правила
filter-apps-placeholder = Поиск приложений, VPN, прокси...
btn-clear-exited = Очистить заверш.
empty-cells-title = Небесные камеры пусты
empty-cells-body = Нет золота — нет узников. Запустите приложение в камере с привязкой к VPN-туннелю, интерфейсу или HTTP/SOCKS5-прокси.
btn-throw-in-cell = Запустить приложение
col-app = Приложение
col-connection = Подключение / Прокси
col-traffic = Трафик
col-dns = DNS
col-pid = PID
col-status = Статус
col-uptime = Время
col-actions = Действия
status-running = Работает
status-exited = Завершён
status-sealed = Запечатан
status-running-sealed = Запущен (Сеть закрыта)
btn-stop = Стоп
btn-kill = Убить
btn-inspect = Обзор
btn-relaunch = Перезапуск
badge-docker = Docker
rules-badge = { $count ->
    [one] +{ $count } правило
    [few] +{ $count } правила
   *[other] +{ $count } правил
}
active-rules-count = { $count ->
    [one] { $count } активное правило
    [few] { $count } активных правила
   *[other] { $count } активных правил
}

seal-banner-title = Камера запечатана — сеть на паузе
seal-banner-sub = Весь трафик (включая VPN и Docker) заблокирован, а открытые сокеты разорваны до снятия печати.
btn-seal-network = Запечатать сеть
btn-unseal = Снять печать
btn-live-edit = Менять на лету
btn-edit-rules = Правила
auto-seal-label = Авто-запечатывать сеть при редактировании (без утечек)
live-edit-title = Горячая смена маршрутизации
badge-zero-restart = Без перезапуска
label-default-egress = Основной выход
tab-conn-vpn = Подключение / VPN
tab-proxy = Прокси
label-dns-policy = Политика DNS
tab-dns-auto = Авто
tab-dns-custom = Свой
tab-dns-system = Система
label-split-routes = Маршруты, локальный Docker и корп. VPN
label-moon-door-short = Лунная дверь (Kill-Switch)
label-sever-sockets = Разорвать текущие соединения
desc-sever-sockets = Закрыть keep-alive сокеты, чтобы приложение сразу переключилось на новые правила
btn-cancel = Отмена
btn-apply-live = Применить
btn-apply-unseal = Применить и открыть
sec-process-runtime = Процесс
sec-traffic = Трафик и соединения
sec-egress-dns = Привязка сети и DNS
sec-launch-config = Параметры запуска
sec-split-rules = Правила маршрутизации
stat-downloaded = ↓ Скачано
stat-uploaded = ↑ Отдано
stat-idle = Простой
stat-stopped = Остановлен
btn-save-warrant = Сохранить ордер
btn-warrant-saved = Ордер сохранён

preset-allow-docker = + Разрешить Docker
preset-local-lan = + Локальная сеть
route-priority-hint = Сверху вниз · первое совпадение
route-empty-hint = Доп. правил нет — 100% трафика идёт через основной выход. Выберите пресет или введите подсеть/домен ниже.
route-smart-placeholder = напр. 172.17.0.0/16, *.corp.internal
route-label-placeholder = Метка (напр. Docker API, Корп. Git)
route-action-direct = Напрямую (Хост)
route-action-conn = Подключение / VPN
route-action-proxy = HTTP / SOCKS5 Прокси
route-action-block = Блок (Лунная дверь)
route-direct-hint = В обход VPN через маршруты хоста
route-block-hint = Безусловно блокировать совпадения
btn-add-rule = Добавить

launcher-title = Бросить приложение в камеру
launcher-desc = Привяжите приложение или команду к настроенному VPN-туннелю, интерфейсу или HTTP/SOCKS5-прокси.
step-1-app = 1. Приложение или команда
step-2-egress = 2. Основное подключение
tab-installed = Установленные
tab-custom-cmd = Команда
quick-docker-title = Разрешить доступ к локальному Docker
quick-docker-desc = Прямой доступ к подсетям Docker (172.17/16, 172.18/15, 192.168.65/24) и *.docker.internal
advanced-section-title = Дополнительно: маршруты, свой DNS и старт под печатью
moon-door-title = Лунная дверь (строгий Kill-Switch)
moon-door-desc = При обрыве туннеля трафик блокируется и никогда не уходит через другой интерфейс
start-sealed-title = Запустить запечатанным (без сети)
start-sealed-desc = Приложение стартует офлайн, пока вы не закончите настройку правил и не снимете печать
optional-warrant-label = Опционально: сохранить как ордер
optional-warrant-placeholder = Имя ордера (напр. Рабочий браузер)
btn-lock-in-cell = Запереть в камере
search-conns-placeholder = Поиск подключений, VPN, IP...

empty-profiles-title = Нет сохранённых ордеров
empty-profiles-body = Сохраняйте связки «Приложение + VPN + Маршруты» для запуска в один клик.
btn-create-in-launcher = Создать в лаунчере
btn-launch = Запустить

sec-configured-conns = Настроенные подключения
sec-configured-sub = Именованные интерфейсы и изолированные VPN-туннели для запуска
sec-detected-vpns = Обнаруженные VPN-клиенты
sec-unconfigured-ifaces = Ненастроенные интерфейсы ОС
btn-import-conf = Добавить VPN / SSH туннель
btn-configure = Настроить
btn-connect = Подключить
btn-open = Открыть
route-default-label = Шлюз по умолч.
search-ifaces-placeholder = Поиск интерфейса, IP, DNS...

sec-engine-status = Состояние сетевого движка
sec-install-modes = Установка и режимы изоляции
sec-event-log = Журнал событий движка
btn-recheck-engine = Проверить снова
