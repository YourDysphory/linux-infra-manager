# AUDIT_REPORT.md — технический аудит ULIM

Дата: 2026-12-13 · Версия: 0.4.0.EXP · Аудитор: инженерная сессия OpenCode
Диапазон: коммиты `06d8e31..67caf5a` (15 коммитов)

## 1. Общая оценка

- **Исходное состояние:** зрелый по структуре проект (ядро + контракт модулей + TUI + CLI), 170 тестов, но много ALT-специфичных дефектов и неоднородных контрактов между модулями и движком развёртывания.
- **Итоговое состояние:** 201 unittest OK; исправлено 24 подтверждённых дефекта; 7 новых модулей; стенд ДЭ 09.02.06 (6 ВМ ALT 11.1.1) используется для живых проверок.
- **Оценка качества:** ядро и модель транзакций спроектированы хорошо (бэкап → атомарная запись → проверка → откат, без внешних зависимостей). Основной класс проблем — контракты между компонентами и переносимость на ALT. Аудит не исчерпывающий: 13 «допом»-модулей и интерактивный TUI не проверялись.

## 2. Архитектура

Структура: `bin/ulim` → `core/cli.py` → `core/context.py` (снимок системы → топология → модули → view) → `modules/<id>/module.py` (контракт BaseModule) → `core/deployment_engine.py` (транзакция) → `ui/` (curses TUI).

Найденные архитектурные проблемы:
- **Неоднородный контракт `reconfigure`/`prepare_apply`:** одни модули обновляли `plan.files`/`plan.commands`, другие — переприсваивали списки; движок читал исходные объекты. Последствия: устаревшие конфиги и потерянные команды.
- **Дублирование логики имён юнитов** между дистрибутивами (bind/node-exporter/docker/sshd и др.).
- **Пути конфигов, вычисляемые до установки пакетов** (bind: named.conf появляется только после install).

Выполненные улучшения: синхронизация `plan.files` в `_apply_settings`, мутация команд на месте, `detect_service` с предпочтениями дистрибутива, пересчёт layout после установки, новые модули по единому контракту.

## 3. Найденные баги (все подтверждены на стенде и исправлены)

| # | Дефект | Причина | Файл | Серьёзность | Исправление | Проверка |
|---|---|---|---|---|---|---|
| 1 | Порт sshd не менялся на ALT | писалось в `/etc/ssh`, ALT читает `/etc/openssh` | modules/sshd | P1 | путь по дистрибутиву | порт 2026, MaxAuthTries 2 |
| 2 | bind не стартовал | юнит `named` вместо `bind` | modules/bind | P1 | detect_service | bind active |
| 3 | DNS не отвечал в LAN | `listen-on` только 127.0.0.1 (в ALT — в options.conf) | modules/bind | P1 | правка options.conf + named.conf | dig @192.168.100.2 |
| 4 | node-exporter не стартовал | юнит `prometheus-node-exporter` вместо `prometheus-node_exporter` | modules/node-exporter | P2 | detect_service | active |
| 5 | OSPF не работал | `ospfd=no` в daemons при `enable_ospf=true` | modules/frr | P1 | включение демона | `show ip ospf` |
| 6 | samba-dc не стартовал | служба запускалась до provision | modules/samba-dc | P1 | порядок provision → служба | домен AU-TEAM.IRPO |
| 7 | docker не стартовал | в ALT нет `docker.service` (podman) | modules/docker | P2 | предпочесть podman.socket | podman.socket active |
| 8 | DHCP не раздавал | неверный LAN-интерфейс, нет `dhcp-range` | modules/dnsmasq | P1 | ранжирование интерфейса, пересчёт диапазона | аренда 192.168.100.172 |
| 9 | `KeyError: 'dhcp_end'` | `--set dhcp_start` без `dhcp_end` | modules/dnsmasq | P2 | guard в render/health | тест |
| 10 | Устаревший конфиг на диске после `--set` | `reconfigure` не обновлял `plan.files` | core/cli.py | P1 | синхронизация после reconfigure | wireguard apply OK |
| 11 | Команды из `prepare_apply` не выполнялись | `plan.commands` переприсваивался | core/deployment_engine + модули | P1 | мутация списка на месте | users OK |
| 12 | wireguard health падал после смены подсети | старый адрес не снимался, адрес добавлялся до `ip link up` | modules/wireguard | P1 | flush + порядок + replace | handshake + ping |
| 13 | ГОСТ-CA: `invalid digest type` | не указан `md_gost12_256` | modules/ca | P2 | дайджест и engine во всех операциях | ГОСТ-сертификат выпущен и проверен |
| 14 | ГОСТ-CA: verify не проверял | `openssl verify` без движка | modules/ca | P3 | повтор с `-engine gost` | OK |
| 15 | domain-users падал на группе | группа `hq` не создавалась | modules/domain-users | P2 | создание группы при отсутствии | hquser1/2 в домене |
| 16 | NotImplementedError у модулей без конфигов | база бросает исключение | domain-users, ca, yandex-browser | P2 | пустой `render` | apply OK |
| 17 | RAID не монтировался | не было mkfs/mount/fstab | modules/raid | P2 | команды + fstab | md0 смонтирован |
| 18 | RAID создавался как md127 | имя `/dev/md/ulim` | modules/raid | P3 | `/dev/md0` | `md0 : active raid0` |
19 | NFS-экспорт нельзя выбрать | константа `/srv/nfs/ulim` | modules/nfs-server | P3 | `--set nfs-server:share` | `/raid/nfs` экспортирован |
| 20 | NFS-клиент не монтировал | нет автоопределения сервера/ARP пуст | modules/nfs-client | P2 | поиск по 2049 + пробуждение ARP | `/mnt/nfs` смонтирован |
| 21 | chrony без stratum | нет параметра | modules/chrony | P3 | `--set chrony:stratum` | `local stratum 5` |
| 22 | apt install падал на устаревшем индексе | нет `apt-get update` | core/packaging.py | P2 | обновление один раз за процесс | httpd/ansible OK |
| 23 | `bin/ulim` не исполнялся из архива | нет бита +x | bin/ulim | P3 | chmod в git | 100755 |
| 24 | Кривой порт в конфигах | `--set nginx:port=abc` → `listen abc` | nginx, httpd, chrony | P3 | валидация значения | тесты |

## 4. Security Audit

Проверено: отсутствие `shell=True`, `os.system`, `eval/exec`; все внешние команды через `core.system.run` со списком argv и таймаутами; кавычки в fleet (`shlex.quote`), проверка пути `mktemp` регуляркой; `conf/*.conf` исключается из tar при deploy (секреты не уезжают); бэкапы каталогов 0700 / манифест 0600; sudoers-файлы 0440; пароль домена в скрипте 0700; SSH-ключ вместо пароля в командах.

Остаточные риски:
- `--set mariadb:password` попадает в `/etc/ulim/db-user.sql` (0600) — приемлемо, но лучше `MYSQL_PWD`/askpass.
- Модули запускаются от root, поэтому `--set dump=/etc/shadow` прочитает файл; это привилегия самого пользователя, не эскалация.
- Пароль администратора домена передаётся в adcli через stdin из скрипта (не argv) — ок.

## 5. Linux Audit

Исправлено: пути и юниты ALT (`/etc/openssh`, `bind.service`, `prometheus-node_exporter`, podman), named в chroot `/var/lib/bind`, `options.conf`, SysV-службы, `local stratum`.
Проверено: systemd-службы через `systemctl`, `/proc/mdstat`, права файлов, работа без systemd предусмотрена (initialized_systemd).

## 6. Network Audit

Проверено на стенде: DNS (A/PTR через LAN), DHCP-аренда, NAT/masquerade, dnat-проброс, VLAN-подынтерфейсы, GRE-туннель, WireGuard handshake между роутерами, nginx proxy/auth, форвард зоны dnsmasq.
Открытые сетевые дефекты: OSPF-соседство между офисами через wg не устанавливается (в OSPF-конфиг не входит сеть туннеля; ListenPort wg дрейфует 51820→51821) — маршрутизация между офисами в стенде делается статическими маршрутами через модуль `routes`.

## 7. Performance Audit

- `find_free_range` не материализует адреса (/8, IPv6) — проверено тестами.
- Кэш статусов модулей и ленивые строки TUI уже есть.
- Весь набор тестов ~3,5 с; fleet-скан 6 узлов ~секунды.
- Профилирование под нагрузкой не проводилось: стенд из 6 ВМ делит 4 ядра хоста. Утверждать о преимуществах сверх этого не могу.

## 8. Тестирование

- `python3 -m unittest discover -s tests -t .` → **201 OK** (было 170).
- Живые проверки на стенде ALT 11.1.1 (6 ВМ): применены и проверены users, bind, gre, vlan, routes, dnsmasq(+DHCP), nfs-server, nfs-client, raid(md0), chrony, httpd, mariadb, cups, rsyslog, prometheus, grafana, borg, fail2ban, ansible, firewalld, wireguard, samba-dc, domain-users, ca (ГОСТ), samba, podman, zabbix-agent, node-exporter, sshd.
- Не проверено: 13 «допом»-модулей (haproxy, keepalived, lvm, openvpn, php-fpm, postfix, postgresql, redis, restic, squid, tftp, ufw, vsftpd), интерактивный TUI (нет терминала в сессии), ввод HQ-CLI в домен (нужна межофисная маршрутизация), yandex-browser (нет rpm).

## 9. Изменённые файлы (06d8e31..67caf5a)

Созданы: `modules/{users,routes,gre,vlan,domain-users,ca,yandex-browser}/module.py`, `core/network_override.py`, `ui/network_view.py`, `tests/{test_fixes_20261213,test_network_override,test_new_modules}.py`.
Изменены: `core/{cli,context,deployment_engine,packaging,__init__}.py`, `modules/{bind,chrony,dnsmasq,httpd,mariadb,nfs-client,nfs-server,nginx,raid,sssd,wireguard}/module.py`, `ui/app.py`, `bin/ulim`, `CHANGELOG.md`, `README.md`.
Всего 30 файлов, +1864/−43 строк.

## 10. Оставшиеся проблемы

1. OSPF между офисами через WireGuard не поднимается (нужно: network туннеля в frr + стабильный listen_port).
2. `sssd`: вход в домен реализован, но не подтверждён живьём (нужна маршрутизация офисов).
3. `yandex-browser` без источника rpm.
4. Additional.iso отсутствует: docker-образы, доп. веб-приложение, playbook проверены только по коду.
5. 13 модулей «допом» не тестировались.
6. TUI не проверен интерактивно.
7. Профилирование производительности под нагрузкой не проводилось.

## 11. Полная проверка «допом»-модулей (после аудита)

Прогнаны все 13 оставшихся модулей на стенде ALT 11.1.1: из них **12 работают**
(lvm, redis, postfix, haproxy, squid, openvpn, ufw, vsftpd, restic, tftp,
postgresql, keepalived) после исправлений классов дефектов «юнит определяется
до установки пакета» и «каталог/конфиг появляется только после установки».

**php-fpm** тоже исправлен: ALT держит конфиг в `/etc/fpm<версия>/php-fpm.conf`,
а `include` указывает на `*.conf` — каталог пулов теперь определяется как
родитель совпадения, и порт 9000 слушается.

Итог: **13 из 13** «допом»-модулей работают на ALT 11.1.1.
