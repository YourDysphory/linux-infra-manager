# Архитектура ULIM

Документ описывает слои, модель данных и правила, по которым система принимает
решения. Никакие значения не «зашиты» под конкретную машину: всё приходит из
обнаружения.

## Слои

```
Network Discovery  →  Topology Engine  →  Configuration Engine
        (core/network_discovery.py)  (core/topology.py)  (core/configuration_engine.py)
                                              ↓
                              Deployment Engine  →  Validation Engine
                              (core/deployment_engine.py) (core/validation_engine.py)
```

Общий контекст собирает `core/context.py` (`load_context`): снимок системы →
топология → модули → `TopologyView`. CLI и TUI видят одинаковые данные.

## 1. Network Discovery

Источники (все — реальные команды ядра):

| Что | Откуда |
|---|---|
| интерфейсы, MAC, MTU, состояние | `ip -j addr`, `ip -d -j link`, `/sys/class/net` |
| IPv4/IPv6, маски, DHCP-флаг | `addr_info` поля `local/prefixlen/dynamic` |
| VLAN, мосты, туннели, Wi-Fi | `link_type`/`info_kind`, `/sys/class/net/<if>/wireless` |
| маршруты, шлюзы | `ip -4/-6 -j route show table all` |
| соседи (занятые адреса) | `ip -j neigh` |
| слушающие порты и процессы | `ss -H -tulpn` |
| службы systemd | `systemctl list-units --type=service --state=running` |
| DNS | `resolvectl dns`, иначе `/etc/resolv.conf` |
| дистрибутив, пакетный менеджер | `/etc/os-release`, наличие `dnf/apt/pacman/zypper` |

Каждый парсер — чистая функция (`parse_addr_json`, `parse_route_json`, …),
проверяется тестами на фикстурах реального формата. Ошибка инструмента не роняет
систему: пустой результат и предупреждение.

## 2. Topology Engine

Модель: `TopoNode(id, kind, label, params, source, confidence, state, edges)`.

- `id` уникален (`iface:eth0`, `subnet:192.168.0.0/24`, `route:4:main:default:eth0:0`);
- `source` — откуда факт (`iproute2`, `ss`, `systemctl`, `resolv.conf`, `конфиг …`);
- `confidence`: `confirmed` (прямо из системы), `assumed` (из конфига/эвристики,
  например WireGuard-конфиг без поднятого интерфейса), `unknown`;
- `state` — `current/stale`; `refresh()` сравнивает отпечатки и возвращает
  изменившиеся объекты.

Конфликты (`Conflict(kind, severity, message, nodes)`):
- `subnet-overlap` — пересечение подсетей или одна подсеть на разных интерфейсах;
- `ip-duplicate` — одинаковый IP на разных интерфейсах;
- `dhcp-conflict` — уже слушает DHCP (udp/67);
- `vpn-overlap` — VPN-подсеть пересекает локальную;
- `route-conflict` — несколько default-маршрутов, дубли, шлюз вне подсети.

Отпечаток топологии (`fingerprint`) хранится вместе с настройками компонента
(`core/state.py`): после изменения сети система знает, что конфигурация могла
устареть, и предлагает пересмотр (но ничего не меняет без согласования).

### API для модулей (`TopologyView`)

`lan_candidates()` (UP-интерфейсы с IPv4, сначала без default-маршрута),
`subnets()`, `used_networks()`, `overlap(cidr)`, `free_subnet(base, prefix)`,
`gateways()`, `default_gateway()`, `upstream_dns()` (без stub 127.0.0.53),
`used_ports()`, `port_owner()`, `port_free()`, `free_udp_port()`,
`has_dhcp_server()`, `ssh_port()`, `occupied_addresses(iface)`,
`planned_ports` (порты, которые займут другие модули этого плана).

## 3. Configuration Engine

1. `DependencyManager.resolve` — зависимости (`requires`) и порядок.
2. Для каждого модуля: `analyze(view)` → `ModulePlan` (настройки, заметки,
   предупреждения, допущения, конфликты), затем `render(plan)` → `FileChange`
   и `CommandAction`.
3. Второй проход для модулей с `consumes_planned_ports` (ufw) — когда известны
   порты всех планов.
4. Межмодульные конфликты: одинаковые порты, несовместимые пары.

## 4. Deployment Engine

Транзакция на весь набор изменений:

1. сводный план → подтверждение пользователя;
2. `validate_static` (например, `dnsmasq --test`, `nginx -t`, `wg-quick strip`);
3. установка отсутствующих пакетов;
4. `prepare_apply` (шаги, возможные только после установки: ключи WireGuard);
5. `BackupManager.write` — копия + атомарная замена (`os.replace`) с сохранением прав;
6. команды (`CommandAction`), у каждой есть обратная команда;
7. службы: `enable --now`, при необходимости `restart`; прежнее состояние
   запоминается;
8. проверки `module.health()`.

Любой провал → откат: файлы из бэкапа, обратные команды, прежнее состояние
служб. Пакеты не удаляются. Результат по шагам показывается в CLI/TUI.

## 5. Validation Engine

Не ограничивается `systemctl`:
- служба active;
- TCP-порт реально принимает соединение; UDP — слушающий сокет;
- DNS-запрос к конкретному серверу (собственный DNS-клиент на UDP, разбор
  сжатия имён — без зависимости от `dig`);
- ping, маршрут (`ip route get`), HTTP (urllib), адрес на интерфейсе;
- у каждого модуля свои проверки (`health`), пропуск (`ok=None`) честно
  отображается как `skip` с причиной.

## Стенд из нескольких машин (`core/inventory.py`, `core/remote.py`, `core/fleet.py`)

- Инвентарь `conf/inventory.conf` (INI): имя узла, host, user, порт, ключ или
  пароль, become. Пароли не коммитятся (.gitignore), в репозитории только
  `inventory.example`.
- Транспорт: `ssh`/`scp`. Ключ → `BatchMode=yes`; пароль → `sshpass -e` с
  переменной SSHPASS (не в argv, не в логах). На узле — `sudo -n`
  (NOPASSWD) или `sudo -S` с паролем в stdin.
- Обнаружение: один SSH-сеанс выполняет те же команды, что и локальное
  discovery (`ip -j`, `ss`, `systemctl`, `resolvectl`, `/sys`), вывод
  разбирается теми же парсерами.
- Анализ стенда: общие подсети (связи), дубли IP между машинами, одна сеть с
  разными масками, шлюз вне подсети.
- Применение (`deploy`): тар проекта → scp в `/tmp/ulim-deploy-*` → на узле
  `ulim apply <модуль>` (локально для узла: свой бэкап, проверки, откат).
  Агент не нужен: только SSH и python3.

## Безопасность

- не меняются IP/маршруты существующих интерфейсов и SSH-доступ;
- конфиг без бэкапа не перезаписывается;
- DHCP включается только после проверки занятого udp/67;
- порты открываются под конкретные службы, а не «на всякий случай»;
- критические конфликты блокируют применение;
- `--dry-run` и режим «только план» работают без root и ничего не пишут.

## Расширение

Новый компонент: `modules/<id>/module.py`:

```python
from modules.base import BaseModule, ModulePlan

class ExampleModule(BaseModule):
    id = "example"
    title = "Пример"
    packages = {"dnf": ["example"], "apt": ["example"]}
    service = "example"
    config_paths = ["/etc/example/ulim.conf"]
    ports = [(1234, "tcp")]
    topology_keys = ["ports", "subnets"]

    def analyze(self, view):
        plan = ModulePlan(self.id, self.title)
        plan.settings["port"] = 1234 if view.port_free(1234) else 4321
        return plan

    def render(self, plan):
        return [FileChange("/etc/example/ulim.conf", "...", reason="...")]
```

Модуль не трогает систему напрямую: всё применение выполняет DeploymentEngine.
