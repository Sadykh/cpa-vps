"""Interactive selection of the panel and HTTPS endpoints."""
from settings import panel_allow, parse_env, require, validate_domain


def choose_panel(current):
    print("  1. Oh My CPA (omc)")
    print("  2. CLI Proxy API Management Center (management)")
    default = "1" if current == "omc" else "2"
    while True:
        choice = input(f"Какую панель установить? [{default}] ").strip().lower() or default
        if choice in ("1", "omc"):
            return "omc"
        if choice in ("2", "management"):
            return "management"
        print("Выберите 1 или 2.")


def ask_domain(label, current, other=""):
    while True:
        value = input(f"Домен {label} [{current or 'только SSH'}] ").strip().lower() or current
        if value == "-":
            return ""
        try:
            validate_domain(value)
            require(not value or value != other, "Используйте разные домены для API и панели.")
            return value
        except ValueError as exc:
            print(exc)


def ask_access(current):
    print("Укажите внешний IP своего компьютера или список IP и сетей CIDR через запятую.")
    print("Чтобы оставить панель доступной только по SSH, введите «-».")
    while True:
        value = input(f"Разрешённые адреса [{current or 'поле обязательно'}] ")
        value = value.strip() or current
        if value == "-":
            return ""
        try:
            return panel_allow(",".join(item.strip() for item in value.split(",")))
        except ValueError as exc:
            print(exc)


def configure(raw, rows):
    cfg = parse_env(raw, rows)
    print("Настройка CLIProxyAPI. Enter оставляет значение в скобках. Ctrl+C отменяет ввод.")
    panel = choose_panel(cfg["PANEL"])
    print("Для HTTPS введите домен без https:// и пути. Чтобы отключить HTTPS, введите «-».")
    api = ask_domain("API", cfg["API_DOMAIN"])
    ui = ask_domain("панели", cfg["PANEL_DOMAIN"], api)
    allow = ask_access(cfg["PANEL_ALLOW"]) if ui else ""
    if not allow:
        ui = ""
    if api or ui:
        print("Для HTTPS направьте DNS на VPS и откройте TCP 80 и 443.")
    values = {"PANEL": panel, "API_DOMAIN": api, "PANEL_DOMAIN": ui, "PANEL_ALLOW": allow}
    # Keep comments, ordering and outbound selections exactly as supplied.
    lines = []
    for line in raw.splitlines(keepends=True):
        key = line.partition("=")[0]
        if key in values and (values[key] != cfg[key] or key == "PANEL"):
            line = f"{key}={values[key]}" + ("\n" if line.endswith("\n") else "")
        lines.append(line)
    result = "".join(lines)
    parse_env(result, rows)
    return result
