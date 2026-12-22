"""Guided menu and plain-language messages, in English or Spanish (``MCPGOV_LANG=es``)."""

from __future__ import annotations

import contextlib
import getpass
import json
import locale
import os
import shutil
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from mcpgov.vault import (
    MIN_SECRET_BYTES,
    SECRET_NAME_RE,
    VaultError,
    init_vault,
    list_secrets,
    set_secret,
)

VAULT_FILE = Path(".mcpgov") / "vault.enc.json"
AUDIT_FILE = Path(".mcpgov") / "audit.jsonl"
_MAX_LOG_BYTES = 2_000_000

# What each `mcpgov doctor` group means, without jargon.
_BUCKETS: dict[str, tuple[str, str]] = {
    "Data Exfiltration & Lethal Trifecta": (
        "Private data could leave your computer",
        "Podrían salir datos privados de tu PC",
    ),
    "Exposed Secrets & API Keys": (
        "Keys or passwords are too exposed",
        "Hay claves o contraseñas demasiado expuestas",
    ),
    "Unsafe Auto-Execution & Sandbox Escapes": (
        "The AI can do risky things without asking or leaving a record",
        "La IA puede hacer cosas peligrosas sin preguntar o sin dejar registro",
    ),
    "Tool Rug-Pulls & Hidden Prompt Injection": (
        "A tool could change, or hide instructions, without you noticing",
        "Una herramienta podría cambiar, o esconder órdenes, sin que lo notes",
    ),
    "Transport & Config Hygiene": (
        "Protection is missing or not set up well",
        "Falta protección o está mal configurada",
    ),
}


def detect_lang(env: Mapping[str, str] | None = None) -> str:
    """Return ``es`` or ``en`` from ``MCPGOV_LANG``, else from the system locale."""
    raw = (os.environ if env is None else env).get("MCPGOV_LANG", "")
    if not raw:
        with contextlib.suppress(ValueError):
            raw = locale.getlocale()[0] or ""
    return "es" if raw.lower().startswith(("es_", "es-", "spanish")) or raw == "es" else "en"


def plain(value: object, limit: int = 160) -> str:
    """Make text from files safe to print: no control characters, bounded length."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def format_vault_list(items: Sequence[Mapping[str, Any]], vault: Path, lang: str) -> str:
    """Describe stored keys in plain words. Values are never read."""
    es = lang == "es"
    if not items:
        return ("No hay claves guardadas en " if es else "No keys stored in ") + f"{vault}\n"
    lines = [f"{'Claves guardadas en' if es else 'Keys stored in'} {vault}: {len(items)}"]
    for item in items:
        scope = item.get("scope") or {}
        users = [plain(s) for s in scope.get("allowed_env_servers") or ()]
        for call in scope.get("allowed_calls") or ():
            parts = str(call).split(":")
            users.append(
                plain(
                    (
                        "{0} (herramienta {1}, campo {2})" if es else "{0} (tool {1}, field {2})"
                    ).format(*parts)
                    if len(parts) == 3
                    else call
                )
            )
        domains = [plain(d) for d in scope.get("url_allow_domains") or ()]
        lines += ["", plain(item["name"])]
        nobody = "nadie todavía" if es else "nobody yet"
        lines.append(
            f"  {'La puede usar' if es else 'Who can use it'}: {', '.join(users) or nobody}"
        )
        if domains:
            lines.append(
                f"  {'Solo para enviarla a' if es else 'Only to send it to'}: {', '.join(domains)}"
            )
        lines.append(
            f"  {'Se escribe así' if es else 'Write it as'}: mcpgov://secret/{plain(item['name'])}"
        )
        lines.append(f"  {'Guardada' if es else 'Saved'}: {plain(item.get('updated_at', ''))[:10]}")
    lines += [
        "",
        "La IA ve el nombre, nunca el valor." if es else "The AI sees the name, never the value.",
    ]
    return "\n".join(lines) + "\n"


def recent_blocks(audit: Path, count: int = 10) -> list[dict[str, str]]:
    """Return the last refused actions of an audit log, newest first."""
    with audit.open("rb") as fh:
        size = fh.seek(0, os.SEEK_END)
        fh.seek(max(0, size - _MAX_LOG_BYTES))
        rows = fh.read().decode("utf-8", errors="replace").splitlines()
    out: list[dict[str, str]] = []
    for row in reversed(rows):
        try:
            entry = json.loads(row)
        except (ValueError, RecursionError):
            continue
        if isinstance(entry, dict) and entry.get("decision") == "deny":
            out.append(
                {k: plain(entry.get(k) or "-") for k in ("ts", "server", "tool", "reason", "event")}
            )
            if len(out) == count:
                break
    return out


def _user_configs() -> list[Path]:
    home = Path.home()
    names = (
        ".gemini/config/mcp_config.json",
        ".gemini/antigravity/mcp_config.json",
        ".cursor/mcp.json",
    )
    return [p for p in (home / n for n in names) if p.is_file()]


class Guide:
    """Numbered menu. ``ask`` and ``ask_secret`` are injectable for tests."""

    def __init__(
        self,
        base: Path,
        lang: str,
        ask: Callable[[str], str] = input,
        ask_secret: Callable[[str], str] = getpass.getpass,
        key_dir: Path | None = None,
    ) -> None:
        self.base, self.lang = base, lang
        self.ask, self.ask_secret, self.key_dir = ask, ask_secret, key_dir

    def t(self, en: str, es: str) -> str:
        return es if self.lang == "es" else en

    def yes(self, question: str) -> bool:
        hint = self.t("[y/N]", "[s/N]")
        return self.ask(f"{question} {hint}: ").strip().lower() in {"y", "yes", "s", "si", "sí"}

    def pick(self, title: str, options: Sequence[str]) -> int | None:
        print(title)
        for i, option in enumerate(options, 1):
            print(f"  {i}) {option}")
        raw = self.ask(self.t("Number (Enter to go back): ", "Número (Enter para volver): "))
        raw = raw.strip()
        return int(raw) - 1 if raw.isdecimal() and 1 <= int(raw) <= len(options) else None

    def run(self) -> int:
        while True:
            print(f"\nmcpgov - {self.t('Folder', 'Carpeta')}: {self.base}")
            actions: list[tuple[str, Callable[[], None]]] = [
                (self.t("Look for risks", "Buscar riesgos"), self.check),
                (self.t("Protect my servers", "Proteger mis servidores"), self.protect),
                (self.t("Save a key or password", "Guardar una clave o contraseña"), self.save_key),
                (self.t("See my saved keys", "Ver mis claves guardadas"), self.show_keys),
                (self.t("See what was blocked", "Ver qué se ha bloqueado"), self.show_blocks),
                (self.t("Español", "English"), self.switch_language),
            ]  # fmt: skip
            for i, (label, _) in enumerate(actions, 1):
                print(f"  {i}) {label}")
            print(f"  0) {self.t('Exit', 'Salir')}")
            try:
                raw = self.ask(self.t("What do you want to do? ", "¿Qué quieres hacer? ")).strip()
                if raw in {"0", "q"}:
                    return 0
                print()
                if raw.isdecimal() and 1 <= int(raw) <= len(actions):
                    actions[int(raw) - 1][1]()
                else:
                    print(self.t("Type one of the numbers.", "Escribe uno de los números."))
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            except (ValueError, OSError, RuntimeError, VaultError) as exc:
                print(self.t("It did not work: ", "No funcionó: ") + plain(exc, 400))

    def switch_language(self) -> None:
        self.lang = "en" if self.lang == "es" else "es"
        print(
            self.t(
                "To always start in English, set MCPGOV_LANG=en.",
                "Para empezar siempre en español, define MCPGOV_LANG=es.",
            )
        )

    def check(self) -> None:
        from mcpgov.doctor import run_doctor

        targets = [self.base, *_user_configs()]
        choice: int | None = 0
        if len(targets) > 1:
            choice = self.pick(
                self.t("What should I check?", "¿Qué reviso?"), [str(p) for p in targets]
            )
        if choice is None:
            return
        report = run_doctor(targets[choice])
        if report.score is None:
            print(self.t("I found no AI tools here.", "No encontré herramientas de IA aquí."))
            return
        names = ", ".join(plain(s) for s in report.servers_detected) or "-"
        print(f"{self.t('Score', 'Nota')}: {report.score}/100 ({report.grade})")
        print(f"{self.t('Servers', 'Servidores')}: {names}")
        found = {b: i for b, i in report.issues_by_bucket.items() if i}
        if not found:
            print(self.t("No problems found.", "No encontré problemas."))
            return
        for bucket, issues in found.items():
            text = _BUCKETS.get(bucket, (bucket, bucket))[self.lang == "es"]
            print(f"\n- {text} ({len(issues)})")
            for issue in issues[:3]:
                print(f"    {plain(issue.summary)}")
        print(
            self.t(
                "\nFull detail: mcpgov doctor --verbose",
                "\nDetalle completo (en inglés): mcpgov doctor --verbose",
            )
        )

    def protect(self) -> None:
        from mcpgov.ux import run_setup

        plan = run_setup(self.base, dry_run=True)
        if not plan.server_posture:
            print(
                self.t(
                    "There are no servers in this folder. Open the folder of your project first.",
                    "No hay servidores en esta carpeta. Abre antes la carpeta de tu proyecto.",
                )
            )
            return
        for title, files in (
            (self.t("New files:", "Archivos nuevos:"), plan.created_files),
            (self.t("Files that change:", "Archivos que cambian:"), plan.updated_files),
        ):
            if files:
                print(title)
                for name in files:
                    print(f"  {plain(name)}")
        print(
            self.t(
                "\nYour servers will still work.\n"
                "Tools named for running commands or deleting are blocked.\n"
                "Databases become read-only. File servers stay inside this folder.\n"
                "An existing mcpgov.yaml keeps its own rules.",
                "\nTus servidores seguirán funcionando. Se bloquean las herramientas que, por su"
                " nombre, ejecutan comandos o borran.\n"
                "Las bases de datos quedan en solo lectura.\n"
                "Los servidores de archivos no salen de esta carpeta.\n"
                "Si ya existe un mcpgov.yaml, conserva sus reglas.",
            )
        )
        if not self.yes(self.t("Apply this?", "¿Lo aplico?")):
            print(self.t("Nothing changed.", "No cambié nada."))
            return
        backup = self._backup(plan.updated_files)
        done = run_setup(self.base, yes=True)
        print(f"{self.t('Done. Score', 'Listo. Nota')}: {done.before_score} -> {done.after_score}")
        if backup is not None:
            print(f"{self.t('Copy of the old files', 'Copia de los archivos de antes')}: {backup}")
        for warning in done.warnings:
            print(f"! {plain(warning, 300)}")
        print(self.t("Restart your AI app.", "Reinicia tu aplicación de IA."))

    def _backup(self, names: Sequence[str]) -> Path | None:
        from mcpgov.policy import _reject_symlink_or_junction_path

        root = self.base.resolve()
        files = [p for p in ((root / n).resolve() for n in names) if p.is_file()]
        if not files:
            return None
        dest = root / ".mcpgov" / f"backup-{datetime.now():%Y%m%d-%H%M%S-%f}"
        _reject_symlink_or_junction_path(dest, root=root)
        dest.mkdir(parents=True)
        # These copies can hold keys, so they must never reach a commit.
        (dest / ".gitignore").write_text("*\n", encoding="utf-8")
        for src in files:
            target = dest / src.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
        return dest

    def save_key(self) -> None:
        from mcpgov.policy import _discover_config_servers

        vault = self.base / VAULT_FILE
        raw = self.ask(
            self.t("Name for the key, such as MY_KEY: ", "Nombre de la clave, como MI_CLAVE: ")
        )
        name = "_".join(raw.strip().upper().replace("-", " ").split())
        if not SECRET_NAME_RE.fullmatch(name):
            print(
                self.t(
                    "Use letters without accents, numbers and _. Start with a letter.",
                    "Usa letras sin tildes ni ñ, números y _. Empieza con una letra.",
                )
            )
            return
        stored = list_secrets(vault) if vault.is_file() else []
        if any(s["name"] == name for s in stored) and not self.yes(
            self.t(f"{name} already exists. Replace it?", f"{name} ya existe. ¿La cambio?")
        ):
            return
        servers = [str(s["name"]) for s in _discover_config_servers(self.base)]
        if servers:
            choice = self.pick(
                self.t("Which server needs it?", "¿Qué servidor la necesita?"),
                [plain(s) for s in servers],
            )
            if choice is None:
                return
            server = servers[choice]
        else:
            server = self.ask(
                self.t(
                    "Name of the server that needs it: ", "Nombre del servidor que la necesita: "
                )
            ).strip()
            if not server:
                return
        value = self.ask_secret(
            self.t("Paste the key (it will not be shown): ", "Pega la clave (no se verá): ")
        )
        if len(value.encode("utf-8")) < MIN_SECRET_BYTES:
            print(
                self.t(
                    f"Too short: it needs at least {MIN_SECRET_BYTES} characters.",
                    f"Demasiado corta: necesita al menos {MIN_SECRET_BYTES} caracteres.",
                )
            )
            return
        if not vault.is_file():
            init_vault(vault, key_dir=self.key_dir)
        set_secret(vault, name, value, allowed_env_servers=[server], key_dir=self.key_dir)
        print(
            self.t(
                f"\nSaved and encrypted. Only {plain(server)} can receive it.\n"
                "Last step: in mcpgov.yaml, inside that server, add:\n",
                f"\nGuardada y cifrada. Solo la puede recibir {plain(server)}.\n"
                "Último paso: en mcpgov.yaml, dentro de ese servidor, añade:\n",
            )
        )
        print(f"    env_secrets:\n      {name}: mcpgov://secret/{name}\n")
        print(
            self.t(
                f"If the server expects another name, change the first {name}.\n"
                "Then delete the key from where it was written before.",
                f"Si el servidor espera otro nombre, cambia el primer {name}.\n"
                "Después borra la clave de donde estaba escrita antes.",
            )
        )

    def show_keys(self) -> None:
        vault = self.base / VAULT_FILE
        items = list_secrets(vault) if vault.is_file() else []
        print(format_vault_list(items, vault, self.lang), end="")

    def show_blocks(self) -> None:
        audit = self.base / AUDIT_FILE
        rows = recent_blocks(audit) if audit.is_file() else []
        if not rows:
            print(
                self.t(
                    "Nothing was blocked in this folder yet.",
                    "Todavía no se ha bloqueado nada en esta carpeta.",
                )
            )
            return
        print(self.t("Last blocked actions, newest first:", "Lo último que se bloqueó:"))
        for row in rows:
            what = row["tool"] if row["tool"] != "-" else row["event"]
            print(f"\n  {row['ts'][:16].replace('T', ' ')} UTC  {row['server']} > {what}")
            print(f"    {row['reason']}")


def can_run_menu() -> bool:
    """The menu needs a person at a terminal; scripts keep getting the usage error."""
    return all(s is not None and s.isatty() for s in (sys.stdin, sys.stdout))


def run_menu() -> int:
    """Open the menu for the current folder."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(errors="replace")
    return Guide(Path.cwd(), detect_lang()).run()
