"""Osinterax CLI - rich terminal interface.

Modes:
    # Direct deterministic scan
    ./osinterax username octocat
    ./osinterax email  someone@example.com --save r.json

    # LLM agent (one-shot)
    ./osinterax agent "octocat hakkinda osint yap ve nereden sildirebilecegimi soyle"

    # LLM agent (interactive REPL)
    ./osinterax agent
"""

import argparse
import asyncio
import sys
import time
from typing import Optional

from rich import box
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agent import OsintAgent
from collectors.base import CollectorResult
from config import settings
from reporter import OSINTReport, _highlight

console = Console()

EXPECTED = {
    "email": ["holehe", "emailrep", "ghunt", "serpapi"],
    "username": ["maigret", "github", "serpapi"],
    "phone": ["numverify", "phoneinfoga", "serpapi"],
    "name": ["serpapi"],
}
REMOVAL = ["justdeleteme", "databroker"]

CATEGORY_TITLES = {
    "email": "E-posta",
    "username": "Kullanici Adi",
    "phone": "Telefon",
    "search": "Web Aramasi",
    "removal": "Veri Kaldirma",
}

STATUS_STYLE = {
    "ok": ("bulundu", "bold green"),
    "no_data": ("sonuc yok", "dim"),
    "skipped": ("atlandi", "yellow"),
    "error": ("hata", "red"),
}


# ====================================================================== #
# Shared rendering
# ====================================================================== #
def banner() -> Panel:
    grid = Table.grid(padding=(0, 3))
    grid.add_column(justify="center")
    grid.add_column(justify="left", vertical="middle")
    name = Text("Osinterax", style="bold cyan")
    name.append("\nscanning", style="white")
    grid.add_row(logo_text("cyan"), name)
    return Panel(grid, border_style="cyan", padding=(0, 1))


def _source_row(source: str, info: dict):
    status = info.get("status")
    text, style = STATUS_STYLE.get(status, (status, "white"))
    if status == "ok":
        detail = _highlight(source, info.get("data"))
    elif status in ("skipped", "error"):
        detail = (info.get("error") or "")[:80]
    else:
        detail = ""
    return source, Text(text, style=style), detail


# ====================================================================== #
# Direct scan mode
# ====================================================================== #
class ProgressView:
    def __init__(self, labels):
        self.state = {label: ("calisiyor...", "cyan", "") for label in labels}

    def update(self, label: str, result: CollectorResult) -> None:
        text, style = STATUS_STYLE.get(result.status, (result.status, "white"))
        detail = ""
        if result.status == "ok":
            detail = _highlight(result.source, result.data)
        elif result.status in ("skipped", "error"):
            detail = (result.error or "")[:60]
        self.state[label] = (f"{text} ({result.duration_ms}ms)", style, detail)

    def __rich__(self):
        table = Table(box=box.SIMPLE, expand=True, pad_edge=False)
        table.add_column("Kolektor", style="bold", no_wrap=True, width=14)
        table.add_column("Durum", no_wrap=True, width=20)
        table.add_column("Detay", overflow="ellipsis")
        for label, (status, style, detail) in self.state.items():
            table.add_row(label, Text(status, style=style), detail)
        return Panel(table, title="[bold]Tarama[/bold]", border_style="blue",
                     subtitle="Osinterax", padding=(0, 1))


def render_report(report: OSINTReport, elapsed: float) -> None:
    console.print()
    head = Table.grid(padding=(0, 2))
    head.add_column(style="bold cyan")
    head.add_column()
    head.add_row("Hedef", report.identifier)
    head.add_row("Tur", report.identifier_type)
    head.add_row("Durum", report.status)
    head.add_row("Guvenilirlik", f"{report.confidence:.0%}")
    head.add_row("Sure", f"{elapsed:.1f}s")
    console.print(Panel(head, title="[bold]Rapor Ozeti[/bold]", border_style="cyan"))

    if report.status == "invalid_input":
        console.print(Panel(str(report.findings.get("validation_error")),
                            title="Gecersiz girdi", border_style="red"))
        return

    for category in ("email", "username", "phone", "search", "removal"):
        sources = report.findings.get(category)
        if not sources:
            continue
        table = Table(box=box.ROUNDED, expand=True, show_header=True,
                      title=f"[bold]{CATEGORY_TITLES.get(category, category)}[/bold]")
        table.add_column("Kaynak", style="bold", no_wrap=True, width=14)
        table.add_column("Durum", no_wrap=True, width=12)
        table.add_column("Bilgi", overflow="fold")
        for source, info in sources.items():
            table.add_row(*_source_row(source, info))
        console.print(table)

    risks = Text()
    for r in report.privacy_risks:
        risks.append("  ! ", style="bold red")
        risks.append(r + "\n")
    console.print(Panel(risks or Text("Risk tespit edilmedi"),
                        title="[bold red]Gizlilik Riskleri[/bold red]", border_style="red"))

    removal = Text()
    for line in report.removal_guidance:
        removal.append(line + "\n")
    console.print(Panel(removal, title="[bold green]Kaldirma Rehberi[/bold green]",
                        border_style="green", subtitle="Verilerini kaldirmak icin"))


async def run_scan(target: str, id_type: str):
    labels = list(EXPECTED.get(id_type, [])) + REMOVAL
    view = ProgressView(labels)
    agent = OsintAgent()
    start = time.perf_counter()
    with Live(view, console=console, refresh_per_second=10, transient=True):
        report = await agent.process_identifier(target, id_type, progress=view.update)
    return report, time.perf_counter() - start


def missing_keys_hint() -> None:
    missing = []
    if not settings.has_emailrep():
        missing.append("EMAILREP_API_KEY")
    if not settings.has_numverify():
        missing.append("NUMVERIFY_API_KEY")
    if not settings.has_serpapi():
        missing.append("SERPAPI_KEY")
    if missing:
        console.print(f"[dim]Not: .env icinde eksik anahtar(lar): {', '.join(missing)} "
                      f"-> ilgili kolektorler 'atlandi' gorunecek.[/dim]\n")


def scan_main(argv) -> None:
    parser = argparse.ArgumentParser(prog="osinterax", description="Osinterax - kisi odakli OSINT")
    parser.add_argument("type", choices=list(EXPECTED.keys()), help="girdi tipi")
    parser.add_argument("target", help="hedef (username/email/telefon/isim)")
    parser.add_argument("--json", action="store_true", help="raporu JSON olarak da yazdir")
    parser.add_argument("--save", metavar="PATH", help="raporu JSON dosyasina kaydet")
    args = parser.parse_args(argv)

    console.print(banner())
    missing_keys_hint()

    report, elapsed = asyncio.run(run_scan(args.target, args.type))
    render_report(report, elapsed)

    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            fh.write(report.to_json())
        console.print(f"\n[green]JSON kaydedildi:[/green] {args.save}")
    if args.json:
        console.print("\n[bold]JSON:[/bold]")
        console.print_json(report.to_json())


# ====================================================================== #
# Branding / icon
# ====================================================================== #
ICON_LINES = [
    "     ╭─────────────────────────╮     ",
    "     │                         │     ",
    "     │                         │     ",
    "     │         ◉     ◉         │     ",
    "     │                         │     ",
    "     │                         │     ",
    "     ╰───────────┬─────────────╯     ",
    "                 │                   ",
]
PROMPT_ICON = "(◉)"


def logo_text(style: str = "cyan") -> Text:
    return Text("\n".join(ICON_LINES), style=style)


def agent_banner() -> Panel:
    grid = Table.grid(padding=(0, 3))
    grid.add_column(justify="center")
    grid.add_column(justify="left", vertical="middle")
    name = Text("Osinterax", style="bold cyan")
    name.append("\nAGENT", style="bold white")
    name.append("  ·  scan engine", style="dim")
    grid.add_row(logo_text("cyan"), name)
    return Panel(grid, border_style="cyan", padding=(0, 1))


def prompt_icon() -> Text:
    return Text(f"{PROMPT_ICON} ", style="bold cyan")



async def _agent_turn(agent, text: str, plan: Optional[dict] = None,
                      display: Optional[str] = None) -> None:
    from llm.ollama_client import LLMError

    console.print(f"\n[bold cyan]Sen>[/bold cyan] {display or text}")
    try:
        if plan is None:
            with console.status("[cyan]Planlaniyor...[/cyan]", spinner="dots"):
                plan = await agent.plan(text)

        report = None
        if plan["action"] == "scan":
            if not plan.get("target"):
                console.print("[yellow]Hedef anlasilamadi. Ornek: 'octocat kullanicisini tara'[/yellow]")
            else:
                console.print(f"[dim]Tarama:[/dim] [bold]{plan['target']}[/bold] "
                              f"([cyan]{plan.get('target_type') or '?'}[/cyan])")
                with console.status("[cyan]OSINT toplaniyor...[/cyan]", spinner="dots"):
                    report = await agent.execute(plan)
                if report is not None:
                    console.print(f"[green]Tarama tamam.[/green] "
                                  f"kaynak={len(report.sources_checked)} "
                                  f"guvenilirlik={report.confidence:.0%}")

        console.print("\n[bold cyan]Osinterax>[/bold cyan]")
        async for chunk in agent.respond(text, plan):
            console.print(chunk, end="", markup=False, highlight=False)
        console.print("")
    except LLMError as exc:
        console.print(f"\n[red]LLM hatasi:[/red] {exc}")
        console.print("[dim]Ipucu: `ollama-osint.service` calisiyor mu? "
                      f"OLLAMA_HOST={settings.ollama_host}[/dim]")


async def agent_oneshot(query: str) -> None:
    from llm.agent import LlmAgent

    console.print(agent_banner())
    agent = LlmAgent()
    await _agent_turn(agent, query)


def _help() -> None:
    console.print(Panel(
        "[bold]Komutlar[/bold]\n"
        "  :menu         tur secim menusu (username/email/phone/name)\n"
        "  :save DOSYA   son taramayi JSON olarak kaydet\n"
        "  :new          oturumu/gecmisi sifirla\n"
        "  :help         bu yardim\n"
        "  :quit         cikis\n\n"
        "[bold]Ornekler[/bold]\n"
        "  octocat kullanicisi hakkinda osint yap ve nereden sildirebilecegimi soyle\n"
        "  test@example.com e-postasini tara\n"
        "  +14158586273 numarasini incele",
        title="Yardim", border_style="cyan"))


TYPE_OPTIONS = [
    ("1", "username", "Kullanici adi", "Kullanici adi (orn. octocat)"),
    ("2", "email", "E-posta / Gmail", "E-posta veya Gmail adresi"),
    ("3", "phone", "Telefon numarasi", "Telefon numarasi (orn. +14158586273)"),
    ("4", "name", "Ad Soyad", "Ad Soyad (orn. John Doe)"),
]


def _type_menu() -> Optional[object]:
    body = Text()
    body.append("Ne taramak istersin?\n\n", style="bold")
    for key, _ttype, label, _hint in TYPE_OPTIONS:
        body.append(f"  {key}) ", style="bold cyan")
        body.append(f"{label}\n", style="white")
    body.append("  0) ", style="bold cyan")
    body.append("Serbest metin (ajan tipi kendi anlar)\n", style="dim")
    body.append("  q) ", style="bold cyan")
    body.append("Cikis", style="dim")
    console.print(Panel(body, title="Tarama turu", border_style="cyan", padding=(0, 1)))
    while True:
        try:
            choice = console.input("[bold cyan]Secim[/bold cyan] > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return None
        if choice in ("q", ":quit", "quit", "exit"):
            return "quit"
        if choice in ("0", ""):
            return None
        for key, ttype, _label, hint in TYPE_OPTIONS:
            if choice == key or choice == ttype:
                try:
                    value = console.input(f"[cyan]{hint}>[/cyan] ").strip()
                except (EOFError, KeyboardInterrupt):
                    return None
                if not value:
                    console.print("[yellow]Deger bos, iptal.[/yellow]")
                    return None
                return (ttype, value)
        console.print("[yellow]Gecersiz secim (1-4, 0 veya q).[/yellow]")


async def _menu_scan(agent) -> bool:
    """Show the type menu and run a typed scan. Returns True to quit."""
    picked = await asyncio.to_thread(_type_menu)
    if picked == "quit":
        return True
    if not picked:
        return False
    ttype, value = picked
    plan = {"action": "scan", "target": value, "target_type": ttype, "reason": "menu"}
    user_text = f"{value} ({ttype}) icin osint taramasi yap ve raporla"
    await _agent_turn(agent, user_text, plan=plan, display=f"{value} ({ttype})")
    return False


async def agent_repl() -> None:
    from llm.agent import LlmAgent

    console.print(agent_banner())
    console.print("[dim]Interaktif mod. ':menu' tur secimi, ':help' komutlar, ':quit' cikis.[/dim]")
    agent = LlmAgent()
    if await _menu_scan(agent):
        console.print("[dim]Gorusuruz.[/dim]")
        return
    prompt = (
        f"[bold cyan]{PROMPT_ICON} osinterax[/bold cyan]"
        "[dim] / scanning[/dim]"
        "[bold cyan]>[/bold cyan] "
    )
    while True:
        try:
            text = await asyncio.to_thread(console.input, prompt)
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Cikiliyor.[/dim]")
            break
        text = text.strip()
        if not text:
            continue
        if text in (":quit", ":q", "quit", "exit"):
            console.print("[dim]Gorusuruz.[/dim]")
            break
        if text in (":help", ":h"):
            _help()
            continue
        if text in (":menu", ":m"):
            if await _menu_scan(agent):
                console.print("[dim]Gorusuruz.[/dim]")
                break
            continue
        if text in (":new", ":reset"):
            agent.reset()
            console.print("[dim]Oturum sifirlandi.[/dim]")
            continue
        if text.startswith(":save"):
            parts = text.split(maxsplit=1)
            if len(parts) < 2:
                console.print("[yellow]Kullanim: :save rapor.json[/yellow]")
                continue
            ok = agent.save_last_report(parts[1].strip())
            console.print("[green]Kaydedildi.[/green]" if ok else "[yellow]Kayitli tarama yok.[/yellow]")
            continue
        await _agent_turn(agent, text)


def agent_main(argv) -> None:
    query = " ".join(argv).strip()
    if query:
        asyncio.run(agent_oneshot(query))
    else:
        asyncio.run(agent_repl())


# ====================================================================== #
def main() -> None:
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        console.print(banner())
        console.print(
            "[bold]Kullanim[/bold]\n"
            "  ./osinterax agent [\"istek\"]      # LLM ajan (tek atis / REPL)\n"
            "  ./osinterax <tur> <hedef>         # dogrudan tarama\n\n"
            "[bold]Turler[/bold] username, email, phone, name\n\n"
            "[dim]Ornek: ./osinterax agent   (REPL)  |  "
            "./osinterax username octocat[/dim]")
        return
    if argv[0] == "agent":
        agent_main(argv[1:])
        return
    scan_main(argv[1:] if argv[0] == "scan" else argv)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Iptal edildi.[/yellow]")
        sys.exit(130)
