"""Osinterax CLI - rich terminal interface.

Modes:
    # Direct deterministic scan
    ./osinterax username octocat
    ./osinterax email  someone@example.com --save r.json

    # LLM agent (one-shot)
    ./osinterax agent "octocat hakkinda bilgi topla"

    # LLM agent (interactive REPL)
    ./osinterax agent
"""

import argparse
import asyncio
import sys
import time

from rich import box
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agent import OsintAgent
from collectors.base import CollectorResult
from config import settings
from pivot_engine import PivotConfig, PivotEngine
from reporter import OSINTReport, _highlight

console = Console()

EXPECTED = {
    "email": ["user-scanner", "holehe", "emailrep", "gravatar", "ghunt",
              "leakcheck", "hudsonrock", "intelx", "serpapi", "searxng"],
    "username": ["maigret", "sherlock", "github", "leakcheck", "hudsonrock",
                 "serpapi", "searxng"],
    "domain": ["domain", "serpapi", "searxng"],
    "phone": ["gophoner", "numverify", "phoneinfoga", "leakcheck", "intelx",
              "serpapi", "searxng"],
    "name": ["serpapi", "searxng"],
}


def expected_labels(id_type: str):
    if id_type == "email":
        engines = settings.email_reg_engine_list()
        labels = [e for e in ("user-scanner", "holehe") if e in engines]
        return labels + ["emailrep", "gravatar", "ghunt", "leakcheck", "hudsonrock",
                         "intelx", "serpapi", "searxng"]
    if id_type == "domain":
        return ["domain", "serpapi", "searxng"]
    if id_type == "phone":
        engines = settings.phone_reg_engine_list()
        labels = [e for e in ("gophoner",) if e in engines]
        return labels + ["numverify", "phoneinfoga", "leakcheck", "intelx",
                         "serpapi", "searxng"]
    if id_type != "username":
        return list(EXPECTED.get(id_type, []))
    engines = settings.username_engine_list()
    labels = [e for e in ("maigret", "sherlock") if e in engines]
    return labels + ["github", "leakcheck", "hudsonrock", "serpapi", "searxng"]

CATEGORY_TITLES = {
    "email": "E-posta",
    "username": "Kullanici Adi",
    "phone": "Telefon",
    "domain": "Domain",
    "leak": "Sizinti Verileri",
    "search": "Web Aramasi",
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
    grid.add_row(logo_text("cyan"), brand_text())
    return Panel(grid, border_style="cyan", padding=(0, 1))


def _source_row(source: str, info: dict):
    status = info.get("status")
    text, style = STATUS_STYLE.get(status, (status, "white"))
    cached = " (cache)" if info.get("cached") else ""
    if status == "ok":
        detail = _highlight(source, info.get("data")) + cached
    elif status in ("skipped", "error"):
        detail = (info.get("error") or "")[:80]
    else:
        detail = cached.strip()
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
        if result.cached:
            detail = (detail + " (cache)").strip()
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

    for category in ("email", "username", "phone", "domain", "leak", "search"):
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


async def run_scan(target: str, id_type: str):
    labels = expected_labels(id_type)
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
    if settings.enable_intelx and not settings.has_intelx():
        missing.append("INTELX_API_KEY")
    if not settings.has_numverify():
        missing.append("NUMVERIFY_API_KEY")
    if not settings.has_serpapi():
        missing.append("SERPAPI_KEY")
    if not settings.has_searxng():
        missing.append("SEARXNG_URL")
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
# End-to-end pivot mode
# ====================================================================== #
class PivotProgressView:
    def __init__(self):
        self.state = {}

    def update(self, event: str, node) -> None:
        key = f"{node.type}:{node.value}"
        if event == "node_start":
            self.state[key] = (node.depth, node.type, node.value, "calisiyor", "cyan", "")
        elif event == "node_done":
            status, style = {
                "complete": ("tamam", "green"),
                "invalid_input": ("gecersiz", "red"),
                "error": ("hata", "red"),
                "no_data": ("sonuc yok", "dim"),
                "skipped": ("atlandi", "yellow"),
            }.get(node.status, (node.status, "white"))
            detail = f"{node.duration_ms}ms"
            if node.error:
                detail += f" - {node.error[:50]}"
            self.state[key] = (node.depth, node.type, node.value, status, style, detail)

    def __rich__(self):
        table = Table(box=box.SIMPLE, expand=True, pad_edge=False)
        table.add_column("Derinlik", width=8, justify="right")
        table.add_column("Tur", width=10)
        table.add_column("Dugum", overflow="ellipsis")
        table.add_column("Durum", width=12)
        table.add_column("Sure", width=12)
        for depth, ntype, value, status, style, detail in self.state.values():
            table.add_row(str(depth), ntype, value, Text(status, style=style), detail)
        return Panel(table, title="[bold]Pivot Taramasi[/bold]", border_style="blue",
                     subtitle="Osinterax", padding=(0, 1))


def _pivot_status_style(status: str):
    return {
        "complete": ("tamam", "green"),
        "invalid_input": ("gecersiz", "red"),
        "error": ("hata", "red"),
        "no_data": ("sonuc yok", "dim"),
        "skipped": ("atlandi", "yellow"),
    }.get(status, (status, "white"))


def render_pivot(result) -> None:
    console.print()
    head = Table.grid(padding=(0, 2))
    head.add_column(style="bold cyan")
    head.add_column()
    head.add_row("Tohum", result.seed)
    head.add_row("Tur", result.seed_type)
    head.add_row("Dugum", f"{len(result.nodes)} tarandi")
    head.add_row("Kesif", f"{len(result.entities)} varlik")
    head.add_row("Sure", f"{result.elapsed_ms / 1000:.1f}s")
    head.add_row("Durma", result.stopped_reason or "-")
    console.print(Panel(head, title="[bold]Pivot Ozeti[/bold]", border_style="cyan"))

    counts = result.entity_counts()
    if counts:
        count_table = Table(box=box.SIMPLE, title="[bold]Kesif Ozeti[/bold]")
        count_table.add_column("Tur")
        count_table.add_column("Adet", justify="right")
        for etype in ("email", "phone", "domain", "username", "name", "url", "ip"):
            if counts.get(etype):
                count_table.add_row(etype, str(counts[etype]))
        console.print(count_table)

    if result.nodes:
        table = Table(box=box.ROUNDED, expand=True,
                      title="[bold]Taranan Dugumler[/bold]")
        table.add_column("D", width=3, justify="right")
        table.add_column("Tur", width=10, no_wrap=True)
        table.add_column("Deger", overflow="fold")
        table.add_column("Durum", width=12, no_wrap=True)
        table.add_column("Ust", overflow="fold")
        table.add_column("Kaynak", width=12, no_wrap=True)
        for node in result.nodes:
            status, style = _pivot_status_style(node.get("status"))
            table.add_row(
                str(node.get("depth", 0)),
                node.get("type", ""),
                node.get("value", ""),
                Text(status, style=style),
                node.get("parent") or "-",
                node.get("source") or "-",
            )
        console.print(table)

    if result.entities:
        table = Table(box=box.ROUNDED, expand=True,
                      title="[bold]Kesfedilen Varliklar[/bold]")
        table.add_column("Tur", width=10, no_wrap=True)
        table.add_column("Deger", overflow="fold")
        table.add_column("Kaynak", width=12, no_wrap=True)
        table.add_column("Ust", overflow="fold")
        table.add_column("D", width=3, justify="right")
        table.add_column("Tarandi", width=8, no_wrap=True)
        for etype in ("email", "phone", "domain", "username", "name", "url", "ip"):
            for entity in result.entities:
                if entity.get("type") != etype:
                    continue
                table.add_row(
                    entity.get("type", ""),
                    entity.get("value", ""),
                    entity.get("source") or "-",
                    entity.get("parent") or "-",
                    str(entity.get("depth", 0)),
                    "evet" if entity.get("scanned") else "hayir",
                )
        console.print(table)

    if result.dorks:
        table = Table(box=box.SIMPLE, expand=True,
                      title="[bold]Onerilen Dork Sorgulari[/bold]")
        table.add_column("Hedef", overflow="fold")
        table.add_column("Sorgu", overflow="fold")
        for dork in result.dorks:
            table.add_row(dork.get("target", ""), dork.get("query", ""))
        console.print(table)

    if result.search_results:
        table = Table(box=box.SIMPLE, expand=True,
                      title="[bold]Web / Dork Sonuclari[/bold]")
        table.add_column("Kaynak", width=10, no_wrap=True)
        table.add_column("Baslik", overflow="fold")
        table.add_column("Link", overflow="fold")
        for item in result.search_results:
            table.add_row(
                item.get("source") or "-",
                item.get("title") or "-",
                item.get("link") or "-",
            )
        console.print(table)


async def run_pivot(target: str, id_type: str, depth: int, max_nodes: int,
                    max_seconds: float):
    view = PivotProgressView()
    config = PivotConfig(
        max_depth=depth,
        max_nodes=max_nodes,
        max_seconds=max_seconds,
        max_usernames=settings.pivot_max_usernames,
        max_emails=settings.pivot_max_emails,
        max_phones=settings.pivot_max_phones,
        max_domains=settings.pivot_max_domains,
    )
    engine = PivotEngine(config=config, progress=view.update)
    with Live(view, console=console, refresh_per_second=5, transient=True):
        return await engine.run(target, id_type)


def pivot_main(argv) -> None:
    parser = argparse.ArgumentParser(
        prog="osinterax pivot",
        description="Osinterax - uctan uca pivot taramasi",
    )
    parser.add_argument("type", choices=["username", "email", "phone", "domain"],
                        help="tohum tipi")
    parser.add_argument("target", help="tohum deger")
    parser.add_argument("--depth", type=int, default=settings.pivot_max_depth,
                        help=f"maksimum pivot derinligi (varsayilan {settings.pivot_max_depth})")
    parser.add_argument("--max-nodes", type=int, default=settings.pivot_max_nodes,
                        help=f"maksimum taranan dugum (varsayilan {settings.pivot_max_nodes})")
    parser.add_argument("--max-seconds", type=float, default=settings.pivot_max_seconds,
                        help=f"toplam sure butcesi (varsayilan {settings.pivot_max_seconds:.0f}s)")
    parser.add_argument("--json", action="store_true", help="tam sonucu JSON yazdir")
    parser.add_argument("--save", metavar="PATH", help="tam sonucu JSON dosyasina kaydet")
    args = parser.parse_args(argv)

    console.print(banner())
    missing_keys_hint()

    result = asyncio.run(run_pivot(
        args.target, args.type, args.depth, args.max_nodes, args.max_seconds,
    ))
    render_pivot(result)

    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            fh.write(result.to_json())
        console.print(f"\n[green]JSON kaydedildi:[/green] {args.save}")
    if args.json:
        console.print("\n[bold]JSON:[/bold]")
        console.print_json(result.to_json())


# ====================================================================== #
# Branding / icon
# ====================================================================== #
ICON_LINES = [
    "╭───────────────────────╮",
    "│                       │",
    "│   ▄▄▄▄▄       ▄▄▄▄▄   │",
    "│  ███████     ███████  │",
    "│   ▀▀▀▀▀       ▀▀▀▀▀   │",
    "│                       │",
    "╰───────────────────────╯",
]
BRAND_LINES = [
    "█▀█ █▀ █ █▄ █ ▀█▀ █▀▀ █▀█ █▀█ █ █",
    "█▄█ ▄█ █ █ ▀█  █  ██▄ █▀▄ █▀█ ▀▄▀",
]
PROMPT_ICON = "(◉)"


def logo_text(style: str = "cyan") -> Text:
    return Text("\n".join(ICON_LINES), style=style)


def brand_text(subtitle: str = "scan engine agent") -> Text:
    brand = Text("\n".join(BRAND_LINES), style="bold cyan")
    brand.append("\n")
    brand.append(subtitle, style="dim")
    return brand


def agent_banner() -> Panel:
    return banner()


def prompt_icon() -> Text:
    return Text(f"{PROMPT_ICON} ", style="bold cyan")



async def _agent_turn(agent, text: str) -> None:
    from llm.ollama_client import LLMError

    console.print(f"\n[bold cyan]Sen>[/bold cyan] {text}")
    try:
        with console.status("[cyan]Planlaniyor...[/cyan]", spinner="dots"):
            plan = await agent.plan(text)

        report = None
        if plan["action"] in ("scan", "pivot"):
            if not plan.get("target"):
                console.print("[yellow]Hedef anlasilamadi. Ornek: 'octocat kullanicisini tara'[/yellow]")
            else:
                label = "Pivot taramasi" if plan["action"] == "pivot" else "Tarama"
                console.print(f"[dim]{label}:[/dim] [bold]{plan['target']}[/bold] "
                              f"([cyan]{plan.get('target_type') or '?'}[/cyan])")
                with console.status("[cyan]OSINT toplaniyor...[/cyan]", spinner="dots"):
                    report = await agent.execute(plan)
                if report is not None:
                    if plan["action"] == "pivot":
                        console.print(f"[green]Pivot tamam.[/green] "
                                      f"dugum={len(report.nodes)} "
                                      f"varlik={len(report.entities)} "
                                      f"sure={report.elapsed_ms / 1000:.1f}s")
                    else:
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
        "  :save DOSYA   son taramayi JSON olarak kaydet\n"
        "  :new          oturumu/gecmisi sifirla\n"
        "  :help         bu yardim\n"
        "  :quit         cikis\n\n"
        "[bold]Ornekler[/bold]\n"
        "  octocat kullanicisi hakkinda bilgi topla\n"
        "  test@example.com e-postasini tara\n"
        "  +14158586273 numarasini incele\n"
        "  example.com alan adini tara\n"
        "  octocat icin uctan uca pivot yap\n"
        "  John Doe ismini arastir (adaylari listeler)",
        title="Yardim", border_style="cyan"))


async def agent_repl() -> None:
    from llm.agent import LlmAgent

    console.print(agent_banner())
    console.print("[dim]Interaktif mod. ':help' komutlar, ':quit' cikis.[/dim]")
    agent = LlmAgent()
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
            "  ./osinterax pivot <tur> <hedef>   # uctan uca pivot taramasi\n"
            "  ./osinterax <tur> <hedef>         # dogrudan tarama\n\n"
            "[bold]Turler[/bold] username, email, phone, domain, name\n\n"
            "[dim]Ornek: ./osinterax agent   (REPL)  |  "
            "./osinterax username octocat  |  "
            "./osinterax pivot username octocat[/dim]")
        return
    if argv[0] == "agent":
        agent_main(argv[1:])
        return
    if argv[0] == "pivot":
        pivot_main(argv[1:])
        return
    scan_main(argv[1:] if argv[0] == "scan" else argv)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Iptal edildi.[/yellow]")
        sys.exit(130)
