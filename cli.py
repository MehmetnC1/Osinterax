"""Osinterax CLI - rich terminal interface.

Usage:
    python3 cli.py username octocat
    python3 cli.py email  someone@example.com
    python3 cli.py phone  +14158586273
    python3 cli.py name   "John Doe"
"""

import argparse
import asyncio
import json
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


class ProgressView:
    """Live-updating collector status table."""

    def __init__(self, labels):
        self.state = {label: ("bekliyor", "dim", "") for label in labels}
        for label in labels:
            self.state[label] = ("calisiyor...", "cyan", "")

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


def banner() -> Panel:
    text = Text()
    text.append("Osinterax", style="bold cyan")
    text.append("  Kisi Odakli OSINT  ", style="white")
    text.append("v0.2.0", style="dim")
    return Panel(text, border_style="cyan", padding=(0, 1))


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
    console.print(Panel(risks or Text("Risk tespit edilmedi"), title="[bold red]Gizlilik Riskleri[/bold red]",
                        border_style="red"))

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
        report = await agent.process_identifier(
            target, id_type, progress=view.update
        )
    elapsed = time.perf_counter() - start
    return report, elapsed


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="osinterax",
        description="Osinterax - kisi odakli OSINT araci",
    )
    parser.add_argument("type", choices=list(EXPECTED.keys()),
                        help="girdi tipi")
    parser.add_argument("target", help="hedef (username/email/telefon/isim)")
    parser.add_argument("--json", action="store_true",
                        help="raporu JSON olarak da yazdir")
    parser.add_argument("--save", metavar="PATH",
                        help="raporu JSON dosyasina kaydet")
    args = parser.parse_args()

    console.print(banner())

    # Missing-key hint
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

    report, elapsed = asyncio.run(run_scan(args.target, args.type))
    render_report(report, elapsed)

    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            fh.write(report.to_json())
        console.print(f"\n[green]JSON kaydedildi:[/green] {args.save}")

    if args.json:
        console.print("\n[bold]JSON:[/bold]")
        console.print_json(report.to_json())


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Iptal edildi.[/yellow]")
        sys.exit(130)
