"""Data broker collector - people-search sites and their opt-out links.

Static, curated list. These brokers do not expose public APIs, so the goal is
to surface actionable opt-out (data removal) URLs to the user.
"""

from collectors.base import CollectorResult, Timer

DATA_BROKERS = {
    "whitepages": {
        "name": "Whitepages",
        "opt_out_url": "https://www.whitepages.com/suppression-requests",
        "description": "People search / public records aggregator",
    },
    "spokeo": {
        "name": "Spokeo",
        "opt_out_url": "https://www.spokeo.com/optout",
        "description": "People search and data broker",
    },
    "truepeoplesearch": {
        "name": "TruePeopleSearch",
        "opt_out_url": "https://www.truepeoplesearch.com/removal",
        "description": "Free people search aggregator",
    },
    "fastpeoplesearch": {
        "name": "FastPeopleSearch",
        "opt_out_url": "https://www.fastpeoplesearch.com/removal",
        "description": "Free people search site",
    },
    "radaris": {
        "name": "Radaris",
        "opt_out_url": "https://radaris.com/control/privacy",
        "description": "People search / background data",
    },
    "beenverified": {
        "name": "BeenVerified",
        "opt_out_url": "https://www.beenverified.com/app/optout/search",
        "description": "Background check / people data",
    },
    "acxiom": {
        "name": "Acxiom",
        "opt_out_url": "https://isapps.acxiom.com/optout/optout.aspx",
        "description": "Major data broker (marketing data)",
    },
    "oracle": {
        "name": "Oracle Data Cloud",
        "opt_out_url": "https://www.oracle.com/legal/privacy/marketing-cloud-data-cloud-privacy-policy.html",
        "description": "Major data broker (advertising data)",
    },
}


async def collect() -> CollectorResult:
    timer = Timer()
    return CollectorResult(
        source="databroker",
        category="removal",
        status="ok",
        data={
            "brokers": DATA_BROKERS,
            "count": len(DATA_BROKERS),
            "note": "Submit opt-outs individually; some require email verification (30-90 days).",
        },
        duration_ms=timer.elapsed_ms(),
    )
