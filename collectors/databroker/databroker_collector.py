"""Data broker opt-out collection module - identifies where personal data is sold and provides opt-out links."""

from typing import Dict, Any, List
import httpx

DATA_BROKERS = {
    "whitepages": {
        "name": "Whitepages",
        "opt_out_url": "https://www.whitepages.com/opt-out",
        "description": "People search site removing personal info from public records",
    },
    "spokeo": {
        "name": "Spokeo",
        "opt_out_url": "https://www.speako.com/opt-out",
        "description": "People search and data broker site",
    },
    "peoplefinder": {
        "name": "PeopleFinder",
        "opt_out_url": "https://www PeopleFinder.com/opt-out",
        "description": "People search database",
    },
    "fastpeople": {
        "name": "FastPeopleSearch",
        "opt_out_url": "https://www.fastpeoplesearch.com/opt-out",
        "description": "Free people search site",
    },
    "truepeople": {
        "name": "TruePeopleSearch",
        "opt_out_url": "https://www.truepeoplesearch.com/opt-out",
        "description": "Free people search aggregator",
    },
}

OPT_OUT_SITES = [
    "whitepages",
    "spokeo", 
    "peoplefinder",
    "fastpeople",
    "truepeople",
]


def get_databroker_info() -> Dict[str, Any]:
    """Get list of data brokers and their opt-out information."""
    return {
        "data_brokers": DATA_BROKERS,
        "opt_out_count": len(OPT_OUT_SITES),
        "total_sites": len(DATA_BROKERS),
        "message": "These sites aggregate personal data from public records and other sources. Opt-out requests may need to be submitted individually.",
    }