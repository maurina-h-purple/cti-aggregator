"""CTI Aggregator: cybersecurity news + threat-intel aggregator.

Architecture (Option B): fetch -> store (SQLite) -> enrich -> analyze -> render
static files. Nothing on the web side ever touches the database.
"""

__version__ = "0.2.0"
