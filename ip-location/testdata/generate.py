# /// script
# dependencies = ["mmdb-writer==0.2.7", "netaddr==1.3.0"]
# ///
"""Regenerate locations.mmdb with: uv run generate.py"""
from pathlib import Path
from unittest.mock import patch

from mmdb_writer import MMDBWriter
from netaddr import IPSet

db = MMDBWriter(ip_version=6, ipv4_compatible=True, database_type="GeoIP2-City",
                languages=["en"], description="Synthetic IP Location test records")
db.insert_network(IPSet(["192.0.2.0/24"]), {
    "continent": {"code": "NA"},
    "country": {"iso_code": "US", "names": {"en": "United States"}},
    "subdivisions": [{"iso_code": "CA"}],
    "city": {"names": {"en": "Example City"}},
    "location": {"latitude": 0.0, "longitude": -122.25},
})
db.insert_network(IPSet(["2001:db8::/32"]), {
    "country": {"iso_code": "DE", "names": {"en": "Germany"}},
})
with patch("mmdb_writer.time.time", return_value=1704067200):
    db.to_db_file(str(Path(__file__).with_name("locations.mmdb")))
