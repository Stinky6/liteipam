import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from liteipam.cli import main


class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "liteipam.db")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_cli(self, *args: str) -> int:
        return main(["--db", self.db, *args])

    def test_allocate_next_address(self) -> None:
        self.assertEqual(self.run_cli("subnet", "add", "prod", "10.0.0.0/30"), 0)
        self.assertEqual(self.run_cli("allocate", "prod", "--hostname", "app01"), 0)
        self.assertEqual(self.run_cli("allocate", "prod", "--hostname", "app02"), 0)
        self.assertEqual(self.run_cli("allocate", "prod", "--hostname", "app03"), 3)

    def test_reserve_duplicate_fails(self) -> None:
        self.assertEqual(self.run_cli("subnet", "add", "prod", "10.0.1.0/29"), 0)
        self.assertEqual(self.run_cli("reserve", "prod", "10.0.1.2"), 0)
        self.assertEqual(self.run_cli("reserve", "prod", "10.0.1.2"), 3)

    def test_json_allocation(self) -> None:
        self.assertEqual(self.run_cli("subnet", "add", "prod", "10.0.2.0/29"), 0)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = self.run_cli("allocate", "prod", "--hostname", "app01", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["ip"], "10.0.2.1")
        self.assertEqual(payload["hostname"], "app01")

    def test_reuse_existing_allocation(self) -> None:
        self.assertEqual(self.run_cli("subnet", "add", "prod", "10.0.3.0/29"), 0)
        self.assertEqual(
            self.run_cli("allocate", "prod", "--hostname", "app01", "--owner", "aap"),
            0,
        )
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = self.run_cli(
                "allocate",
                "prod",
                "--hostname",
                "app01",
                "--owner",
                "aap",
                "--reuse-existing",
                "--json",
            )
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["ip"], "10.0.3.1")
        self.assertTrue(payload["reused"])

    def test_import_csv(self) -> None:
        csv_path = Path(self.tmp.name) / "inventory.csv"
        csv_path.write_text(
            "Subnet Name,CIDR,IP Address,Device,Owner,Status,Notes\n"
            "prod,10.0.4.0/29,10.0.4.2,app01,aap,reserved,from spreadsheet\n",
            encoding="utf-8",
        )
        self.assertEqual(self.run_cli("import", "csv", str(csv_path)), 0)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = self.run_cli("list", "allocations", "--subnet", "prod", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload[0]["ip"], "10.0.4.2")
        self.assertEqual(payload[0]["hostname"], "app01")

    def test_get_host(self) -> None:
        self.assertEqual(self.run_cli("subnet", "add", "prod", "10.0.5.0/29"), 0)
        self.assertEqual(self.run_cli("reserve", "prod", "10.0.5.2", "--hostname", "app01"), 0)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = self.run_cli("get", "host", "app01", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["ip"], "10.0.5.2")


if __name__ == "__main__":
    unittest.main()
