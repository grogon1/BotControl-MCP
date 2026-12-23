import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from botcontrol_config import load_settings, parse_settings
from botcontrol_ops import BotControl, _fixed_command, _run


def settings(ops=None, services=None, files=None):
    return parse_settings({}, {"hosts": {
        "node": {"kind": "local", "operations": ops or [], "services": services or [], "files": files or {}},
        "remote": {"kind": "ssh", "ssh_target": "operator@host.example",
                   "operations": ["service_status"], "services": ["sample.service"]}
    }})


class PolicyTests(unittest.TestCase):
    def test_examples(self):
        obj = load_settings(Path("config.example.json"), Path("hosts.example.json"))
        self.assertIn("local-node", obj.hosts)
        self.assertNotIn("journal", obj.hosts["local-node"].operations)

    def test_reject_unsafe_configuration(self):
        for config, host in [
            ({"mode": "write"}, {"kind": "local", "operations": []}),
            ({}, {"kind": "ssh", "ssh_target": "-oProxyCommand=bad", "operations": []}),
            ({}, {"kind": "local", "operations": ["exec"]}),
            ({}, {"kind": "local", "operations": ["service_status"], "services": ["--help"]}),
            ({}, {"kind": "ssh", "ssh_target": "host.example", "operations": ["read_file"]}),
        ]:
            with self.subTest(config=config, host=host):
                with self.assertRaises((ValueError, TypeError)):
                    parse_settings(config, {"hosts": {"node": host}})

    def test_denial_no_execution(self):
        client = BotControl(settings(["service_status"], ["sample.service"]))
        with patch("botcontrol_ops._run") as run:
            self.assertFalse(client.get_service_status("node", "--help")["ok"])
            self.assertFalse(client.get_disk_usage("node")["ok"])
            self.assertFalse(client.get_service_status("missing", "sample.service")["ok"])
            self.assertFalse(client.get_service_logs("node", "sample.service")["ok"])
            self.assertFalse(client.get_service_logs("node", "sample.service", 201)["ok"])
            run.assert_not_called()

    def test_fixed_ssh_command(self):
        host = settings().hosts["remote"]
        args = _fixed_command(host, ("systemctl", "is-active", "--", "sample.service"))
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertIn("BatchMode=yes", args)
        self.assertIn("ForwardAgent=no", args)
        self.assertEqual(args[-1], "systemctl is-active -- sample.service")
        client = BotControl(settings())
        with patch("botcontrol_ops._run", return_value=(3, "inactive\n")) as run:
            result = client.get_service_status("remote", "sample.service")
            self.assertEqual(result["exit_code"], 3)
            self.assertEqual(run.call_args.args[0], args)

    def test_redact_and_no_arbitrary_journal_arguments(self):
        client = BotControl(settings(["journal"], ["sample.service"]))
        with patch("botcontrol_ops._run", return_value=(0, "safe\npassword: " + ("f" * 20))) as run:
            result = client.get_service_logs("node", "sample.service", 10)
            self.assertEqual(result["output"], "safe\n[REDACTED LINE]")
            self.assertIn("--lines=10", run.call_args.args[0])

    def test_exact_pinned_file_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "readme.txt"
            path.write_text("demo")
            hidden = Path(tmp) / ".env"
            hidden.write_text("DUMMY")
            link = Path(tmp) / "link.txt"
            link.symlink_to(path)
            client = BotControl(settings(["read_file"], files={"doc": str(path), "hidden": str(hidden), "link": str(link)}))
            self.assertEqual(client.read_file("node", "doc")["content"], "demo")
            for name in ("hidden", "link", "../readme.txt", str(path)):
                self.assertFalse(client.read_file("node", name)["ok"])

    def test_bounded_subprocess(self):
        with self.assertRaises(ValueError):
            _run((sys.executable, "-c", "print('x'*2048)"), 2, 1024)
        with self.assertRaises(TimeoutError):
            _run((sys.executable, "-c", "import time; time.sleep(5)"), 1, 1024)
        self.assertEqual(_run((sys.executable, "-c", "print('ok')"), 2, 1024), (0, "ok\n"))

    def test_real_stdio_session(self):
        async def run():
            root = Path(__file__).parent.resolve()
            params = StdioServerParameters(command=sys.executable, args=[
                "-m", "botcontrol_mcp", "--config", str(root / "config.example.json"),
                "--hosts", str(root / "hosts.example.json")
            ], cwd=str(root))
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    self.assertEqual({t.name for t in tools.tools}, {
                        "list_hosts", "get_service_status", "get_disk_usage", "get_service_logs", "read_file"
                    })
                    self.assertTrue(all(t.annotations and t.annotations.readOnlyHint for t in tools.tools))
                    listed = await session.call_tool("list_hosts", {})
                    self.assertFalse(listed.isError)
                    self.assertIn("local-node", str(listed))
                    denied = await session.call_tool("get_service_status", {"host": "missing", "service": "sample.service"})
                    self.assertIn("Not allowlisted", str(denied))
        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
