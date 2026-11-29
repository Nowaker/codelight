import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from codelight_core.agents import claude
from codelight_core.agents.registry import AgentRegistry
from codelight_core.usage import UsageFetcher


class ClaudeUsageTests(unittest.TestCase):
    USAGE = {
        "five_hour": {"utilization": 25, "resets_at": "2099-01-01T00:00:00Z"},
        "seven_day": {"utilization": 50},
    }

    def setUp(self) -> None:
        contexts = contextlib.ExitStack()
        self.addCleanup(contexts.close)
        self.home = Path(contexts.enter_context(tempfile.TemporaryDirectory(
            dir=Path(__file__).resolve().parent,
        )))
        self.default_credentials = self.home / ".claude" / ".credentials.json"
        self.default_credentials.parent.mkdir()
        self.metadata = self.home / "usage.json"
        self.stderr = contexts.enter_context(contextlib.redirect_stderr(io.StringIO()))
        contexts.enter_context(mock.patch.dict(os.environ, {"HOME": str(self.home)}))
        contexts.enter_context(mock.patch("sys.platform", "darwin"))
        spec = importlib.util.spec_from_file_location("claude_usage_macos_fixture", claude.__file__)
        if spec is None or spec.loader is None:
            self.fail("could not load the Claude integration as macOS")
        self.claude = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.claude)
        self.spawn = contexts.enter_context(mock.patch(
            "subprocess.Popen", side_effect=AssertionError("Claude usage must not spawn a command"),
        ))
        self.endpoint = contexts.enter_context(mock.patch("urllib.request.urlopen"))
        self.endpoint.return_value.__enter__.return_value.read.return_value = json.dumps(self.USAGE).encode()

    def write_credentials(self, path: Path) -> None:
        path.write_text('{"claudeAiOauth":{"accessToken":"fixture-token"}}', encoding="utf-8")

    def registry(self, config: dict[str, str] | None = None) -> AgentRegistry:
        return AgentRegistry(agents_config={"claude": config or {}}, modules=[self.claude])

    def fetcher(self, config: dict[str, str]) -> UsageFetcher:
        return self.registry(config).usage_fetchers()["claude"]

    def test_mac_without_opt_in_has_no_usage_poller_but_keeps_agent(self) -> None:
        self.write_credentials(self.default_credentials)

        registry = self.registry()

        self.assertIn("claude", registry.specs)
        self.assertNotIn("claude", registry.usage_fetchers())
        self.spawn.assert_not_called()
        self.endpoint.assert_not_called()

    def test_metadata_config_publishes_only_usage_without_credentials_or_http(self) -> None:
        self.write_credentials(self.default_credentials)
        self.metadata.write_text(json.dumps({**self.USAGE, "unexpected": "do-not-publish"}), encoding="utf-8")

        result = self.fetcher({
            "usage_metadata_path": "~/usage.json",
            "credentials_path": str(self.default_credentials),
        })()

        self.assertEqual(result and result["session_pct"], 0.25)
        self.assertEqual(result and result["weekly_pct"], 0.5)
        self.assertEqual(result and result["session_reset_at"], 4070908800)
        self.assertEqual(result and result["weekly_reset_at"], 0)
        self.assertNotIn("do-not-publish", repr(result))
        self.endpoint.assert_not_called()
        self.spawn.assert_not_called()

    def test_bad_metadata_does_not_fall_back_to_explicit_credentials(self) -> None:
        self.write_credentials(self.default_credentials)
        fetch = self.fetcher({
            "usage_metadata_path": str(self.metadata),
            "credentials_path": str(self.default_credentials),
        })
        for bad in (None, "not-json", " " * (16 * 1024) + json.dumps(self.USAGE),
                    '{"five_hour":{"utilization":true},"seven_day":{"utilization":50}}',
                    '{"five_hour":{"utilization":25},"seven_day":{"utilization":101}}',
                    '{"five_hour":{"utilization":25},"seven_day":null}'):
            with self.subTest(size=len(bad) if bad is not None else None):
                if bad is not None:
                    self.metadata.write_text(bad, encoding="utf-8")

                self.assertIsNone(fetch())
                self.endpoint.assert_not_called()
                self.spawn.assert_not_called()

    def test_explicit_mac_and_default_linux_credentials_still_fetch_usage(self) -> None:
        self.write_credentials(self.default_credentials)
        for platform, config in (
            ("darwin", {"credentials_path": "~/.claude/.credentials.json"}),
            ("linux", {}),
        ):
            with self.subTest(platform=platform), mock.patch("sys.platform", platform):
                self.endpoint.reset_mock()

                result = self.fetcher(config)()

                self.assertEqual(result and result["session_pct"], 0.25)
                self.assertEqual(self.endpoint.call_args.args[0].get_header("Authorization"), "Bearer fixture-token")
                self.spawn.assert_not_called()

    def test_missing_explicit_mac_credentials_do_not_fall_back(self) -> None:
        self.write_credentials(self.default_credentials)
        fetch = self.fetcher({"credentials_path": str(self.home / "missing.json")})

        self.assertIsNone(fetch())
        self.endpoint.assert_not_called()
        self.spawn.assert_not_called()
        self.assertNotIn(str(self.home), self.stderr.getvalue())
