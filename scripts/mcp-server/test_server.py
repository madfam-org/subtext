import asyncio
import importlib.util
import sys
from pathlib import Path
from textwrap import dedent

import pytest
import server
from mcp import Client, StdioServerParameters

FIXTURE = dedent(
    '''
    """Fixture module."""

    from enum import Enum


    class Other(str, Enum):
        IGNORED = "ignored"


    class SignalType(str, Enum):
        """Signal types."""

        # Temporal signals
        FIRST = "first"
        SECOND = "second_one"  # trailing comments are fine

        # Spectral signals
        THIRD = "third"


    class After(str, Enum):
        # Not a group header
        LATER = "later"
    '''
).encode()
FIXTURE_EXPECTED = {
    "total_signal_types": 3,
    "groups": [
        {"group": "temporal", "signal_types": 2},
        {"group": "spectral", "signal_types": 1},
    ],
}


def load_checkout_enum():
    """Import the checkout's SignalType independently, to cross-check the tokenizer."""
    spec = importlib.util.spec_from_file_location("subtext_models_under_test", server.MODELS_SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.SignalType


def use_source(monkeypatch, tmp_path, source: bytes):
    path = tmp_path / "models.py"
    path.write_bytes(source)
    monkeypatch.setattr(server, "MODELS_SOURCE", path)


def test_checkout_taxonomy_matches_the_enum_it_describes():
    groups = server.parse_taxonomy(server.MODELS_SOURCE.read_bytes())
    values = [value for _, members in groups for value in members]
    assert values == [member.value for member in load_checkout_enum()]
    assert [group for group, _ in groups] == [
        "temporal",
        "spectral",
        "contextual",
        "composite",
    ]


def test_projects_only_totals_and_group_counts(monkeypatch, tmp_path):
    use_source(monkeypatch, tmp_path, FIXTURE)
    taxonomy = asyncio.run(server.read_taxonomy())
    assert taxonomy.model_dump() == FIXTURE_EXPECTED


def test_reads_a_group_header_that_precedes_the_first_member():
    source = b'class SignalType(str, Enum):\n    # Temporal signals\n    FIRST = "first"\n'
    assert server.parse_taxonomy(source) == [("temporal", ["first"])]


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ('    FIRST = "first"\n', "before any group header"),
        ("    # Temporal signals\n    FIRST = 1\n", "unexpected statement"),
        ('    # Temporal signals\n    FIRST = b"first"\n', "unexpected value"),
        ('    # Temporal signals\n    FIRST = "First"\n', "unexpected value"),
        ('    # Temporal signals\n    FIRST = "a" "b"\n', "unexpected statement"),
        (
            '    # Temporal signals\n    FIRST = "first"\n    SECOND = "first"\n',
            "repeats a signal type",
        ),
        (
            '    # Temporal signals\n    FIRST = "first"\n    FIRST = "second"\n',
            "repeats a signal type",
        ),
        (
            '    # Temporal signals\n    # Spectral signals\n    FIRST = "first"\n',
            "empty group",
        ),
        ('    # Temporal signals\n    FIRST = "first"\n    # Spectral signals\n', "empty group"),
        (
            '    # Temporal signals\n    FIRST = "first"\n'
            '    # Temporal signals\n    SECOND = "second"\n',
            "repeats a group",
        ),
        ('    # Temporal signals\n    FIRST = "first"\n    # Deprecated\n', "unknown comment"),
        (
            '    # Temporal signals\n    FIRST = "first"\n\n    def extra(self):\n        pass\n',
            "unexpected statement",
        ),
        (
            '    # Temporal signals\n    FIRST = "first"\n    print("side effect")\n',
            "unexpected statement",
        ),
    ],
)
def test_refuses_an_unexpected_enum_body(body, reason):
    source = f"class SignalType(str, Enum):\n{body}".encode()
    with pytest.raises(ValueError, match=reason):
        server.parse_taxonomy(source)


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        (b"class Other:\n    X = 'x'\n", "not found"),
        (
            b"def f():\n    class SignalType:\n        # Temporal signals\n        X = 'x'\n",
            "not found",
        ),
        (b"class SignalType: pass\nX = 'x'\n", "no indented body"),
        (
            b"class SignalType:\n    # Temporal signals\n    X = '''unterminated\n",
            "could not be tokenized",
        ),
    ],
)
def test_refuses_a_missing_or_unreadable_enum(source, reason):
    with pytest.raises(ValueError, match=reason):
        server.parse_taxonomy(source)


def test_refuses_more_than_the_member_limit(monkeypatch):
    monkeypatch.setattr(server, "MAX_SIGNAL_TYPES", 2)
    with pytest.raises(ValueError, match="size limit"):
        server.parse_taxonomy(FIXTURE)


def test_refuses_an_oversize_source(monkeypatch, tmp_path):
    use_source(monkeypatch, tmp_path, FIXTURE)
    monkeypatch.setattr(server, "MAX_SOURCE_BYTES", len(FIXTURE) - 1)
    with pytest.raises(ValueError, match="size limit"):
        asyncio.run(server.read_taxonomy())


def test_stdio_exposes_one_argument_free_read_and_refuses_everything_else(tmp_path):
    groups = server.parse_taxonomy(server.MODELS_SOURCE.read_bytes())
    expected = {
        "total_signal_types": sum(len(members) for _, members in groups),
        "groups": [{"group": group, "signal_types": len(members)} for group, members in groups],
    }

    async def session():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-B", "-I", str(Path(server.__file__).resolve())],
            cwd=tmp_path,
        )
        async with asyncio.timeout(10):
            async with Client(params, mode="legacy") as client:
                tools = (await client.list_tools()).tools
                assert [tool.name for tool in tools] == [server.TOOL.name]
                tool = tools[0]
                assert tool.annotations.read_only_hint
                assert not tool.annotations.destructive_hint
                assert not tool.annotations.open_world_hint
                assert not tool.input_schema.get("properties")
                assert not tool.input_schema.get("required")
                assert set(tool.output_schema["properties"]) == set(expected)

                result = await client.call_tool(server.TOOL.name, {})
                assert not result.is_error
                assert result.structured_content == expected

                for name, arguments in (
                    (server.TOOL.name, {"path": "/etc/hosts"}),
                    (server.TOOL.name, {"url": "https://example.invalid/"}),
                    ("list_signal_types", {}),
                ):
                    refusal = await client.call_tool(name, arguments)
                    assert refusal.is_error
                    assert refusal.structured_content is None

    asyncio.run(session())
