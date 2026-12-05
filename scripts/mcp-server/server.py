"""Read the group counts of Subtext's public signal taxonomy from this checkout."""

import ast
import asyncio
import io
import re
import tokenize
from pathlib import Path
from typing import Annotated, Any

from mcp.server import Server, ServerRequestContext
from mcp.server.stdio import stdio_server
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
    ToolAnnotations,
)
from pydantic import BaseModel, Field

# The one source this tool reads: the SignalType enum in this repository's
# own checkout. It is tokenized, never imported or executed.
MODELS_SOURCE = Path(__file__).resolve().parents[2] / "src" / "subtext" / "core" / "models.py"
ENUM_NAME = "SignalType"
MAX_SOURCE_BYTES = 128 * 1024
MAX_SIGNAL_TYPES = 64
READ_TIMEOUT_SECONDS = 5
GROUP_HEADER = re.compile(r"#\s*([A-Z][a-z]{1,31}) signals")
MEMBER_VALUE = re.compile(r"[a-z]+(?:_[a-z]+)*")


class GroupCount(BaseModel):
    group: Annotated[str, Field(pattern=r"^[a-z]{2,32}$")]
    signal_types: Annotated[int, Field(ge=1, le=MAX_SIGNAL_TYPES)]


class SignalTaxonomy(BaseModel):
    total_signal_types: Annotated[int, Field(ge=1, le=MAX_SIGNAL_TYPES)]
    groups: Annotated[list[GroupCount], Field(min_length=1, max_length=MAX_SIGNAL_TYPES)]


def parse_taxonomy(source: bytes) -> list[tuple[str, list[str]]]:
    """Return (group, member values) in source order for the SignalType enum body.

    The body may contain only a docstring, ``# <Group> signals`` header comments
    and ``NAME = "value"`` members. Anything else is refused rather than guessed.
    """
    groups: list[tuple[str, list[str]]] = []
    seen_values: set[str] = set()
    seen_names: set[str] = set()
    state = "seek"
    indented = False
    previous: tokenize.TokenInfo | None = None
    line: list[tokenize.TokenInfo] = []
    statements = 0

    def take_statement() -> None:
        nonlocal statements
        kinds = [(token.type, token.string) for token in line]
        if statements == 0 and len(line) == 1 and line[0].type == tokenize.STRING:
            statements += 1
            return
        if (
            len(line) == 3
            and kinds[0][0] == tokenize.NAME
            and kinds[1] == (tokenize.OP, "=")
            and kinds[2][0] == tokenize.STRING
        ):
            value = ast.literal_eval(line[2].string)
            name = line[0].string
            if not groups:
                raise ValueError("A signal type appears before any group header.")
            if not isinstance(value, str) or len(value) > 64 or not MEMBER_VALUE.fullmatch(value):
                raise ValueError("A signal type has an unexpected value.")
            if value in seen_values or name in seen_names:
                raise ValueError("The taxonomy repeats a signal type.")
            seen_values.add(value)
            seen_names.add(name)
            groups[-1][1].append(value)
            statements += 1
            return
        raise ValueError("The taxonomy contains an unexpected statement.")

    try:
        for token in tokenize.tokenize(io.BytesIO(source).readline):
            if state == "seek":
                if (
                    token.type == tokenize.NAME
                    and token.string == ENUM_NAME
                    and previous is not None
                    and previous.type == tokenize.NAME
                    and previous.string == "class"
                    and previous.start[1] == 0
                ):
                    state = "header"
            elif state == "header":
                # Skip the rest of the class statement up to its end of line.
                if token.type == tokenize.NEWLINE:
                    state = "body"
            elif state == "body":
                # tokenize emits comment-only lines that precede the first
                # statement before its INDENT, so comments are handled whether
                # or not the INDENT has been seen yet.
                if token.type == tokenize.DEDENT:
                    state = "done"
                    break
                if token.type == tokenize.INDENT:
                    if indented:
                        raise ValueError("The taxonomy contains a nested block.")
                    indented = True
                elif token.type == tokenize.COMMENT:
                    # A comment on its own line inside the body must be a group
                    # header. A trailing comment after a member, and a comment
                    # at column 0 (outside the body), are ignored.
                    if not line and token.start[1] > 0:
                        header = GROUP_HEADER.fullmatch(token.string.strip())
                        if header is None:
                            raise ValueError("The taxonomy contains an unknown comment.")
                        group = header.group(1).lower()
                        if any(existing == group for existing, _ in groups):
                            raise ValueError("The taxonomy repeats a group.")
                        if groups and not groups[-1][1]:
                            raise ValueError("The taxonomy has an empty group.")
                        groups.append((group, []))
                elif token.type == tokenize.NEWLINE:
                    take_statement()
                    line = []
                elif token.type != tokenize.NL:
                    if not indented:
                        raise ValueError("The taxonomy enum has no indented body.")
                    line.append(token)
            previous = token
    except (tokenize.TokenError, SyntaxError) as error:
        raise ValueError("The taxonomy source could not be tokenized.") from error

    if state != "done":
        raise ValueError("The taxonomy enum was not found.")
    if not groups or not groups[-1][1]:
        raise ValueError("The taxonomy has an empty group.")
    if len(seen_values) > MAX_SIGNAL_TYPES:
        raise ValueError("The taxonomy exceeds its size limit.")
    return groups


def read_source() -> bytes:
    with MODELS_SOURCE.open("rb") as handle:
        source = handle.read(MAX_SOURCE_BYTES + 1)
    if len(source) > MAX_SOURCE_BYTES:
        raise ValueError("The taxonomy source exceeds its size limit.")
    return source


async def read_taxonomy() -> SignalTaxonomy:
    async with asyncio.timeout(READ_TIMEOUT_SECONDS):
        source = await asyncio.to_thread(read_source)
    groups = parse_taxonomy(source)
    return SignalTaxonomy(
        total_signal_types=sum(len(values) for _, values in groups),
        groups=[GroupCount(group=group, signal_types=len(values)) for group, values in groups],
    )


TOOL = Tool(
    name="get_signal_taxonomy_counts",
    description=(
        "Read how many Subtext signal types exist in total and in each group "
        "(for example temporal or spectral), from this repository's source."
    ),
    inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
    outputSchema=SignalTaxonomy.model_json_schema(mode="serialization"),
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
)


async def list_tools(
    _context: ServerRequestContext[Any], _params: PaginatedRequestParams | None
) -> ListToolsResult:
    return ListToolsResult(tools=[TOOL])


async def call_tool(
    _context: ServerRequestContext[Any], params: CallToolRequestParams
) -> CallToolResult:
    if params.name != TOOL.name or params.arguments:
        return CallToolResult(
            isError=True,
            content=[TextContent(type="text", text=f"Use {TOOL.name} without arguments.")],
        )
    try:
        taxonomy = await read_taxonomy()
    except (OSError, TimeoutError, ValueError):
        return CallToolResult(
            isError=True,
            content=[TextContent(type="text", text="The signal taxonomy is unavailable.")],
        )
    return CallToolResult(
        content=[TextContent(type="text", text=taxonomy.model_dump_json())],
        structuredContent=taxonomy.model_dump(mode="json"),
    )


async def main() -> None:
    server = Server(
        "subtext-signal-taxonomy",
        version="0.1.0",
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
