"""The Dockerfile reader: the client's Dockerfile, read strictly, and the one that the daemon gets.

Docker's parser reads more than this reader accepts. What the two could read differently is
refused, so the daemon builds only what the broker has checked, and it names images only by id.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import cast

from .images import ImageRef
from .model import Profile
from .profiles import ProfileRefused, pinned_image
from .refusal import Refusal

RULE = "build"
#: The longest line that the daemon gets; its parser stops at 64 KiB.
MAX_LINE = 65_000
#: An image is written as the 64 hex digits of its id, which the daemon does not pull.
_ID_LENGTH = 64
#: The daemon's builds are Linux containers.
_OS = "linux"
#: What a shell form becomes; step 07 refuses a base image with a `Shell` of its own.
_SHELL = ("/bin/sh", "-c")
_PLATFORM_ARGS = (
    "BUILDARCH",
    "BUILDOS",
    "BUILDPLATFORM",
    "TARGETARCH",
    "TARGETOS",
    "TARGETPLATFORM",
)
_REFUSED = {
    "ADD": "ADD is not allowed: the daemon would fetch a URL itself; use COPY",
    "ONBUILD": "ONBUILD is not allowed",
    "SHELL": "SHELL is not allowed: RUN, CMD and ENTRYPOINT use /bin/sh",
    "MAINTAINER": "MAINTAINER is not allowed; use LABEL",
}
#: The instructions whose text the daemon gets as written, once their flags are checked.
_KEPT = ("ENV", "USER", "WORKDIR", "EXPOSE", "VOLUME", "STOPSIGNAL")

#: Control characters; a tab is a space, and a line ends with `\n` (`\r\n` is made `\n` first).
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
#: Whitespace other than space and tab: Docker splits words at some of it.
_OTHER_SPACE = re.compile(r"[^\S \t]")
_BLANKS = re.compile(r"[ \t]+")
_CONTINUATION = re.compile(r"\\[ \t]*\Z")
_KEYWORD = re.compile(r"[A-Za-z]+")
_DIRECTIVE = re.compile(r"#[ \t]*([A-Za-z][A-Za-z0-9]*)[ \t]*=[ \t]*(.+?)[ \t]*")
_DIRECTIVES = frozenset({"syntax", "escape", "check"})
_SYNTAX = re.compile(r"docker/dockerfile:1(?:\.[0-9]+)?")
_STAGE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]*")
_HEX_ID = re.compile(r"[0-9a-f]{64}")
_NUMBER = re.compile(r"[0-9]+")
_DAEMON_ID = re.compile(r"sha256:([0-9a-f]{64})")
#: A `--from` value without the quotes and `\` that Docker's flag reader would act on.
_REFERENCE = re.compile(r"[^ \t\"'\\]+")
_CHOWN = re.compile(r"[A-Za-z0-9_.:${}-]+")
_HEALTH_VALUE = re.compile(r"[A-Za-z0-9.]+")
_COPY_FLAGS = {"from": _REFERENCE, "chown": _CHOWN}
_HEALTH_FLAGS = {
    name: _HEALTH_VALUE
    for name in ("interval", "timeout", "start-period", "start-interval", "retries")
}
_KEY_CHARS = r"[A-Za-z0-9._/-]+"
_LABEL_KEY = re.compile(_KEY_CHARS)
# Docker reads `\` and the next character as one inside double quotes, and `\` as itself inside
# single quotes. Each form here ends where Docker's word ends, so no value can hide a second key.
_VALUE = r"""(?:"(?:[^"\\]|\\.)*"|'[^'\\]*'|[^ \t"'\\]*)"""
_LABEL_PAIR = re.compile(rf'(?:({_KEY_CHARS})|"({_KEY_CHARS})")={_VALUE}(?:[ \t]+|\Z)')
_ARG_PAIR = re.compile(rf"([A-Za-z0-9_]+)(?:={_VALUE})?(?:[ \t]+|\Z)")
_LABEL_FORM = (
    "key=value pairs; a key of letters, digits, . _ - and /, plain or in double quotes; "
    "a value plain without quotes and \\, in double quotes, or in single quotes without \\"
)
_ARG_FORM = (
    "name or name=value pairs; a name of letters, digits and _; "
    "a value plain without quotes and \\, in double quotes, or in single quotes without \\"
)
_MARK_UNSAFE = re.compile(r"[\"'$\\\x00-\x1f\x7f-\x9f]")

#: One line of the new text: text, and a gap for the id of each image.
Line = tuple[str | ImageRef, ...]


@dataclass(frozen=True)
class Dockerfile:
    """The Dockerfile for the daemon, with a gap for each image's id, and the build arguments."""

    #: The profile's images that `FROM` names in the stages up to the target, each once.
    bases: tuple[ImageRef, ...]
    #: The profile's images that `COPY --from` names in those stages, each once.
    copies: tuple[ImageRef, ...]
    #: The build arguments to send: the client's, and those of the platform that an `ARG` declares.
    buildargs: Mapping[str, str]
    #: The new text, one instruction or mark line each, with a gap for each image's id.
    lines: tuple[Line, ...]

    def text(self, ids: Mapping[ImageRef, str]) -> bytes:
        """The new Dockerfile, with each image written as the 64 hex digits of its id on the daemon
        (`sha256:<64 hex>` in `ids`). Raises ValueError for an image without such an id."""
        return "".join(
            "".join(part if isinstance(part, str) else _image_id(ids, part) for part in line) + "\n"
            for line in self.lines
        ).encode()


def read_dockerfile(
    data: bytes,
    profile: Profile,
    marks: Mapping[str, str],
    target: str | None,
    buildargs: Mapping[str, str | None],
    arch: str,
) -> Dockerfile:
    """Read the client's Dockerfile for a build of `target` (None: the last stage) and write the
    daemon's. `marks` are the labels after each `FROM`; `arch` is the daemon's architecture.

    Raises Refusal: 400 for text it cannot read, 403 for what is not allowed. Raises ValueError for
    marks that cannot be written into a Dockerfile.
    """
    mark = _mark_line(marks)
    instructions = _instructions(data)
    wanted = None
    if target is not None:
        if not _STAGE.fullmatch(target):
            raise Refusal(400, RULE, f"modgudr: the Dockerfile has no stage named {target!r}")
        wanted = target.lower()
    names = [_stage_name(ins) for ins in instructions if ins.keyword == "FROM"]
    reader = _Reader(profile, names, wanted, mark)
    for ins in instructions:
        reader.read(ins)
    if not names:
        raise Refusal(400, RULE, "modgudr: the Dockerfile has no FROM")
    if wanted is not None and wanted not in names:
        raise Refusal(400, RULE, f"modgudr: the Dockerfile has no stage named {target!r}")
    return Dockerfile(
        bases=tuple(dict.fromkeys(reader.bases)),
        copies=tuple(dict.fromkeys(reader.copies)),
        buildargs=_buildargs(buildargs, reader.declared, reader.declared_kept, arch),
        lines=tuple(reader.lines),
    )


@dataclass(frozen=True)
class _Instruction:
    #: The line where the instruction starts.
    line: int
    #: The instruction's word as written.
    word: str
    #: The word in upper case, or empty when it is not ASCII letters.
    keyword: str
    #: The text after the word, continuations joined, without spaces at either end.
    rest: str


def _unreadable(line: int, message: str) -> Refusal:
    return Refusal(400, RULE, f"modgudr: Dockerfile line {line}: {message}")


def _refused(line: int, message: str) -> Refusal:
    return Refusal(403, RULE, f"modgudr: Dockerfile line {line}: {message}")


def _instructions(data: bytes) -> list[_Instruction]:
    """The instructions, with their continuations joined as Docker joins them. Comments and empty
    lines are dropped. Raises Refusal."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _unreadable(data[: exc.start].count(b"\n") + 1, "the text is not UTF-8") from exc
    lines = text.replace("\r\n", "\n").split("\n")
    for number, line in enumerate(lines, 1):
        if found := _CONTROL.search(line):
            raise _unreadable(number, f"the control character U+{ord(found[0]):04X} is not allowed")
    instructions: list[_Instruction] = []
    before_first = True
    index = 0
    while index < len(lines):
        start = index + 1
        line = lines[index].lstrip(" \t")
        index += 1
        if not line:
            continue
        if line.startswith("#"):
            if before_first:
                _directive(start, line)
            continue
        before_first = False
        joined, more = _continued(line)
        while more:
            if index == len(lines):
                raise _unreadable(start, "the instruction ends with \\ and no line follows")
            following = lines[index]
            index += 1
            bare = following.lstrip(" \t")
            # Docker skips comment lines and empty lines inside a continuation.
            if bare and not bare.startswith("#"):
                piece, more = _continued(following)
                joined += piece
        instructions.append(_instruction(start, joined))
    return instructions


def _continued(line: str) -> tuple[str, bool]:
    """The line without a closing `\\` and the spaces and tabs after it; whether it had one."""
    found = _CONTINUATION.search(line)
    return (line, False) if found is None else (line[: found.start()], True)


def _directive(line: int, text: str) -> None:
    """Check a comment before the first instruction. Raises Refusal for a parser directive other
    than `syntax=docker/dockerfile:1`, which the classic builder does not need."""
    found = _DIRECTIVE.fullmatch(text)
    if found is None or found[1].lower() not in _DIRECTIVES:
        return
    if found[1].lower() == "syntax" and _SYNTAX.fullmatch(found[2]):
        return
    raise _refused(
        line,
        f"the parser directive {found[1]}={found[2]} is not allowed; "
        "only syntax=docker/dockerfile:1 is",
    )


def _instruction(line: int, text: str) -> _Instruction:
    # A line of only `\` starts an instruction, and the next line keeps its leading spaces.
    text = text.strip(" \t")
    if found := _OTHER_SPACE.search(text):
        raise _refused(
            line,
            f"the space U+{ord(found[0]):04X} is not allowed; only spaces and tabs separate words",
        )
    word, rest = _first_word(text)
    return _Instruction(line, word, word.upper() if _KEYWORD.fullmatch(word) else "", rest)


def _first_word(text: str) -> tuple[str, str]:
    parts = _BLANKS.split(text, maxsplit=1)
    return parts[0], parts[1] if len(parts) > 1 else ""


def _stage_name(ins: _Instruction) -> str | None:
    """The stage name that a `FROM` gives, at a first look that refuses nothing."""
    words = _BLANKS.split(ins.rest)
    if len(words) == 3 and words[1].lower() == "as" and _STAGE.fullmatch(words[2]):
        return words[2].lower()
    return None


def _flags(ins: _Instruction, allowed: Mapping[str, re.Pattern[str]]) -> tuple[dict[str, str], str]:
    """The flags before the arguments, which `allowed` names with the form of their value, and the
    text after them. Raises Refusal."""
    flags: dict[str, str] = {}
    rest = ins.rest
    while rest.startswith("--"):
        word, rest = _first_word(rest)
        name, equals, value = word[2:].partition("=")
        if name not in allowed:
            raise _refused(ins.line, f"{ins.keyword} --{name} is not allowed")
        if name in flags:
            raise _unreadable(ins.line, f"{ins.keyword} --{name} is given twice")
        if not equals or not allowed[name].fullmatch(value):
            raise _refused(ins.line, f"{ins.keyword} {word}: the value is not allowed")
        flags[name] = value
    return flags, rest


def _pairs(ins: _Instruction, pattern: re.Pattern[str], form: str) -> list[re.Match[str]]:
    found: list[re.Match[str]] = []
    position = 0
    while position < len(ins.rest):
        pair = pattern.match(ins.rest, position)
        if pair is None:
            text = ins.rest[position : position + 60]
            raise _refused(ins.line, f"{ins.keyword} at {text!r}: write {form}")
        found.append(pair)
        position = pair.end()
    return found


def _no_constant(name: str) -> object:
    raise ValueError(f"{name} is not JSON")


def _json_words(ins: _Instruction, text: str) -> list[str] | None:
    """The words of a JSON form, as Docker decides it; None for a shell form. Raises Refusal for
    an array that holds more than strings."""
    if not text.startswith("["):
        return None
    try:
        # Go's JSON, which the daemon uses, has no NaN or Infinity.
        value: object = json.loads(text, parse_constant=_no_constant)
    except RecursionError as exc:
        raise _unreadable(ins.line, f"{ins.keyword}: the JSON array is nested too deeply") from exc
    except ValueError:
        return None
    if not isinstance(value, list):
        return None
    words: list[str] = []
    for word in cast(list[object], value):
        if not isinstance(word, str):
            raise _unreadable(ins.line, f"{ins.keyword}: a JSON array may hold only strings")
        words.append(word)
    return words


def _json(words: Sequence[str]) -> str:
    return json.dumps(list(words), ensure_ascii=True, separators=(",", ":"))


class _Reader:
    """Reads the instructions in order and writes the lines of the stages up to the target."""

    def __init__(
        self, profile: Profile, names: list[str | None], target: str | None, mark: str
    ) -> None:
        self._profile = profile
        self._listed = {image.familiar for image in profile.images}
        #: Every stage's name, from a first look at each `FROM`, for the stages that come later.
        self._names = names
        self._target = target
        self._mark = mark
        #: The index of the current stage; -1 before the first `FROM`.
        self._stage = -1
        self._current: str | None = None
        self._used: set[str] = set()
        self._past_target = False
        self.bases: list[ImageRef] = []
        self.copies: list[ImageRef] = []
        #: The names that an `ARG` declares anywhere, and in the text that the daemon gets.
        self.declared: set[str] = set()
        self.declared_kept: set[str] = set()
        self.lines: list[Line] = []
        self._handlers: dict[str, Callable[[_Instruction, bool], Line]] = {
            "FROM": self._from,
            "ARG": self._arg,
            "LABEL": self._label,
            "COPY": self._copy,
            "RUN": self._run,
            "CMD": self._command,
            "ENTRYPOINT": self._command,
            "HEALTHCHECK": self._healthcheck,
            **dict.fromkeys(_KEPT, self._kept),
        }

    def read(self, ins: _Instruction) -> None:
        """Check one instruction, and write its line when its stage is built. Raises Refusal."""
        if ins.keyword in _REFUSED:
            raise _refused(ins.line, _REFUSED[ins.keyword])
        handler = self._handlers.get(ins.keyword)
        if handler is None:
            raise _unreadable(ins.line, f"unknown instruction {ins.word!r}")
        if not ins.rest:
            raise _unreadable(ins.line, f"{ins.keyword} needs arguments")
        if ins.keyword == "FROM":
            # The daemon builds no stage after the target, so they get no line.
            if self._target is not None and self._current == self._target:
                self._past_target = True
            self._stage += 1
        elif self._stage < 0 and ins.keyword != "ARG":
            raise _unreadable(ins.line, f"{ins.keyword} comes before the first FROM")
        keep = not self._past_target
        line = handler(ins, keep)
        if keep:
            self._write(ins, line)
            if ins.keyword == "FROM":
                self._write(ins, (self._mark,))

    def _write(self, ins: _Instruction, line: Line) -> None:
        size = sum(
            _ID_LENGTH if isinstance(part, ImageRef) else len(part.encode()) for part in line
        )
        if size > MAX_LINE:
            raise _refused(
                ins.line,
                f"{ins.keyword} becomes a line of {size} bytes; the limit is {MAX_LINE}",
            )
        self.lines.append(line)

    def _source(self, ins: _Instruction, ref: str, what: str) -> str | ImageRef:
        """The earlier stage, by its name, or the profile's image that `ref` names."""
        if "$" in ref:
            raise _refused(ins.line, f"{what} {ref}: a variable is not allowed here")
        if ref.isascii():
            lowered = ref.lower()
            if lowered in self._names[: self._stage]:
                return lowered
            if lowered in self._names:
                raise _refused(ins.line, f"{what} {ref}: the stage does not come before this one")
            if lowered == "scratch":
                raise _refused(ins.line, f"{what} scratch is not allowed")
        if _NUMBER.fullmatch(ref):
            raise _refused(ins.line, f"{what} {ref}: name the stage, not its number")
        try:
            return pinned_image(self._profile, ref)
        except (ProfileRefused, ValueError) as exc:
            raise _refused(
                ins.line,
                f"{what} {ref} is neither an earlier stage nor an image of the profile: {exc}",
            ) from exc

    def _new_stage(self, ins: _Instruction, name: str) -> str:
        if not _STAGE.fullmatch(name):
            raise _unreadable(
                ins.line,
                f"invalid stage name {name!r}: letters, digits, _, . and -, with a letter first",
            )
        lowered = name.lower()
        if lowered in self._used:
            raise _refused(ins.line, f"the stage name {name} is used twice")
        if lowered == "scratch" or _HEX_ID.fullmatch(lowered) or lowered in self._listed:
            raise _refused(
                ins.line,
                f"the stage name {name} is not allowed: it could be read as an image",
            )
        self._used.add(lowered)
        return lowered

    def _from(self, ins: _Instruction, keep: bool) -> Line:
        _, rest = _flags(ins, {})
        words = _BLANKS.split(rest)
        if len(words) == 3 and words[1].lower() == "as":
            base, name = words[0], words[2]
        elif len(words) == 1:
            base, name = words[0], None
        else:
            raise _unreadable(
                ins.line, "FROM takes an image or an earlier stage, and AS and a name"
            )
        source = self._source(ins, base, "FROM")
        self._current = None if name is None else self._new_stage(ins, name)
        if isinstance(source, ImageRef) and keep:
            self.bases.append(source)
        if self._current is None:
            return ("FROM ", source)
        return ("FROM ", source, f" AS {self._current}")

    def _arg(self, ins: _Instruction, keep: bool) -> Line:
        _flags(ins, {})
        for pair in _pairs(ins, _ARG_PAIR, _ARG_FORM):
            self.declared.add(pair[1])
            if keep:
                self.declared_kept.add(pair[1])
        return (f"ARG {ins.rest}",)

    def _label(self, ins: _Instruction, keep: bool) -> Line:
        _flags(ins, {})
        for pair in _pairs(ins, _LABEL_PAIR, _LABEL_FORM):
            key = pair[1] or pair[2]
            if key.lower().startswith("modgudr."):
                raise _refused(ins.line, f"LABEL {key}: the modgudr. labels are the broker's")
        return (f"LABEL {ins.rest}",)

    def _copy(self, ins: _Instruction, keep: bool) -> Line:
        if "<<" in ins.rest:
            raise _refused(ins.line, "COPY with << (a heredoc) is not allowed")
        flags, rest = _flags(ins, _COPY_FLAGS)
        words = _json_words(ins, rest)
        if words is None:
            # Docker splits a shell form at spaces and tabs only, also inside quotes and after `\`.
            words = _BLANKS.split(rest)
        if len(words) < 2:
            raise _unreadable(ins.line, "COPY takes one or more sources and a destination")
        line: list[str | ImageRef] = ["COPY "]
        if "from" in flags:
            source = self._source(ins, flags["from"], "COPY --from")
            if isinstance(source, ImageRef) and keep:
                self.copies.append(source)
            line += ["--from=", source, " "]
        if "chown" in flags:
            line.append(f"--chown={flags['chown']} ")
        line.append(_json(words))
        return tuple(line)

    def _run(self, ins: _Instruction, keep: bool) -> Line:
        _, rest = _flags(ins, {})
        words = _json_words(ins, rest)
        if words is None:
            if "<<" in rest:
                raise _refused(ins.line, "RUN with << (a heredoc or a shift) is not allowed")
            words = [*_SHELL, rest]
        if not words:
            raise _unreadable(ins.line, "RUN [] runs nothing")
        return ("RUN ", _json(words))

    def _command(self, ins: _Instruction, keep: bool) -> Line:
        _, rest = _flags(ins, {})
        words = _json_words(ins, rest)
        return (f"{ins.keyword} ", _json([*_SHELL, rest] if words is None else words))

    def _healthcheck(self, ins: _Instruction, keep: bool) -> Line:
        flags, rest = _flags(ins, _HEALTH_FLAGS)
        kind, command = _first_word(rest)
        kind = kind.upper() if kind.isascii() else ""
        if kind == "CMD" and command:
            _json_words(ins, command)
        elif kind != "NONE" or flags or command:
            raise _unreadable(ins.line, "HEALTHCHECK takes NONE alone, or flags, CMD and a command")
        # A shell form stays: as `["/bin/sh","-c",...]` Docker would store another kind of check.
        return (f"HEALTHCHECK {ins.rest}",)

    def _kept(self, ins: _Instruction, keep: bool) -> Line:
        _flags(ins, {})
        return (f"{ins.keyword} {ins.rest}",)


def _buildargs(
    given: Mapping[str, str | None], declared: set[str], kept: set[str], arch: str
) -> dict[str, str]:
    """The client's build arguments and the platform's that the daemon's text declares. Raises
    Refusal for a platform argument from the client and for one that no `ARG` declares."""
    for name in sorted(given):
        if name in _PLATFORM_ARGS:
            raise Refusal(
                403, RULE, f"modgudr: the build argument {name} is the daemon's; leave it out"
            )
        if name not in declared:
            raise Refusal(403, RULE, f"modgudr: no ARG declares the build argument {name}")
    platform = f"{_OS}/{arch}"
    values = {
        "BUILDARCH": arch,
        "BUILDOS": _OS,
        "BUILDPLATFORM": platform,
        "TARGETARCH": arch,
        "TARGETOS": _OS,
        "TARGETPLATFORM": platform,
    }
    # The daemon reads null as "not given", the same as leaving the argument out.
    sent = {name: value for name, value in given.items() if value is not None}
    sent.update((name, values[name]) for name in _PLATFORM_ARGS if name in kept)
    return dict(sorted(sent.items()))


def _mark_line(marks: Mapping[str, str]) -> str:
    """The `LABEL` line after each `FROM`. Raises ValueError for marks that Docker would read in
    another way."""
    if not marks:
        raise ValueError("a build needs its marks")
    for key, value in marks.items():
        if not _LABEL_KEY.fullmatch(key) or _MARK_UNSAFE.search(value):
            raise ValueError(f"the mark {key}={value!r} cannot be written into a Dockerfile")
    return "LABEL " + " ".join(f'{key}="{value}"' for key, value in sorted(marks.items()))


def _image_id(ids: Mapping[ImageRef, str], image: ImageRef) -> str:
    found = ids.get(image)
    match = None if found is None else _DAEMON_ID.fullmatch(found)
    if match is None:
        raise ValueError(f"no image id (sha256:<64 hex>) for {image}")
    return match[1]
