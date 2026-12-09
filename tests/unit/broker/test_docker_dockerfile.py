"""The Dockerfile reader: the client's text, read strictly, and the text that the daemon gets."""

import pytest

from modgudr.broker.docker.dockerfile import MAX_LINE, Dockerfile, read_dockerfile
from modgudr.broker.docker.model import Profile
from modgudr.broker.docker.refusal import Refusal

PROFILE = Profile.model_validate(
    {
        "images": [
            f"alpine:3.22@sha256:{'1' * 64}",
            f"postgres:17@sha256:{'2' * 64}",
            f"debian:12-slim@sha256:{'3' * 64}",
            f"maven:3.9-eclipse-temurin-25@sha256:{'4' * 64}",
            f"eclipse-temurin:25-jdk@sha256:{'5' * 64}",
            f"gcr.io/distroless/java-base-debian12:nonroot@sha256:{'6' * 64}",
        ]
    }
)
ALPINE, POSTGRES, DEBIAN, MAVEN, TEMURIN, DISTROLESS = PROFILE.images
#: The made-up ids of the images on the daemon, without `sha256:`.
HEX = {image: letter * 64 for image, letter in zip(PROFILE.images, "abcdef", strict=True)}
IDS = {image: f"sha256:{hex_id}" for image, hex_id in HEX.items()}
A = HEX[ALPINE]
MARKS = {
    "modgudr.image.state": "building",
    "modgudr.image.broker": "0123456789abcdef0123456789abcdef",
    "modgudr.image.owner": "session-key",
    "modgudr.image.profile": "shop",
}
MARK = (
    'LABEL modgudr.image.broker="0123456789abcdef0123456789abcdef" '
    'modgudr.image.owner="session-key" modgudr.image.profile="shop" '
    'modgudr.image.state="building"'
)
HEAD = "FROM alpine:3.22\n"
#: What `HEAD` becomes.
HEADED = [f"FROM {A}", MARK]


def read(
    text: str | bytes,
    target: str | None = None,
    buildargs: dict[str, str | None] | None = None,
    arch: str = "arm64",
) -> Dockerfile:
    data = text.encode() if isinstance(text, str) else text
    return read_dockerfile(data, PROFILE, MARKS, target, buildargs or {}, arch)


def written(text: str | bytes, target: str | None = None) -> list[str]:
    """The lines of the new text, with the made-up ids."""
    out = read(text, target).text(IDS).decode()
    assert out.endswith("\n")
    return out[:-1].split("\n")


def refusal(
    text: str | bytes, target: str | None = None, buildargs: dict[str, str | None] | None = None
) -> Refusal:
    with pytest.raises(Refusal) as caught:
        read(text, target, buildargs)
    assert caught.value.rule == "build"
    assert str(caught.value).startswith("modgudr: ")
    return caught.value


LOWER_CASE = """\
arg V=1
from alpine:3.22 as base
env A=1
label a=1
copy a /b
run echo a
user nobody
workdir /w
expose 80
volume /v
cmd echo c
entrypoint echo e
stopsignal SIGTERM
healthcheck CMD true
"""
LOWER_CASE_WRITTEN = [
    "ARG V=1",
    f"FROM {A} AS base",
    MARK,
    "ENV A=1",
    "LABEL a=1",
    'COPY ["a","/b"]',
    'RUN ["/bin/sh","-c","echo a"]',
    "USER nobody",
    "WORKDIR /w",
    "EXPOSE 80",
    "VOLUME /v",
    'CMD ["/bin/sh","-c","echo c"]',
    'ENTRYPOINT ["/bin/sh","-c","echo e"]',
    "STOPSIGNAL SIGTERM",
    "HEALTHCHECK CMD true",
]

ACCEPTED_CASES = [
    # Text
    (
        "crlf-line-ends",
        HEAD.replace("\n", "\r\n") + "RUN echo a\r\n",
        'RUN ["/bin/sh","-c","echo a"]',
    ),
    ("no-line-end-at-the-end", HEAD + "RUN echo a", 'RUN ["/bin/sh","-c","echo a"]'),
    ("tab-separates-words", HEAD + "RUN\techo\ta\n", 'RUN ["/bin/sh","-c","echo\\ta"]'),
    ("non-ascii-text-in-json", HEAD + "RUN echo café\n", 'RUN ["/bin/sh","-c","echo caf\\u00e9"]'),
    ("trailing-spaces", HEAD + "ENV a=1 \t \n", "ENV a=1"),
    # Continuation
    (
        "continuation-hides-a-from",
        HEAD + "RUN echo a \\\nFROM evil\n",
        'RUN ["/bin/sh","-c","echo a FROM evil"]',
    ),
    (
        "word-split-over-two-lines",
        HEAD + "RUN echo java.logging,\\\njava.management\n",
        'RUN ["/bin/sh","-c","echo java.logging,java.management"]',
    ),
    (
        "comment-and-empty-lines-inside",
        HEAD + "RUN echo a \\\n  # a comment\n\n \t \nb\n",
        'RUN ["/bin/sh","-c","echo a b"]',
    ),
    (
        "spaces-after-the-backslash",
        HEAD + "RUN echo a \\ \t \n  b\n",
        'RUN ["/bin/sh","-c","echo a   b"]',
    ),
    (
        "only-the-last-backslash-continues",
        HEAD + "RUN echo a\\\\\nb\n",
        'RUN ["/bin/sh","-c","echo a\\\\b"]',
    ),
    ("comment-ending-in-backslash", HEAD + "# not continued \\\nENV a=1\n", "ENV a=1"),
    ("line-of-only-a-backslash", HEAD + "\\\nENV a=1\n", "ENV a=1"),
    # Directives
    ("syntax-directive", "# syntax=docker/dockerfile:1\n" + HEAD + "ENV a=1\n", "ENV a=1"),
    ("syntax-minor-version", "#Syntax = docker/dockerfile:1.7\n" + HEAD + "ENV a=1\n", "ENV a=1"),
    ("directive-after-an-instruction", HEAD + "# escape=`\nENV a=1\n", "ENV a=1"),
    ("comment-like-a-directive", "# escape: none\n# a=b c\n" + HEAD + "ENV a=1\n", "ENV a=1"),
    # Flags
    (
        "copy-chown-variable",
        HEAD + "COPY --chown=${UID}:app a /b\n",
        'COPY --chown=${UID}:app ["a","/b"]',
    ),
    (
        "healthcheck-flags",
        HEAD
        + "HEALTHCHECK --interval=5s --timeout=3s --start-period=1m30s --start-interval=0.5s"
        + " --retries=3 CMD curl -f x\n",
        "HEALTHCHECK --interval=5s --timeout=3s --start-period=1m30s --start-interval=0.5s"
        " --retries=3 CMD curl -f x",
    ),
    (
        "healthcheck-shell-form-stays",
        HEAD + "HEALTHCHECK --interval=5s CMD curl -f x\n",
        "HEALTHCHECK --interval=5s CMD curl -f x",
    ),
    (
        "healthcheck-json-form-stays",
        HEAD + 'HEALTHCHECK CMD ["curl", "-f", "x"]\n',
        'HEALTHCHECK CMD ["curl", "-f", "x"]',
    ),
    ("healthcheck-none", HEAD + "healthcheck none\n", "HEALTHCHECK none"),
    # Heredocs
    (
        "heredoc-text-in-a-json-run",
        HEAD + 'RUN ["sh", "-c", "cat <<EOF"]\n',
        'RUN ["sh","-c","cat <<EOF"]',
    ),
    # Images
    (
        "copy-from-an-image",
        HEAD + "COPY --from=alpine:3.22 /x /y\n",
        f'COPY --from={A} ["/x","/y"]',
    ),
    # Labels
    (
        "label-forms",
        HEAD + r"""LABEL "a"=1 b="two words" c='single' d= e=$X/${Y} f="x\" y" org.x/k=v""",
        r"""LABEL "a"=1 b="two words" c='single' d= e=$X/${Y} f="x\" y" org.x/k=v""",
    ),
    (
        "label-over-three-lines",
        HEAD + 'LABEL a=1 \\\n      version="${VERSION}" \\\n      b=${VERSION}\n',
        'LABEL a=1       version="${VERSION}"       b=${VERSION}',
    ),
    # ARG
    ("arg-forms", HEAD + "ARG a b=1 c=\"x y\" d='z' e=\n", "ARG a b=1 c=\"x y\" d='z' e="),
    # COPY words
    ("copy-shell-form-backslash", HEAD + "COPY a\\ b /c\n", 'COPY ["a\\\\","b","/c"]'),
    ("copy-json-form", HEAD + 'COPY ["a b", "/c"]\n', 'COPY ["a b","/c"]'),
    ("copy-shell-form-quotes", HEAD + 'COPY "a b" /c\n', 'COPY ["\\"a","b\\"","/c"]'),
    ("copy-variables-stay", HEAD + "COPY $SRC ${DEST}\n", 'COPY ["$SRC","${DEST}"]'),
    # Output forms
    ("cmd-not-json", HEAD + "CMD ['a']\n", 'CMD ["/bin/sh","-c","[\'a\']"]'),
    ("run-test-brackets", HEAD + "RUN [ -f /a ] && b\n", 'RUN ["/bin/sh","-c","[ -f /a ] && b"]'),
    ("run-nan-is-no-json", HEAD + "RUN [NaN]\n", 'RUN ["/bin/sh","-c","[NaN]"]'),
    ("cmd-json", HEAD + 'CMD ["a", "b"]\n', 'CMD ["a","b"]'),
    ("entrypoint-shell", HEAD + "ENTRYPOINT exec app\n", 'ENTRYPOINT ["/bin/sh","-c","exec app"]'),
    ("empty-cmd", HEAD + "CMD []\n", "CMD []"),
    ("json-escapes", HEAD + 'RUN ["printf", "a\\tb\\u00e9"]\n', 'RUN ["printf","a\\tb\\u00e9"]'),
]


@pytest.mark.parametrize(
    ("text", "last"), [case[1:] for case in ACCEPTED_CASES], ids=[c[0] for c in ACCEPTED_CASES]
)
def test_an_instruction_is_written(text: str, last: str) -> None:
    assert written(text) == [*HEADED, last]


WHOLE_CASES = [
    ("every-instruction-in-lower-case", LOWER_CASE, LOWER_CASE_WRITTEN),
    ("arg-before-the-first-from", "ARG V=1\n" + HEAD + "ARG V\n", ["ARG V=1", *HEADED, "ARG V"]),
    ("from-by-digest", f"FROM alpine@sha256:{'1' * 64}\n", HEADED),
    ("from-by-full-name", "FROM docker.io/library/alpine:3.22\n", HEADED),
    (
        "from-another-registry",
        "FROM gcr.io/distroless/java-base-debian12:nonroot\n",
        [f"FROM {HEX[DISTROLESS]}", MARK],
    ),
    (
        "from-an-earlier-stage",
        "FROM alpine:3.22 AS build\nFROM build AS next\n",
        [f"FROM {A} AS build", MARK, "FROM build AS next", MARK],
    ),
    (
        "stage-names-ignore-case",
        "from alpine:3.22 as Build\n" + HEAD + "COPY --from=BUILD a /b\n",
        [f"FROM {A} AS build", MARK, *HEADED, 'COPY --from=build ["a","/b"]'],
    ),
    (
        "copy-flags-in-any-order",
        "FROM alpine:3.22 AS build\n" + HEAD + "COPY --chown=1000:1000 --from=build a /b\n",
        [f"FROM {A} AS build", MARK, *HEADED, 'COPY --from=build --chown=1000:1000 ["a","/b"]'],
    ),
    (
        "a-mark-line-after-each-from",
        "FROM alpine:3.22 AS a\nFROM a AS b\nFROM b\n",
        [f"FROM {A} AS a", MARK, "FROM a AS b", MARK, "FROM b", MARK],
    ),
]


@pytest.mark.parametrize(
    ("text", "expected"), [case[1:] for case in WHOLE_CASES], ids=[c[0] for c in WHOLE_CASES]
)
def test_a_file_is_written(text: str, expected: list[str]) -> None:
    assert written(text) == expected


REFUSED_CASES = [
    # Text
    ("not-utf-8", b"FROM alpine:3.22\nRUN echo \xff\n", 400, "not UTF-8", 2),
    ("lone-carriage-return", "FROM alpine:3.22\rRUN echo a\n", 400, "U+000D", 1),
    ("nul", HEAD + "RUN echo \x00\n", 400, "U+0000", 2),
    ("escape-character", HEAD + "RUN echo \x1b[1m\n", 400, "U+001B", 2),
    # Spaces
    ("no-break-space", "FROM\u00a0alpine:3.22\n", 403, "U+00A0", 1),
    ("em-space", HEAD + "RUN echo\u2003a\n", 403, "U+2003", 2),
    ("line-separator", HEAD + "RUN echo\u2028a\n", 403, "U+2028", 2),
    ("unicode-space-in-a-continuation", HEAD + "RUN echo a \\\n\u00a0\nb\n", 403, "U+00A0", 2),
    # Continuation
    ("backslash-at-the-end", HEAD + "RUN echo a \\\n", 400, "no line follows", 2),
    ("backslash-then-only-comments", HEAD + "RUN echo a \\\n# c\n\n", 400, "no line follows", 2),
    # Directives
    (
        "syntax-labs",
        "# syntax=docker/dockerfile:1.7-labs\n" + HEAD,
        403,
        "syntax=docker/dockerfile:1.7-labs",
        1,
    ),
    ("syntax-other", "# syntax=registry.example.com/front:1\n" + HEAD, 403, "parser directive", 1),
    ("escape", "# escape=`\n" + HEAD, 403, "escape=`", 1),
    ("check", "# check=skip=all\n" + HEAD, 403, "check=skip=all", 1),
    ("directive-after-a-comment", "# the shop\n#ESCAPE = `\n" + HEAD, 403, "ESCAPE=`", 2),
    # Instructions
    ("add", HEAD + "ADD https://example.com/x /x\n", 403, "ADD is not allowed", 2),
    ("add-in-lower-case", HEAD + "add a /b\n", 403, "ADD is not allowed", 2),
    ("onbuild", HEAD + "ONBUILD RUN echo a\n", 403, "ONBUILD is not allowed", 2),
    ("shell", HEAD + 'SHELL ["/bin/bash", "-c"]\n', 403, "SHELL is not allowed", 2),
    ("maintainer", HEAD + "MAINTAINER someone\n", 403, "MAINTAINER is not allowed", 2),
    ("unknown-instruction", HEAD + "FETCH x\n", 400, "unknown instruction 'FETCH'", 2),
    ("non-ascii-instruction", HEAD + "WOR\u212aDIR /x\n", 400, "unknown instruction", 2),
    ("instruction-before-from", "RUN echo a\n" + HEAD, 400, "before the first FROM", 1),
    ("no-arguments", HEAD + "WORKDIR\n", 400, "WORKDIR needs arguments", 2),
    # Flags
    ("copy-chmod", HEAD + "COPY --chmod=644 a /b\n", 403, "COPY --chmod is not allowed", 2),
    ("copy-link", HEAD + "COPY --link a /b\n", 403, "COPY --link is not allowed", 2),
    (
        "copy-from-twice",
        "FROM alpine:3.22 AS a\n" + HEAD + "COPY --from=a --from=a x /y\n",
        400,
        "twice",
        3,
    ),
    (
        "flag-without-value",
        "FROM alpine:3.22 AS a\n" + HEAD + "COPY --from a x /y\n",
        403,
        "--from",
        3,
    ),
    ("chown-in-quotes", HEAD + 'COPY --chown="a b" x /y\n', 403, "--chown", 2),
    ("run-mount", HEAD + "RUN --mount=type=cache,target=/x echo a\n", 403, "RUN --mount", 2),
    ("run-network", HEAD + "RUN --network=host echo a\n", 403, "RUN --network", 2),
    ("run-double-dash", HEAD + "RUN -- echo a\n", 403, "RUN -- is not allowed", 2),
    ("from-platform", "FROM --platform=linux/amd64 alpine:3.22\n", 403, "FROM --platform", 1),
    ("env-flag", HEAD + "ENV --unset=a b=1\n", 403, "ENV --unset", 2),
    ("label-flag", HEAD + "LABEL --x=1 a=b\n", 403, "LABEL --x", 2),
    ("healthcheck-variable", HEAD + "HEALTHCHECK --interval=$I CMD x\n", 403, "--interval", 2),
    ("healthcheck-twice", HEAD + "HEALTHCHECK --retries=1 --retries=2 CMD x\n", 400, "twice", 2),
    ("healthcheck-copy-flag", HEAD + "HEALTHCHECK --from=a CMD x\n", 403, "HEALTHCHECK --from", 2),
    ("healthcheck-none-and-flags", HEAD + "HEALTHCHECK --interval=5s NONE\n", 400, "NONE", 2),
    ("healthcheck-without-cmd", HEAD + "HEALTHCHECK curl -f x\n", 400, "HEALTHCHECK takes", 2),
    # Heredocs
    ("run-heredoc", HEAD + "RUN <<EOF\necho a\nEOF\n", 403, "<<", 2),
    ("run-shift", HEAD + "RUN echo $((1<<2))\n", 403, "<<", 2),
    ("copy-heredoc", HEAD + "COPY <<EOF /x\nhello\nEOF\n", 403, "<<", 2),
    ("copy-heredoc-in-json", HEAD + 'COPY ["<<EOF", "/x"]\n', 403, "<<", 2),
    # Images
    ("from-an-unlisted-image", "FROM evil\n", 403, "FROM evil is neither", 1),
    ("from-another-tag", "FROM alpine:3.21\n", 403, "FROM alpine:3.21 is neither", 1),
    ("from-without-a-tag", "FROM alpine\n", 403, "FROM alpine is neither", 1),
    ("from-a-variable", "ARG B=alpine:3.22\nFROM $B\n", 403, "variable", 2),
    ("from-scratch", "FROM scratch\n", 403, "scratch", 1),
    ("from-a-stage-number", HEAD + "FROM 0\n", 403, "number", 2),
    ("from-a-later-stage", "FROM later\nFROM alpine:3.22 AS later\n", 403, "does not come", 1),
    ("from-its-own-stage", "FROM self AS self\n", 403, "does not come before", 1),
    ("from-an-image-id", f"FROM {'ab' * 32}\n", 403, "an image id is not a name", 1),
    ("copy-from-an-image-id", f"{HEAD}COPY --from={'ab' * 32} a /b\n", 403, "image id", 2),
    ("from-a-sha256-id", f"FROM sha256:{'1' * 64}\n", 403, "neither", 1),
    ("copy-from-a-stage-number", HEAD + "COPY --from=0 a /b\n", 403, "number", 2),
    (
        "copy-from-a-later-stage",
        HEAD + "COPY --from=later a /b\nFROM alpine:3.22 AS later\n",
        403,
        "does not come before",
        2,
    ),
    (
        "copy-from-its-own-stage",
        "FROM alpine:3.22 AS here\nCOPY --from=here a /b\n",
        403,
        "does",
        2,
    ),
    ("copy-from-another-image", HEAD + "COPY --from=docker.io/other/image:1 a /b\n", 403, "nei", 2),
    ("copy-from-a-variable", HEAD + "COPY --from=$X a /b\n", 403, "variable", 2),
    ("copy-from-scratch", HEAD + "COPY --from=scratch a /b\n", 403, "scratch", 2),
    # Stage names
    ("stage-name-digit-first", "FROM alpine:3.22 AS 1st\n", 400, "invalid stage name", 1),
    ("stage-name-symbol", "FROM alpine:3.22 AS a$b\n", 400, "invalid stage name", 1),
    ("stage-name-image-id", f"FROM alpine:3.22 AS {'ab' * 32}\n", 403, "read as an image", 1),
    ("stage-name-image-id-digits", f"FROM alpine:3.22 AS {'1' * 64}\n", 400, "invalid stage", 1),
    ("stage-name-scratch", "FROM alpine:3.22 AS scratch\n", 403, "read as an image", 1),
    ("stage-name-listed-image", "FROM alpine:3.22 AS postgres\n", 403, "read as an image", 1),
    ("stage-name-listed-image-case", "FROM alpine:3.22 AS Postgres\n", 403, "read as an image", 1),
    ("stage-name-twice", "FROM alpine:3.22 AS one\nFROM alpine:3.22 AS ONE\n", 403, "twice", 2),
    ("from-two-words", "FROM alpine:3.22 base\n", 400, "FROM takes", 1),
    ("from-look-alike-as", "FROM alpine:3.22 a\u017f base\n", 400, "FROM takes", 1),
    # Labels
    ("label-key-from-an-arg", HEAD + "ARG k=modgudr.x\nLABEL $k=1\n", 403, "key=value", 3),
    ("label-mark-in-quotes", HEAD + 'LABEL "modgudr.image.state"=done\n', 403, "modgudr.image", 2),
    ("label-mark-in-capitals", HEAD + "LABEL MODGUDR.x=1\n", 403, "MODGUDR.x", 2),
    ("label-quotes-inside-the-key", HEAD + 'LABEL mod"gudr".x=1\n', 403, "key=value", 2),
    ("label-old-form", HEAD + "LABEL a b\n", 403, "key=value", 2),
    ("label-old-form-mark", HEAD + "LABEL modgudr.image.state done\n", 403, "key=value", 2),
    ("label-text-after-quotes", HEAD + 'LABEL a="x"b=1\n', 403, "key=value", 2),
    ("label-backslash-in-single-quotes", HEAD + "LABEL a='x\\' modgudr.y=1'\n", 403, "key=", 2),
    ("label-escaped-backslash", HEAD + 'LABEL a="x\\\\" modgudr.y=1\n', 403, "modgudr.y", 2),
    ("label-unterminated-quote", HEAD + 'LABEL a="x\n', 403, "key=value", 2),
    ("label-key-character", HEAD + "LABEL a:b=1\n", 403, "key=value", 2),
    ("label-backslash-in-a-plain-value", HEAD + "LABEL a=x\\ y\n", 403, "key=value", 2),
    ("label-mark-on-a-later-line", HEAD + "LABEL a=1 \\\n  modgudr.image.name=x\n", 403, "mod", 2),
    # ARG
    ("arg-name-with-a-dash", HEAD + "ARG a-b=1\n", 403, "name=value", 2),
    ("arg-name-in-quotes", HEAD + 'ARG "a"=1\n', 403, "name=value", 2),
    ("arg-backslash-in-single-quotes", HEAD + "ARG a='x\\'\n", 403, "name=value", 2),
    # COPY and the JSON form
    ("copy-one-word", HEAD + "COPY a\n", 400, "COPY takes", 2),
    ("copy-json-one-word", HEAD + 'COPY ["a"]\n', 400, "COPY takes", 2),
    ("json-array-of-a-number", HEAD + 'CMD ["a", 1]\n', 400, "only strings", 2),
    ("healthcheck-json-of-a-number", HEAD + 'HEALTHCHECK CMD ["a", 1]\n', 400, "only strings", 2),
    ("run-empty-json", HEAD + "RUN []\n", 400, "runs nothing", 2),
    ("json-nested-too-deeply", HEAD + "CMD " + "[" * 100_000 + "\n", 400, "nested", 2),
    # The size of a line
    (
        "run-over-the-limit",
        HEAD + "RUN echo " + "x" * 70_000 + "\n",
        403,
        f"limit is {MAX_LINE}",
        2,
    ),
    (
        "joined-label-over-the-limit",
        HEAD + "LABEL a=" + "x" * 40_000 + " \\\n  b=" + "y" * 30_000 + "\n",
        403,
        "LABEL becomes a line of",
        2,
    ),
    # The line where the instruction starts
    ("instruction-over-lines", HEAD + "\nRUN echo a \\\n  b \\\n  <<EOF\n", 403, "<<", 3),
]


@pytest.mark.parametrize(
    ("text", "status", "message", "line"),
    [case[1:] for case in REFUSED_CASES],
    ids=[c[0] for c in REFUSED_CASES],
)
def test_a_rule_refuses(text: str | bytes, status: int, message: str, line: int) -> None:
    refused = refusal(text)
    assert refused.status == status
    assert str(refused).startswith(f"modgudr: Dockerfile line {line}: ")
    assert message in str(refused)


@pytest.mark.parametrize(
    ("text", "message"),
    [("", "no FROM"), ("# only a comment\n", "no FROM"), ("ARG A=1\n", "no FROM")],
    ids=["empty", "only-a-comment", "only-an-arg"],
)
def test_a_file_without_a_stage_is_refused(text: str, message: str) -> None:
    refused = refusal(text)
    assert refused.status == 400
    assert message in str(refused)


SEVEN_STAGES = """\
# syntax=docker/dockerfile:1.7
# The shop's build. Targets: server and intermediate.
ARG JAVA_VERSION=25

FROM debian:12-slim AS apt
RUN apt-get update \\
 && apt-get install -y --no-install-recommends ca-certificates curl \\
 && rm -rf /var/lib/apt/lists/*

FROM apt AS curl
ARG TARGETARCH
RUN curl -fsSL -o /tmp/tool.tgz "https://tools.example.com/tool-${TARGETARCH}.tgz" \\
 && mkdir /opt/tool \\
 && tar -xzf /tmp/tool.tgz -C /opt/tool

FROM maven:3.9-eclipse-temurin-25 AS build
WORKDIR /build
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q package -DskipTests

FROM build AS test
RUN mvn -B -q verify

FROM eclipse-temurin:25-jdk AS jlink
RUN jlink --add-modules java.base,java.logging,\\
java.management,java.naming \\
    --strip-debug --no-header-files --no-man-pages \\
    --output /opt/jre

FROM build AS intermediate
COPY --from=curl /opt/tool /opt/tool
CMD ["java", "-jar", "/build/target/shop.jar"]

FROM gcr.io/distroless/java-base-debian12:nonroot AS server
LABEL org.opencontainers.image.title="shop server" \\
      org.opencontainers.image.version=${JAVA_VERSION}
COPY --from=jlink /opt/jre /opt/jre
COPY --from=build --chown=nonroot:nonroot /build/target/shop.jar /app/shop.jar
ENV JAVA_HOME=/opt/jre PATH="/opt/jre/bin:${PATH}"
EXPOSE 8080
USER nonroot
HEALTHCHECK --interval=30s --timeout=3s CMD ["/opt/jre/bin/java", "-version"]
ENTRYPOINT ["/opt/jre/bin/java", "-jar", "/app/shop.jar"]
"""
SEVEN_STAGES_UP_TO_INTERMEDIATE = [
    "ARG JAVA_VERSION=25",
    f"FROM {'c' * 64} AS apt",
    MARK,
    'RUN ["/bin/sh","-c","apt-get update  && apt-get install -y --no-install-recommends'
    ' ca-certificates curl  && rm -rf /var/lib/apt/lists/*"]',
    "FROM apt AS curl",
    MARK,
    "ARG TARGETARCH",
    'RUN ["/bin/sh","-c","curl -fsSL -o /tmp/tool.tgz'
    ' \\"https://tools.example.com/tool-${TARGETARCH}.tgz\\"  && mkdir /opt/tool'
    '  && tar -xzf /tmp/tool.tgz -C /opt/tool"]',
    f"FROM {'d' * 64} AS build",
    MARK,
    "WORKDIR /build",
    'COPY ["pom.xml","."]',
    'RUN ["/bin/sh","-c","mvn -B -q dependency:go-offline"]',
    'COPY ["src","./src"]',
    'RUN ["/bin/sh","-c","mvn -B -q package -DskipTests"]',
    "FROM build AS test",
    MARK,
    'RUN ["/bin/sh","-c","mvn -B -q verify"]',
    f"FROM {'e' * 64} AS jlink",
    MARK,
    'RUN ["/bin/sh","-c","jlink --add-modules java.base,java.logging,java.management,java.naming'
    '     --strip-debug --no-header-files --no-man-pages     --output /opt/jre"]',
    "FROM build AS intermediate",
    MARK,
    'COPY --from=curl ["/opt/tool","/opt/tool"]',
    'CMD ["java","-jar","/build/target/shop.jar"]',
]
SEVEN_STAGES_WRITTEN = [
    *SEVEN_STAGES_UP_TO_INTERMEDIATE,
    f"FROM {'f' * 64} AS server",
    MARK,
    'LABEL org.opencontainers.image.title="shop server"'
    "       org.opencontainers.image.version=${JAVA_VERSION}",
    'COPY --from=jlink ["/opt/jre","/opt/jre"]',
    'COPY --from=build --chown=nonroot:nonroot ["/build/target/shop.jar","/app/shop.jar"]',
    'ENV JAVA_HOME=/opt/jre PATH="/opt/jre/bin:${PATH}"',
    "EXPOSE 8080",
    "USER nonroot",
    'HEALTHCHECK --interval=30s --timeout=3s CMD ["/opt/jre/bin/java", "-version"]',
    'ENTRYPOINT ["/opt/jre/bin/java","-jar","/app/shop.jar"]',
]


def test_a_whole_file_with_seven_stages() -> None:
    dockerfile = read(SEVEN_STAGES)
    text = dockerfile.text(IDS).decode()
    assert text == "".join(f"{line}\n" for line in SEVEN_STAGES_WRITTEN)
    assert dockerfile.bases == (DEBIAN, MAVEN, TEMURIN, DISTROLESS)
    assert dockerfile.copies == ()
    assert dockerfile.buildargs == {"TARGETARCH": "arm64"}
    assert not any(line.rstrip(" \t").endswith("\\") for line in text.split("\n"))


def test_the_target_ends_the_text() -> None:
    dockerfile = read(SEVEN_STAGES, target="intermediate")
    assert written(SEVEN_STAGES, target="intermediate") == SEVEN_STAGES_UP_TO_INTERMEDIATE
    assert dockerfile.bases == (DEBIAN, MAVEN, TEMURIN)


THREE_STAGES = """\
FROM alpine:3.22 AS build
RUN make
FROM debian:12-slim AS server
COPY --from=build /out /out
COPY --from=postgres:17 /usr/bin/psql /usr/bin/psql
ARG TARGETOS
FROM eclipse-temurin:25-jdk AS relay
ARG TARGETARCH RELAY_ONLY
COPY --from=gcr.io/distroless/java-base-debian12:nonroot /x /x
"""


def test_a_target_in_the_middle() -> None:
    dockerfile = read(THREE_STAGES, target="server", buildargs={"RELAY_ONLY": "1"})
    assert dockerfile.text(IDS).decode().split("\n")[:-1] == [
        f"FROM {A} AS build",
        MARK,
        'RUN ["/bin/sh","-c","make"]',
        f"FROM {HEX[DEBIAN]} AS server",
        MARK,
        'COPY --from=build ["/out","/out"]',
        f'COPY --from={HEX[POSTGRES]} ["/usr/bin/psql","/usr/bin/psql"]',
        "ARG TARGETOS",
    ]
    assert dockerfile.bases == (ALPINE, DEBIAN)
    assert dockerfile.copies == (POSTGRES,)
    # An argument that only a later stage declares is the client's to give; the platform's are not.
    assert dockerfile.buildargs == {"RELAY_ONLY": "1", "TARGETOS": "linux"}
    # Only the text of the stages up to the target needs ids.
    dockerfile.text({image: IDS[image] for image in (ALPINE, DEBIAN, POSTGRES)})


def test_the_target_ignores_case() -> None:
    assert written(THREE_STAGES, target="SERVER") == written(THREE_STAGES, target="server")


@pytest.mark.parametrize(
    "later",
    [
        "ADD https://example.com/x /x",
        "FROM evil AS other",
        "COPY --from=docker.io/other/image:1 a /b",
        "LABEL modgudr.image.state=done",
        "RUN --network=host echo a",
    ],
)
def test_the_stages_after_the_target_are_checked(later: str) -> None:
    refused = refusal(THREE_STAGES + later + "\n", target="server")
    assert refused.status == 403
    assert str(refused).startswith("modgudr: Dockerfile line 10: ")


@pytest.mark.parametrize("target", ["missing", "1", "", "server\n"])
def test_a_target_that_is_no_stage(target: str) -> None:
    refused = refusal(THREE_STAGES, target=target)
    assert refused.status == 400
    assert "no stage named" in str(refused)


PLATFORM = """\
ARG BUILDARCH
FROM alpine:3.22
ARG TARGETARCH TARGETOS TARGETPLATFORM
ARG BUILDOS BUILDPLATFORM VERSION=1 TOKEN
"""

BUILDARGS_CASES = [
    (
        "the-platforms-arguments",
        {},
        {
            "BUILDARCH": "amd64",
            "BUILDOS": "linux",
            "BUILDPLATFORM": "linux/amd64",
            "TARGETARCH": "amd64",
            "TARGETOS": "linux",
            "TARGETPLATFORM": "linux/amd64",
        },
    ),
    (
        "the-clients-arguments",
        {"VERSION": "2", "TOKEN": "hunter2"},
        {
            "BUILDARCH": "amd64",
            "BUILDOS": "linux",
            "BUILDPLATFORM": "linux/amd64",
            "TARGETARCH": "amd64",
            "TARGETOS": "linux",
            "TARGETPLATFORM": "linux/amd64",
            "TOKEN": "hunter2",
            "VERSION": "2",
        },
    ),
]


@pytest.mark.parametrize(
    ("given", "sent"), [case[1:] for case in BUILDARGS_CASES], ids=[c[0] for c in BUILDARGS_CASES]
)
def test_build_arguments(given: dict[str, str | None], sent: dict[str, str]) -> None:
    assert read(PLATFORM, buildargs=given, arch="amd64").buildargs == sent


def test_a_null_build_argument_is_not_sent() -> None:
    dockerfile = read(HEAD + "ARG VERSION=1\n", buildargs={"VERSION": None})
    assert dockerfile.buildargs == {}


def test_only_declared_platform_arguments_are_sent() -> None:
    assert read(HEAD + "ARG TARGETARCH\n").buildargs == {"TARGETARCH": "arm64"}
    assert read(HEAD).buildargs == {}


@pytest.mark.parametrize(
    ("given", "name"),
    [
        ({"TARGETARCH": "amd64"}, "TARGETARCH"),
        ({"BUILDPLATFORM": None}, "BUILDPLATFORM"),
        ({"HTTP_PROXY": "http://proxy.example.com:3128"}, "HTTP_PROXY"),
        ({"UNDECLARED": None}, "UNDECLARED"),
        ({"VERSION": "2", "http_proxy": "http://proxy.example.com:3128"}, "http_proxy"),
    ],
    ids=["platform", "platform-null", "proxy", "undeclared-null", "one-of-two"],
)
def test_a_build_argument_is_refused(given: dict[str, str | None], name: str) -> None:
    refused = refusal(PLATFORM, buildargs=given)
    assert refused.status == 403
    assert f"build argument {name}" in str(refused)


def test_a_missing_id_is_an_error() -> None:
    dockerfile = read(HEAD + "COPY --from=postgres:17 /a /b\n")
    with pytest.raises(ValueError, match="postgres"):
        dockerfile.text({ALPINE: IDS[ALPINE]})
    with pytest.raises(ValueError, match="alpine"):
        dockerfile.text({POSTGRES: IDS[POSTGRES]})


@pytest.mark.parametrize("bad", ["1" * 64, "sha256:" + "A" * 64, "sha256:abc", "alpine:3.22"])
def test_an_id_that_is_no_id_is_an_error(bad: str) -> None:
    with pytest.raises(ValueError, match="no image id"):
        read(HEAD).text({ALPINE: bad})


@pytest.mark.parametrize(
    "marks",
    [
        {},
        {"modgudr.image.owner": 'a"b'},
        {"modgudr.image.owner": "a'b"},
        {"modgudr.image.owner": "$x"},
        {"modgudr.image.owner": "a\\b"},
        {"modgudr.image.owner": "a\nb"},
        {"modgudr.image owner": "a"},
    ],
    ids=["none", "double-quote", "single-quote", "dollar", "backslash", "line-end", "key-space"],
)
def test_marks_that_cannot_be_written(marks: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="mark"):
        read_dockerfile(HEAD.encode(), PROFILE, marks, None, {}, "arm64")


def test_the_same_input_gives_the_same_bytes() -> None:
    first = read(SEVEN_STAGES).text(IDS)
    again = read_dockerfile(
        SEVEN_STAGES.encode(), PROFILE, dict(reversed(MARKS.items())), None, {}, "arm64"
    ).text(IDS)
    assert again == first
