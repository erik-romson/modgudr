"""The profiles that apply to an agent session's start directory, and the one an image selects."""

from __future__ import annotations

import os
from collections.abc import Collection, Mapping
from pathlib import Path

from .images import ImageRef, parse_image
from .model import DockerCeiling, DockerPolicy, Profile, check_profile
from .project import ProjectFile, ProjectFileError, project_file_path, read_project_file
from .trust import TrustStore, TrustStoreError

#: The client label that chooses between two profiles listing one image.
PROFILE_LABEL = "modgudr.profile"
#: The tag of a reference that gives neither a tag nor a digest, as the daemon reads it.
_DEFAULT_TAG = "latest"


class ProfileRefused(Exception):
    """No profile applies. The message says why, for the client."""


def scope_profiles(start_dir: Path, policy: DockerPolicy) -> dict[str, Profile]:
    """The profiles of the scopes that list `start_dir`."""
    profiles: dict[str, Profile] = {}
    for scope in policy.scopes.values():
        if str(start_dir) in scope.paths:
            profiles.update(scope.docker.profiles)
    return profiles


def project_problems(
    project: ProjectFile, ceiling: DockerCeiling, target_hosts: Collection[str] | None
) -> list[str]:
    """What in the project file's profiles exceeds the ceiling."""
    return [
        f"profile {name!r}: {problem}"
        for name, profile in project.profiles.items()
        for problem in check_profile(profile, ceiling, target_hosts)
    ]


def effective_profiles(
    session_start_dir: Path,
    policy: DockerPolicy,
    trust: TrustStore,
    ceiling: DockerCeiling,
    target_hosts: Collection[str] | None,
) -> dict[str, Profile]:
    """The scope's profiles, with the approved project file's added over them by name.

    Raises ProfileRefused when the project file is unapproved, changed, removed or unusable, when
    the trust store cannot be read, and when nothing applies.
    """
    path = project_file_path(session_start_dir)
    ask = f"ask your developer to run `modgudr trust` in `{session_start_dir}`"
    try:
        approval = trust.approval(session_start_dir)
        project = read_project_file(session_start_dir, uid=os.getuid())
    except (TrustStoreError, ProjectFileError) as exc:
        raise ProfileRefused(str(exc)) from exc
    if project is None:
        if approval is not None:
            raise ProfileRefused(f"the approved project file `{path}` is gone; {ask}")
    elif approval is None or approval.sha256 != project.sha256:
        raise ProfileRefused(f"the project file `{path}` is not approved; {ask}")

    profiles = scope_profiles(session_start_dir, policy)
    if project is not None:
        problems = project_problems(project, ceiling, target_hosts)
        if problems:
            raise ProfileRefused(f"the project file `{path}` is refused: {'; '.join(problems)}")
        profiles.update(project.profiles)
    if not profiles:
        raise ProfileRefused(
            f"no Docker profiles apply to `{session_start_dir}` "
            f"(looked for a scope listing it and for `{path}`)"
        )
    return profiles


def _listed(profile: Profile, wanted: ImageRef) -> list[ImageRef]:
    """By repository and digest when `wanted` has a digest, else by repository and tag."""
    tag = wanted.tag or _DEFAULT_TAG
    return [
        image
        for image in profile.images
        if image.name == wanted.name
        and (image.digest == wanted.digest if wanted.digest is not None else image.tag == tag)
    ]


def select_profile(
    profiles: Mapping[str, Profile], image_ref: str, label: str | None
) -> tuple[str, Profile]:
    """The name and profile that list `image_ref`; `label` is the client's `modgudr.profile`.

    Raises ProfileRefused.
    """
    try:
        wanted = parse_image(image_ref)
    except ValueError as exc:
        raise ProfileRefused(str(exc)) from exc
    matches = [name for name, profile in profiles.items() if _listed(profile, wanted)]
    if label is not None:
        if label not in matches:
            raise ProfileRefused(
                f"the label {PROFILE_LABEL}={label!r} names no profile that lists {image_ref}"
            )
        return label, profiles[label]
    if not matches:
        raise ProfileRefused(f"no profile lists the image {image_ref}")
    if len(matches) > 1:
        names = ", ".join(repr(name) for name in matches)
        raise ProfileRefused(
            f"the profiles {names} list the image {image_ref}; "
            f"choose one with the label {PROFILE_LABEL}"
        )
    return matches[0], profiles[matches[0]]


def build_name(profiles: Mapping[str, Profile], ref: str) -> tuple[str, str] | None:
    """The profile's name and the build name, as the profile writes it, that `ref` means; None when
    it means none. A reference without a tag means `latest`, and one with a digest is never a build
    name. Raises ProfileRefused when two profiles have the name, or when another profile lists an
    image with that name and tag."""
    try:
        wanted = parse_image(ref)
    except ValueError:
        return None
    if wanted.digest is not None:
        return None
    tag = wanted.tag or _DEFAULT_TAG
    found: list[tuple[str, str]] = []
    for profile_name, profile in profiles.items():
        for name in profile.builds:
            built = parse_image(name)
            if built.name == wanted.name and built.tag == tag:
                found.append((profile_name, name))
    if not found:
        return None
    owners = {profile_name for profile_name, _ in found}
    if len(owners) > 1:
        names = ", ".join(repr(owner) for owner in sorted(owners))
        raise ProfileRefused(f"the profiles {names} all build {ref}")
    for profile_name, profile in profiles.items():
        if profile_name not in owners and _listed(profile, wanted):
            raise ProfileRefused(
                f"the profile {found[0][0]!r} builds {ref}, and the profile {profile_name!r} "
                "lists it as an image"
            )
    return found[0]


def listed_image(profiles: Mapping[str, Profile], wanted: ImageRef) -> ImageRef | None:
    """The image that `wanted` means in whichever profile lists it, for the requests that choose no
    profile: a pull and an image inspect. None when no profile lists it. Raises ProfileRefused when
    the profiles give different digests for it."""
    listed = [image for profile in profiles.values() for image in _listed(profile, wanted)]
    if len({image.digest for image in listed}) > 1:
        raise ProfileRefused(f"the profiles give more than one digest for the image {wanted}")
    return listed[0] if listed else None


def pinned_image(profile: Profile, image_ref: str) -> ImageRef:
    """The image of the profile that `image_ref` means. Raises ProfileRefused unless the profile
    gives exactly one digest for it."""
    listed = _listed(profile, parse_image(image_ref))
    if len({image.digest for image in listed}) != 1:
        raise ProfileRefused(f"the profile does not give one digest for the image {image_ref}")
    return listed[0]
