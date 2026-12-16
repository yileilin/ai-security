# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Governing: docs/openspec/specs/tech/components/artifact-cache/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/artifact-cache/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/worker/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0003
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0007
# Governing: docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md#req-0002
# Governing: docs/openspec/specs/tech/systems/distributed-execution-and-transit/spec.md#req-0004
# ADR: docs/adr/ADR-0002.md
"""Shared `attrs` field validators, converters, and path predicates."""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Collection
import errno
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import stat
from typing import Any
import unicodedata

import attrs


TEMP_PREFIX = ".tmp."
FINDINGS_DIR = "findings"
SARIF_SUFFIX = ".sarif"


class ValidationError(Exception):
  """Raised when a model field, CLI argument, or path fails validation."""


def non_empty_str_error(value: Any) -> str | None:
  """Returns why `value` is not a non-empty string without NULs, or `None`.

  Args:
    value: Candidate value to inspect.

  Returns:
    Human-readable reason string if `value` is invalid, or `None` when `value`
    is a non-empty `str` without NUL bytes.
  """
  if not isinstance(value, str):
    return "must be a string"
  if not value.strip():
    return "must be a non-empty string"
  if "\x00" in value:
    return "must not contain NUL bytes"
  return None


def strip_if_str(value: Any) -> Any:
  """Returns `value.strip()` when `value` is a `str`, else `value` unchanged.

  Args:
    value: Candidate field value to normalize.

  Returns:
    Stripped `str` when `value` is a `str`, or the original `value` so
    downstream validators can reject non-string types.
  """
  return value.strip() if isinstance(value, str) else value


def single_segment_error(value: Any) -> str | None:
  """Returns why `value` is not a single safe path segment, or `None`.

  Args:
    value: Candidate path segment to inspect.

  Returns:
    Human-readable reason string if `value` is invalid, or `None` when `value`
    is a valid single safe path segment.
  """
  if non_empty_str_error(value) is not None:
    return "must be a non-empty string without NUL bytes"
  path = PurePosixPath(value)
  if (
      path.is_absolute()
      or "\\" in value
      or ":" in value
      or value.startswith(TEMP_PREFIX)
      or len(path.parts) != 1
      or path.parts[0] in (".", "..")
      or path.as_posix() != value
  ):
    return (
        "must be a single safe path segment without '/', '\\', ':', or '.tmp.'"
    )
  return None


def relative_key_error(value: Any) -> str | None:
  """Returns why `value` is not a normalized relative POSIX key, or `None`.

  Args:
    value: Candidate relative POSIX key to inspect.

  Returns:
    Human-readable reason string if `value` is invalid, or `None` when `value`
    is a normalized relative POSIX key.
  """
  if non_empty_str_error(value) is not None:
    return "must be a non-empty string without NUL bytes"
  path = PurePosixPath(value)
  if (
      path.is_absolute()
      or "\\" in value
      or not path.parts
      or path.as_posix() != value
      or any(
          part in (".", "..")
          or part.startswith(TEMP_PREFIX)
          or ":" in part
          for part in path.parts
      )
  ):
    return (
        "must be a normalized relative POSIX key without '..', ':', or '.tmp.'"
    )
  return None


def canonical_finding_key(value: str) -> str:
  """Maps a bare `<id>` or `<id>.sarif` to `findings/<id>.sarif`.

  Values that already contain a path separator are returned unchanged so the
  caller's validation can accept or reject them as full keys.

  Args:
    value: A bare finding ID, a bare `<id>.sarif` filename, or a full key.

  Returns:
    The canonical `findings/<id>.sarif` key for bare inputs, else `value`.
  """
  if "/" in value or "\\" in value:
    return value
  return f"{FINDINGS_DIR}/{value.removesuffix(SARIF_SUFFIX)}{SARIF_SUFFIX}"


FINDING_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")


def finding_id_error(value: Any) -> str | None:
  """Returns why `value` is not a valid finding ID, or `None`.

  Args:
    value: Candidate finding ID to inspect.

  Returns:
    Human-readable reason string if `value` is invalid, or `None` when `value`
    is a valid finding ID.
  """
  reason = non_empty_str_error(value)
  if reason is not None:
    return reason
  if any(c.isspace() for c in value):
    return "must not contain whitespace"
  segment_reason = single_segment_error(value)
  if segment_reason is not None:
    return segment_reason
  if not FINDING_ID_PATTERN.match(value):
    return "must match '^[a-zA-Z0-9_-]+$'"
  return None


def git_ref_error(value: Any) -> str | None:
  """Returns why `value` is not a valid git ref, or `None`.

  Args:
    value: Candidate git ref to inspect.

  Returns:
    Human-readable reason string if `value` is invalid, or `None` when `value`
    is a valid git ref.
  """
  reason = non_empty_str_error(value)
  if reason is not None:
    return reason
  if any(c.isspace() for c in value):
    return "must not contain whitespace"
  if any(
      ord(c) < 32 or ord(c) == 127 or unicodedata.category(c).startswith("C")
      for c in value
  ):
    return "must not contain control characters"
  if value.startswith("-"):
    return "must not start with '-'"
  return None


def finding_key_error(value: Any) -> str | None:
  """Returns why `value` is not a `findings/<id>.sarif` key, or `None`.

  Args:
    value: Candidate finding key to inspect.

  Returns:
    Human-readable reason string if `value` is invalid, or `None` when `value`
    is a canonical `findings/<id>.sarif` key.
  """
  reason = relative_key_error(value)
  if reason is not None:
    return reason
  parts = PurePosixPath(value).parts
  if (
      len(parts) != 2
      or parts[0] != FINDINGS_DIR
      or not parts[1].endswith(SARIF_SUFFIX)
  ):
    return f"must match '{FINDINGS_DIR}/<id>{SARIF_SUFFIX}'"
  stem_reason = finding_id_error(parts[1].removesuffix(SARIF_SUFFIX))
  if stem_reason is not None:
    return f"finding ID {stem_reason}"
  return None



def check_non_empty_str(value: Any, *, field_name: str) -> str:
  """Validates that `value` is a non-empty string without NUL bytes.

  Args:
    value: Candidate value to validate.
    field_name: Field or parameter name included in `ValidationError`.

  Returns:
    The validated non-empty string `value`.

  Raises:
    ValidationError: If `value` is not a `str`, is blank/whitespace-only, or
      contains NUL bytes.
  """
  reason = non_empty_str_error(value)
  if reason is not None:
    raise ValidationError(f"{field_name} {reason}.")
  return value


def validate_non_empty_str(
    instance: Any, attribute: attrs.Attribute[Any], value: Any
) -> None:
  """`attrs` validator ensuring `value` is a non-empty string without NULs.

  Args:
    instance: The `attrs` model instance being validated (unused).
    attribute: The `attrs` attribute descriptor supplying the field name.
    value: Candidate field value to validate.

  Raises:
    ValidationError: If `value` is not a non-empty string without NUL bytes.
  """
  del instance
  check_non_empty_str(value, field_name=attribute.name)


validate_optional_non_empty_str = attrs.validators.optional(
    validate_non_empty_str
)


def check_safe_path_segment(value: Any, *, field_name: str) -> str:
  """Validates that `value` is a single safe path segment.

  Args:
    value: Candidate path segment to validate.
    field_name: Field or parameter name included in `ValidationError`.

  Returns:
    The validated path segment `value`.

  Raises:
    ValidationError: If `value` is empty, contains path separators, traversal
      segments, colons, NUL bytes, or a reserved `.tmp.` prefix.
  """
  if single_segment_error(value) is not None:
    raise ValidationError(
        f"{field_name} must be a single safe path segment: {value!r}"
    )
  return value


def validate_safe_path_segment(
    instance: Any, attribute: attrs.Attribute[Any], value: Any
) -> None:
  """`attrs` validator ensuring `value` is a single safe path segment.

  Args:
    instance: The `attrs` model instance being validated (unused).
    attribute: The `attrs` attribute descriptor supplying the field name.
    value: Candidate field value to validate.

  Raises:
    ValidationError: If `value` is not a single safe path segment.
  """
  del instance
  check_safe_path_segment(value, field_name=attribute.name)


def check_safe_relative_key(value: Any, *, field_name: str) -> str:
  """Validates that `value` is a normalized relative POSIX key.

  Args:
    value: Candidate relative key to validate.
    field_name: Field or parameter name included in `ValidationError`.

  Returns:
    The validated relative POSIX key `value`.

  Raises:
    ValidationError: If `value` is empty, absolute, unnormalized, or contains
      backslashes, colons, traversal segments, or `.tmp.` segments.
  """
  if relative_key_error(value) is not None:
    raise ValidationError(
        f"{field_name} must be a normalized relative POSIX key: {value!r}"
    )
  return value


# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
def resolve_contained_path(
    base_dir: Path | str,
    rel_path: str,
    *,
    field_name: str = "path",
) -> Path:
  """Resolves `rel_path` strictly inside `base_dir`, rejecting traversal and symlinks.

  Args:
    base_dir: Root directory that MUST contain the resulting path.
    rel_path: Relative POSIX path beneath `base_dir`.
    field_name: Human-readable field name included in `ValidationError`.

  Returns:
    Canonical resolved `Path` strictly beneath `Path(base_dir).resolve()`.

  Raises:
    ValidationError: If `rel_path` is empty, absolute, contains NUL bytes,
      backslashes, colons, empty/dot/parent segments (`.`, `..`), traverses or
      targets any symbolic link beneath `base_dir`, or resolves outside
      `base_dir`.
  """
  reason = non_empty_str_error(rel_path)
  if reason is not None:
    raise ValidationError(f"{field_name} {reason}: {rel_path!r}")
  if "\\" in rel_path or rel_path.startswith("/") or os.path.isabs(rel_path):
    raise ValidationError(
        f"{field_name} must be a relative POSIX path inside {base_dir!s}:"
        f" {rel_path!r}"
    )
  raw_parts = rel_path.split("/")
  if not raw_parts or any(
      part in ("", ".", "..") or ":" in part for part in raw_parts
  ):
    raise ValidationError(
        f"{field_name} contains unsafe path segments: {rel_path!r}"
    )
  posix_path = PurePosixPath(rel_path)
  if posix_path.is_absolute() or any(
      part in (".", "..") for part in posix_path.parts
  ):
    raise ValidationError(
        f"{field_name} must stay within {base_dir!s}: {rel_path!r}"
    )

  base_root = Path(base_dir).resolve()
  current = base_root
  for part in raw_parts:
    current = current / part
    if current.is_symlink():
      raise ValidationError(
          f"{field_name} must not traverse or target a symbolic link:"
          f" {rel_path!r}"
      )

  try:
    resolved = current.resolve()
  except (OSError, RuntimeError) as exc:
    raise ValidationError(
        f"{field_name} could not be resolved safely: {rel_path!r}"
    ) from exc

  if resolved == base_root or not resolved.is_relative_to(base_root):
    raise ValidationError(
        f"{field_name} escapes allowed directory {base_root}: {rel_path!r}"
    )
  return resolved


# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
def write_contained_bytes(
    base_dir: Path | str,
    rel_path: str,
    data: bytes,
    *,
    field_name: str = "input_file",
) -> Path:
  """Writes `data` to `rel_path` strictly inside `base_dir` without following symlinks.

  Args:
    base_dir: Root directory that MUST contain the written file.
    rel_path: Relative POSIX path beneath `base_dir`.
    data: Raw file contents to write.
    field_name: Human-readable field name included in `ValidationError`.

  Returns:
    Canonical resolved `Path` of the written file.

  Raises:
    ValidationError: If `rel_path` escapes `base_dir` or traverses/targets a
      symbolic link.
    OSError: If directory creation or file write fails.
  """
  target = resolve_contained_path(base_dir, rel_path, field_name=field_name)
  os.makedirs(target.parent, exist_ok=True)
  target = resolve_contained_path(base_dir, rel_path, field_name=field_name)
  flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
  try:
    fd = os.open(target, flags, 0o666)
  except OSError as exc:
    if exc.errno == errno.ELOOP:
      raise ValidationError(
          f"{field_name} must not target a symbolic link: {rel_path!r}"
      ) from exc
    raise
  try:
    fh = os.fdopen(fd, "wb")
  except Exception:
    os.close(fd)
    raise
  with fh:
    fh.write(data)
  return target


# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/launcher/spec.md#req-0007
def read_contained_bytes(
    base_dir: Path | str,
    rel_path: str,
    *,
    field_name: str = "output_file",
) -> bytes | None:
  """Reads a regular file at `rel_path` strictly inside `base_dir` without following symlinks.

  Args:
    base_dir: Root directory that MUST contain the target file.
    rel_path: Relative POSIX path beneath `base_dir`.
    field_name: Human-readable field name included in `ValidationError`.

  Returns:
    File bytes when a regular file exists at `rel_path`, or `None` when the
    file does not exist or is not a regular file (e.g. a directory).

  Raises:
    ValidationError: If `rel_path` escapes `base_dir`, traverses a symbolic
      link, or targets a symbolic link.
    OSError: If reading an existing regular file fails.
  """
  target = resolve_contained_path(base_dir, rel_path, field_name=field_name)
  try:
    st = os.lstat(target)
  except FileNotFoundError:
    return None
  if stat.S_ISLNK(st.st_mode):
    raise ValidationError(
        f"{field_name} must not target a symbolic link: {rel_path!r}"
    )
  if not stat.S_ISREG(st.st_mode):
    return None
  flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
  try:
    fd = os.open(target, flags)
  except FileNotFoundError:
    return None
  except OSError as exc:
    if exc.errno == errno.ELOOP:
      raise ValidationError(
          f"{field_name} must not target a symbolic link: {rel_path!r}"
      ) from exc
    raise
  try:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
      os.close(fd)
      return None
    fh = os.fdopen(fd, "rb")
  except Exception:
    os.close(fd)
    raise
  with fh:
    return fh.read()


def validate_finding_key(
    instance: Any, attribute: attrs.Attribute[Any], value: Any
) -> None:
  """`attrs` validator ensuring `value` is a `findings/<id>.sarif` key.

  Args:
    instance: The `attrs` model instance being validated (unused).
    attribute: The `attrs` attribute descriptor supplying the field name.
    value: Candidate finding key to validate.

  Raises:
    ValidationError: If `value` is not a valid `findings/<id>.sarif` key.
  """
  del instance
  reason = finding_key_error(value)
  if reason is not None:
    raise ValidationError(f"{attribute.name} {reason}: {value!r}")


validate_optional_finding_key = attrs.validators.optional(validate_finding_key)


def check_finding_id(value: Any, field_name: str = "finding_id") -> str:
  """Validates that `value` is a single safe finding ID.

  Args:
    value: Candidate finding ID to validate.
    field_name: Field or parameter name included in `ValidationError`.

  Returns:
    The validated finding ID `value`.

  Raises:
    ValidationError: If `value` is empty, contains whitespace, path separators,
      NUL bytes, is not a single safe segment, or contains characters outside
      `^[a-zA-Z0-9_-]+$`.
  """
  reason = finding_id_error(value)
  if reason is not None:
    raise ValidationError(f"{field_name} {reason}: {value!r}")
  return value


def validate_finding_id(
    instance: Any, attribute: attrs.Attribute[Any], value: Any
) -> None:
  """`attrs` validator ensuring `value` is a valid finding ID.

  Args:
    instance: The `attrs` model instance being validated (unused).
    attribute: The `attrs` attribute descriptor supplying the field name.
    value: Candidate field value to validate.

  Raises:
    ValidationError: If `value` is not a valid finding ID.
  """
  del instance
  check_finding_id(value, field_name=attribute.name)


validate_optional_finding_id = attrs.validators.optional(validate_finding_id)


def check_git_ref(value: Any, field_name: str = "git_ref") -> str:
  """Validates that `value` is a valid Git ref.

  Args:
    value: Candidate Git ref to validate.
    field_name: Field or parameter name included in `ValidationError`.

  Returns:
    The validated Git ref `value`.

  Raises:
    ValidationError: If `value` is empty, contains whitespace, control
      characters, NUL bytes, or begins with a leading hyphen (`-`).
  """
  reason = git_ref_error(value)
  if reason is not None:
    raise ValidationError(f"{field_name} {reason}: {value!r}")
  return value


def validate_git_ref(
    instance: Any, attribute: attrs.Attribute[Any], value: Any
) -> None:
  """`attrs` validator ensuring `value` is a valid Git ref.

  Args:
    instance: The `attrs` model instance being validated (unused).
    attribute: The `attrs` attribute descriptor supplying the field name.
    value: Candidate field value to validate.

  Raises:
    ValidationError: If `value` is not a valid Git ref.
  """
  del instance
  check_git_ref(value, field_name=attribute.name)


validate_optional_git_ref = attrs.validators.optional(validate_git_ref)



def validate_in(
    allowed: Collection[Any],
) -> Callable[[Any, Any, Any], None]:
  """Returns an `attrs` validator checking membership in `allowed` strings.

  Args:
    allowed: Collection of permitted values (stringified for membership).

  Returns:
    An `attrs` validator callable `(instance, attribute, value)` that raises
    `ValidationError` if `value` is not a `str` in `allowed`.
  """
  allowed_set = frozenset(str(x) for x in allowed)
  allowed_list = sorted(allowed_set)

  def _validator(
      instance: Any, attribute: attrs.Attribute[Any], value: Any
  ) -> None:
    del instance
    check_non_empty_str(value, field_name=attribute.name)
    if value not in allowed_set:
      raise ValidationError(
          f"{attribute.name} must be one of {allowed_list}, got {value!r}."
      )

  return _validator


def convert_int(
    field_name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> Callable[[Any], int]:
  """Returns an `attrs` converter coercing `value` to a bounded `int`.

  Args:
    field_name: Field name included in `ValidationError` messages.
    min_value: Optional inclusive lower bound.
    max_value: Optional inclusive upper bound.

  Returns:
    An `attrs` converter callable `(value) -> int` that rejects `bool` and
    `float` instances, converts via `int(value)`, and enforces bounds.
  """

  def _converter(value: Any) -> int:
    if isinstance(value, (bool, float)):
      raise ValidationError(f'{field_name} must be an int, got "{value}".')
    try:
      coerced = int(value)
    except (ValueError, TypeError) as exc:
      raise ValidationError(
          f'{field_name} must be an int, got "{value}".'
      ) from exc
    if min_value is not None and coerced < min_value:
      raise ValidationError(
          f"{field_name} must be >= {min_value}, got {coerced!r}."
      )
    if max_value is not None and coerced > max_value:
      raise ValidationError(
          f"{field_name} must be <= {max_value}, got {coerced!r}."
      )
    return coerced

  return _converter

