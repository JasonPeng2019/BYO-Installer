#!/usr/bin/env python3
"""Build one target-native BYO release bundle and deterministic update archive."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from urllib.parse import quote

import analysis_tools
import analysis_native
import native_formats

ROOT = Path(__file__).resolve().parents[2]


def run(
    argv: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None
) -> None:
    print("+", " ".join(argv), flush=True)
    subprocess.run(
        argv,
        cwd=cwd,
        env=env,
        check=True,
        stdin=subprocess.DEVNULL if platform.system() == "Windows" else None,
    )


def remap_encoded_rustflags(env: dict[str, str]) -> str:
    """Return `CARGO_ENCODED_RUSTFLAGS` that strip build-machine paths from the
    launcher.

    rustc bakes absolute dependency source paths (panic locations and the like)
    into the binary; `--remap-path-prefix` rewrites the cargo registry and this
    checkout to stable placeholders so the shipped `byo` does not leak the build
    host's home directory or internal layout. `CARGO_ENCODED_RUSTFLAGS` (0x1f
    separated) is used instead of `RUSTFLAGS` so a checkout path containing spaces
    is handled correctly. Any pre-existing flags are preserved. C-compiled
    dependencies (e.g. `ring`) keep their own public build paths — those are not
    remappable via a rustc flag and are tolerated by the leakage gate.
    """
    cargo_home = Path(env.get("CARGO_HOME") or (Path.home() / ".cargo")).resolve()
    existing: list[str] = []
    encoded = env.get("CARGO_ENCODED_RUSTFLAGS")
    if encoded:
        existing.extend(encoded.split("\x1f"))
    plain = env.pop("RUSTFLAGS", None)
    if plain:
        existing.extend(plain.split())
    remaps = [
        f"--remap-path-prefix={cargo_home}=/cargo",
        f"--remap-path-prefix={ROOT}=/src",
    ]
    if platform.system() == "Windows":
        # Installation projects only the EXE into public bin. Its CRT must be
        # static; a DLL in the private runtime cannot satisfy pre-main imports.
        remaps.append("-Ctarget-feature=+crt-static")
    return "\x1f".join([*existing, *remaps])


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def public_launcher_closure(launcher: Path) -> dict:
    """Check the actual one-file public bin layout, including reused signed PE."""
    return analysis_tools.validate_pe_closure(
        [{"path": "byo.exe"}], lambda _name: launcher.read_bytes()
    )


def canonical_json(document: object) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def launcher_version() -> str:
    with (ROOT / "launcher" / "Cargo.toml").open("rb") as handle:
        return str(tomllib.load(handle)["package"]["version"])


def sidecar_version() -> str:
    with (ROOT / "Firmware MCP New" / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["version"])


def release_version(requested: str | None) -> str:
    """Resolve one release identity from the launcher and pinned sidecar."""

    versions = {launcher_version(), sidecar_version()}
    if len(versions) != 1:
        raise RuntimeError(
            f"launcher and sidecar versions must match, got {sorted(versions)!r}"
        )
    version = next(iter(versions))
    if requested is not None and requested != version:
        raise RuntimeError(
            f"release version {requested!r} must match launcher and sidecar version "
            f"{version!r}"
        )
    return version


def signing_configuration(args: argparse.Namespace) -> tuple[Path, str, str]:
    raw_key = args.signing_key or os.environ.get("BYO_RELEASE_SIGNING_KEY")
    key_id = args.key_id or os.environ.get("BYO_RELEASE_KEY_ID")
    encoded_keys = os.environ.get("BYO_RELEASE_PUBLIC_KEYS")
    if not raw_key or not key_id or not encoded_keys:
        raise RuntimeError(
            "production builds require --signing-key/BYO_RELEASE_SIGNING_KEY, "
            "--key-id/BYO_RELEASE_KEY_ID, and BYO_RELEASE_PUBLIC_KEYS"
        )
    key = Path(raw_key).expanduser().resolve(strict=True)
    if not key.is_file():
        raise RuntimeError("release signing key must be a regular file")
    try:
        keyring = json.loads(encoded_keys)
    except json.JSONDecodeError as exc:
        raise RuntimeError("BYO_RELEASE_PUBLIC_KEYS must be a JSON object") from exc
    if (
        not isinstance(keyring, dict)
        or not isinstance(keyring.get(key_id), str)
        or len(keyring[key_id]) != 64
    ):
        raise RuntimeError(
            "the active release key ID is absent from BYO_RELEASE_PUBLIC_KEYS"
        )
    return key, key_id, encoded_keys


def sign_ed25519(payload: bytes, key: Path) -> str:
    with tempfile.TemporaryDirectory(prefix="byo-release-sign-") as temporary_directory:
        payload_path = Path(temporary_directory) / "payload"
        payload_path.write_bytes(payload)
        completed = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(key),
                "-in",
                str(payload_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    if completed.returncode != 0:
        diagnostic = completed.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"OpenSSL Ed25519 signing failed: {diagnostic}")
    if len(completed.stdout) != 64:
        raise RuntimeError("OpenSSL returned an invalid Ed25519 signature length")
    return completed.stdout.hex()


def write_manifest_signature(
    bundle: Path, manifest: object, key: Path, key_id: str
) -> None:
    envelope = {
        "schema": 1,
        "algorithm": "Ed25519",
        "key_id": key_id,
        "signature": sign_ed25519(canonical_json(manifest), key),
    }
    (bundle / "release-manifest.sig").write_text(
        json.dumps(envelope, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def sign_macos_files(bundle: Path, identity: str) -> None:
    candidates: list[Path] = []
    for candidate in bundle.rglob("*"):
        if not candidate.is_file():
            continue
        completed = subprocess.run(
            ["file", "-b", str(candidate)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if "Mach-O" in completed.stdout:
            candidates.append(candidate)
    for candidate in sorted(candidates, key=lambda path: len(path.parts), reverse=True):
        run(
            [
                "codesign",
                "--force",
                "--options",
                "runtime",
                "--timestamp",
                "--sign",
                identity,
                str(candidate),
            ]
        )
        run(["codesign", "--verify", "--strict", "--verbose=2", str(candidate)])
    if not candidates:
        raise RuntimeError(
            "macOS production bundle did not contain any signable Mach-O files"
        )


def deterministic_tar_gz(bundle: Path, output: Path, epoch: int) -> None:
    temporary = output.with_suffix(output.suffix + ".tmp")
    if temporary.exists():
        temporary.unlink()
    with temporary.open("wb") as raw:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=raw, mtime=epoch
        ) as compressed:
            with tarfile.open(
                fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT
            ) as archive:
                entries = [bundle, *sorted(bundle.rglob("*"))]
                for path in entries:
                    relative = Path(bundle.name) / path.relative_to(bundle)
                    info = archive.gettarinfo(str(path), arcname=relative.as_posix())
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = epoch
                    info.mode = (
                        0o755
                        if path.is_dir() or bool(path.stat().st_mode & stat.S_IXUSR)
                        else 0o644
                    )
                    if path.is_file():
                        with path.open("rb") as source:
                            archive.addfile(info, source)
                    else:
                        archive.addfile(info)
    os.replace(temporary, output)


def deterministic_zip(bundle: Path, output: Path, epoch: int) -> None:
    temporary = output.with_suffix(output.suffix + ".tmp")
    if temporary.exists():
        temporary.unlink()
    zip_epoch = min(max(epoch, 315532800), 4354819198)
    timestamp = time.gmtime(zip_epoch)[:6]
    with zipfile.ZipFile(
        temporary,
        mode="w",
        compression=zipfile.ZIP_DEFLATED,
        compresslevel=9,
        strict_timestamps=True,
    ) as archive:
        entries = [bundle, *sorted(bundle.rglob("*"))]
        for path in entries:
            relative = (Path(bundle.name) / path.relative_to(bundle)).as_posix()
            is_directory = path.is_dir()
            name = (
                f"{relative}/"
                if is_directory and not relative.endswith("/")
                else relative
            )
            mode = (
                0o040755
                if is_directory
                else 0o100755
                if bool(path.stat().st_mode & stat.S_IXUSR)
                else 0o100644
            )
            info = zipfile.ZipInfo(filename=name, date_time=timestamp)
            info.create_system = 3
            info.external_attr = mode << 16
            if is_directory:
                info.external_attr |= 0x10
            info.compress_type = zipfile.ZIP_DEFLATED
            if path.is_file():
                archive.writestr(info, path.read_bytes())
            else:
                archive.writestr(info, b"")
    os.replace(temporary, output)


def platform_name() -> str:
    return {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}[
        platform.system()
    ]


def archive_type() -> tuple[str, str]:
    return ("tar.gz", "tar.gz") if platform_name() == "linux" else ("zip", "zip")


def architecture() -> str:
    machine = platform.machine().lower()
    return {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
    }.get(machine, machine)


def purl(kind: str, name: str, version: str) -> str:
    return f"pkg:{kind}/{quote(name, safe='')}@{quote(version, safe='')}"


def stage_linux_sidecar_zlib(bundle: Path, evidence: Path) -> dict:
    """Capture only zlib, which pinned Nuitka 2.8.9 excludes on Linux.

    The controlled builder supplies the actual loader-selected RPM bytes and
    installed notices. This never acquires inputs or repairs loader paths;
    final bundle closure must prove the copied library is privately reachable.
    """
    if platform.system() != "Linux":
        raise RuntimeError("Sidecar zlib staging requires the native Linux builder")
    bundle = bundle.resolve(strict=True)
    sidecar = bundle / "sidecar"
    consumer = sidecar / "binascii.so"
    if sidecar.is_symlink() or not stat.S_ISREG(consumer.lstat().st_mode):
        raise RuntimeError("Sidecar zlib consumer must be a regular private image")
    consumer_bytes = consumer.read_bytes()
    consumer_native = native_formats.elf(consumer_bytes, False)
    if "libz.so.1" not in consumer_native["needed"]:
        raise RuntimeError("Sidecar binascii.so does not declare libz.so.1")
    receipt = {
        "schema": 1,
        "library": "libz.so.1",
        "required_by": "sidecar/binascii.so",
        "consumer_sha256": analysis_tools.sha256(consumer_bytes),
        "consumer_native": consumer_native,
        "tools": {},
        "commands": [],
        "files": [],
    }
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("LD_")
    }
    environment["LC_ALL"] = "C"

    def measure(argv: list[str]) -> str:
        name = argv[0]
        tool = shutil.which(name)
        if not tool:
            raise RuntimeError(f"Sidecar zlib measurement requires {name}")
        executable = Path(tool).resolve(strict=True)
        receipt["tools"][name] = {
            "path": str(executable),
            "sha256": digest(executable),
        }
        command = [str(executable), *argv[1:]]
        result = subprocess.run(
            command,
            cwd=sidecar,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        receipt["commands"].append(
            {
                "argv": command,
                "exit_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        )
        analysis_tools.write_json(evidence / "linux-sidecar-zlib.json", receipt)
        if result.returncode:
            raise RuntimeError(
                f"Sidecar zlib {name} measurement failed: {result.stderr.strip()}"
            )
        return result.stdout

    selected = [
        match.group(1)
        for line in measure(["ldd", str(consumer)]).splitlines()
        if (
            match := re.fullmatch(
                r"\s*libz\.so\.1\s+=>\s+(/\S+)\s+\(0x[0-9a-fA-F]+\)\s*", line
            )
        )
    ]
    if len(selected) != 1:
        raise RuntimeError("Unresolved or ambiguous loader-selected sidecar libz.so.1")
    source = Path(selected[0]).resolve(strict=True)
    if not stat.S_ISREG(source.lstat().st_mode):
        raise RuntimeError("Loader-selected zlib is not a regular file")
    library_bytes = source.read_bytes()
    native = native_formats.elf(library_bytes, False)
    if native["soname"] != "libz.so.1":
        raise RuntimeError("Loader-selected zlib SONAME is not libz.so.1")
    receipt.update(
        source_path=str(source),
        source_sha256=analysis_tools.sha256(library_bytes),
        native=native,
    )
    query = (
        "%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{LICENSE}\t%{FILEDIGESTALGO}\n"
        "[%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEFLAGS:fflags}\n]"
    )
    rows = measure(["rpm", "-qf", "--qf", query, str(source)]).splitlines()
    header = rows[0].split("\t") if rows else []
    if (
        len(header) != 7
        or any(not field or field == "(none)" for field in header)
        or header[0] != "zlib"
        or header[3] != "x86_64"
        or not header[4].startswith("zlib-")
        or not header[4].endswith(".src.rpm")
        or header[6] != "8"  # RPM's SHA-256 file digest algorithm.
    ):
        raise RuntimeError(
            "Incomplete/unsupported zlib RPM package/source/license provenance"
        )
    manifest = {}
    for row in rows[1:]:
        fields = row.split("\t")
        if len(fields) != 3 or not fields[0].startswith("/") or fields[0] in manifest:
            raise RuntimeError("Ambiguous/malformed zlib RPM file provenance")
        manifest[fields[0]] = fields[1:]
    receipt.update(
        package=f"{header[0]}-{header[1]}-{header[2]}.{header[3]}",
        version=header[1],
        source_rpm=header[4],
        license=header[5],
    )
    notices = [path for path, (_, flags) in manifest.items() if "l" in flags]
    if not notices:
        raise RuntimeError("Zlib RPM declares no license notices")
    payloads = [(source, "sidecar/libz.so.1", "native-dependency", library_bytes)]
    for name in sorted(notices):
        notice = Path(name)
        if not notice.is_file() or not stat.S_ISREG(notice.lstat().st_mode):
            raise RuntimeError(
                f"Restore the exact installed zlib RPM license notice before building: {notice}"
            )
        payloads.append(
            (
                notice,
                analysis_tools.safe_relative("sidecar/licenses/zlib/" + notice.name),
                "license",
                notice.read_bytes(),
            )
        )
    analysis_tools.safe_namespace([relative for _, relative, _, _ in payloads])
    for original, relative, kind, data in payloads:
        sha256 = analysis_tools.sha256(data)
        expected = manifest.get(str(original), [None])[0]
        if not data or sha256 != expected:
            raise RuntimeError(f"Zlib RPM file digest mismatch: {original}")
        destination = bundle / relative
        if destination.exists() or destination.is_symlink():
            raise RuntimeError(f"Sidecar zlib payload already exists: {relative}")
        for parent in destination.parents:
            if parent == bundle:
                break
            if parent.is_symlink():
                raise RuntimeError(
                    f"Sidecar zlib destination escapes through a link: {relative}"
                )
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("xb") as handle:
            handle.write(data)
        receipt["files"].append(
            {
                "path": relative,
                "sha256": sha256,
                "size": len(data),
                "kind": kind,
                "executable": False,
            }
        )
    analysis_tools.write_json(evidence / "linux-sidecar-zlib.json", receipt)
    return receipt


def write_sbom(
    bundle: Path,
    nuitka_report: Path,
    version: str,
    payload_files: list[dict[str, object]] | None = None,
    analysis_provenance: dict | None = None,
    linux_sidecar_provenance: dict | None = None,
) -> None:
    """Write a deterministic CycloneDX inventory of bundled dependencies."""

    report = ET.parse(nuitka_report).getroot()
    components: list[dict[str, object]] = []
    references: set[str] = set()

    def add(component: dict[str, object]) -> None:
        reference = str(component["bom-ref"])
        if reference not in references:
            references.add(reference)
            components.append(component)

    for raw in report.findall("./distributions/distribution"):
        name = raw.attrib.get("name", "")
        dependency_version = raw.attrib.get("version", "")
        if not name or not dependency_version:
            raise RuntimeError(
                "Nuitka report contains incomplete Python distribution metadata"
            )
        reference = purl("pypi", name, dependency_version)
        add(
            {
                "type": "library",
                "bom-ref": reference,
                "name": name,
                "version": dependency_version,
                "purl": reference,
                "properties": [{"name": "byo:ecosystem", "value": "python"}],
            }
        )

    with (ROOT / "launcher/Cargo.lock").open("rb") as handle:
        cargo_lock = tomllib.load(handle)
    for raw in cargo_lock.get("package", []):
        if not isinstance(raw, dict) or raw.get("name") == "byo":
            continue
        name = raw.get("name")
        dependency_version = raw.get("version")
        if not isinstance(name, str) or not isinstance(dependency_version, str):
            raise RuntimeError("Cargo.lock contains incomplete package metadata")
        reference = purl("cargo", name, dependency_version)
        component: dict[str, object] = {
            "type": "library",
            "bom-ref": reference,
            "name": name,
            "version": dependency_version,
            "purl": reference,
            "properties": [{"name": "byo:ecosystem", "value": "rust"}],
        }
        checksum = raw.get("checksum")
        if isinstance(checksum, str):
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        add(component)

    python = report.find("./python")
    if python is None or not python.attrib.get("python_version"):
        raise RuntimeError("Nuitka report contains no Python runtime version")
    python_version = python.attrib["python_version"]
    python_reference = f"pkg:generic/cpython@{quote(python_version, safe='')}"
    add(
        {
            "type": "framework",
            "bom-ref": python_reference,
            "name": "CPython",
            "version": python_version,
            "purl": python_reference,
        }
    )

    payload_files = (
        payload_files if payload_files is not None else payload_inventory(bundle)
    )
    native_suffixes = {".dylib", ".dll", ".pyd", ".so"}
    pinned_native = (
        {
            f["runtime_path"]
            for f in analysis_tools.load_lock()
            .get("windows_native", {})
            .get("selected_files", [])
        }
        if analysis_provenance is not None
        else set()
    )
    for leaf in payload_files:
        relative = str(leaf["path"])
        if (
            Path(relative).suffix.lower() not in native_suffixes
            or relative.startswith("analysis/")
            or relative in pinned_native
        ):
            continue
        add(
            {
                "type": "file",
                "bom-ref": f"byo-native:{relative}",
                "name": relative,
                "hashes": [{"alg": "SHA-256", "content": leaf["sha256"]}],
                "properties": [{"name": "byo:bundled-native-file", "value": "true"}],
            }
        )

    analysis_dependencies = []
    if linux_sidecar_provenance is not None:
        delivered = {leaf["path"]: leaf for leaf in payload_files}
        zlib_reference = "byo-native:sidecar/libz.so.1"
        notices = []
        for selected in linux_sidecar_provenance["files"]:
            relative = selected["path"]
            if delivered.get(relative) != selected:
                raise RuntimeError(
                    f"Final sidecar zlib inventory differs from staging: {relative}"
                )
            if relative == "sidecar/libz.so.1":
                continue
            reference = f"byo-native:{relative}"
            notices.append(reference)
            add(
                {
                    "type": "file",
                    "bom-ref": reference,
                    "name": relative,
                    "hashes": [{"alg": "SHA-256", "content": selected["sha256"]}],
                }
            )
        add(
            {
                "type": "library",
                "bom-ref": zlib_reference,
                "name": "zlib",
                "version": linux_sidecar_provenance["version"],
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": delivered["sidecar/libz.so.1"]["sha256"],
                    }
                ],
                "licenses": [
                    {"license": {"name": linux_sidecar_provenance["license"]}}
                ],
                "properties": [
                    {"name": "byo:bundled-native-file", "value": "true"},
                    {
                        "name": "byo:linux:package",
                        "value": linux_sidecar_provenance["package"],
                    },
                    {
                        "name": "byo:linux:source-rpm",
                        "value": linux_sidecar_provenance["source_rpm"],
                    },
                    *[
                        {"name": "byo:linux:license-notice", "value": leaf["path"]}
                        for leaf in linux_sidecar_provenance["files"]
                        if leaf["kind"] == "license"
                    ],
                ],
            }
        )
        analysis_dependencies.append({"ref": zlib_reference, "dependsOn": notices})
    if analysis_provenance is not None:
        analysis_components, analyzer_dependencies = analysis_tools.sbom_components(
            analysis_tools.load_lock(target=analysis_tools.host_target()),
            payload_files,
            analysis_provenance,
        )
        for component in analysis_components:
            add(component)
        analysis_dependencies.extend(analyzer_dependencies)
        native_components, native_dependencies = analysis_tools.native_sbom(
            payload_files, analysis_tools.load_lock(target=analysis_tools.host_target())
        )
        for component in native_components:
            add(component)
        analysis_dependencies.extend(native_dependencies)
    components.sort(key=lambda component: str(component["bom-ref"]))
    nuitka_version = report.attrib.get("nuitka_version", "unknown")
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/byo@{quote(version, safe='')}",
                "name": "BYO",
                "version": version,
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "Nuitka",
                        "version": nuitka_version,
                    }
                ]
            },
        },
        "components": components,
    }
    if analysis_dependencies:
        sbom["dependencies"] = analysis_dependencies
    if platform.system() == "Windows":
        sbom["metadata"]["tools"]["components"][0]["properties"] = [
            {
                "name": "byo:windows:dependency-detector",
                "value": "Nuitka bundled pefile, force-dependencies-pefile; independent final PE ordinary/delay-import and installed gates required",
            }
        ]
    (bundle / "sbom.cdx.json").write_text(
        json.dumps(sbom, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def command_output(argv: list[str], *, cwd: Path = ROOT) -> str:
    return subprocess.check_output(argv, cwd=cwd, text=True).strip()


def validate_windows_build_python(python: Path, source: Path, version: str) -> dict:
    """Reject stale installed metadata before Nuitka can fold its version."""
    source = source.resolve(strict=True)
    code = (
        "import json,sys;from importlib import metadata;import pyocd_debug_mcp as p;"
        "print(json.dumps({'python':sys.executable,'distribution_version':metadata.version('pyocd-debug-mcp'),"
        "'source_version':p.__version__,'source_file':p.__file__}))"
    )
    argv = [str(python), "-c", code]
    result = subprocess.run(
        argv,
        cwd=source,
        env={
            **os.environ,
            "PYTHONPATH": str(source / "src"),
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if result.returncode:
        raise RuntimeError(
            f"Windows build Python metadata/source probe failed: {result.stderr}"
        )
    identity = json.loads(result.stdout)
    if (
        identity["distribution_version"] != version
        or identity["source_version"] != version
        or Path(identity["source_file"]).resolve()
        != source / "src/pyocd_debug_mcp/__init__.py"
    ):
        raise RuntimeError(
            f"Windows build Python must have accepted source and distribution metadata {version}: {identity}. "
            "Supply an isolated matching --python environment; do not mutate input environments."
        )
    return {
        "argv": argv,
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "identity": identity,
    }


def payload_inventory(bundle: Path) -> list[dict[str, object]]:
    """Hash final transformed payloads once, before SBOM; never self-hash metadata."""
    lock = (
        analysis_tools.load_lock(target=analysis_tools.host_target())
        if (bundle / "analysis/runtime.json").is_file()
        else None
    )
    files = []
    for path in sorted(
        candidate for candidate in bundle.rglob("*") if candidate.is_file()
    ):
        relative = path.relative_to(bundle).as_posix()
        if relative in {
            "sbom.cdx.json",
            "release-manifest.json",
            "release-manifest.sig",
        }:
            continue
        classified = analysis_tools.classification(relative, lock) if lock else None
        executable = relative in {
            "byo",
            "byo.exe",
            "sidecar/byo-mcp-sidecar",
            "sidecar/byo-mcp-sidecar.exe",
        }
        kind = (
            "launcher"
            if relative in {"byo", "byo.exe"}
            else "workflow"
            if relative == "workflow/workspace.pack"
            else "sidecar"
        )
        if classified:
            kind, executable = classified
        elif relative == "sidecar/libz.so.1":
            kind = "native-dependency"
        elif relative.startswith("sidecar/licenses/zlib/"):
            kind = "license"
        if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) != (
            0o755 if executable else 0o644
        ):
            raise RuntimeError(
                f"Payload permissions changed before measurement: {relative}"
            )
        files.append(
            {
                "path": relative,
                "sha256": digest(path),
                "size": path.stat().st_size,
                "kind": kind,
                "executable": executable,
            }
        )
    return files


def normalize_bundle_modes(bundle: Path, lock: dict) -> None:
    """Set native delivery permissions before signing/measurement, never repair at verification."""
    for path in (bundle, *bundle.rglob("*")):
        if path.is_symlink() or path.is_junction():
            raise RuntimeError(f"Native bundle contains a link: {path}")
        if path.is_dir():
            path.chmod(0o755)
        elif path.is_file() and path.stat().st_nlink == 1:
            relative = path.relative_to(bundle).as_posix()
            classified = analysis_tools.classification(relative, lock)
            executable = (
                classified[1]
                if classified
                else relative in {"byo", "sidecar/byo-mcp-sidecar"}
            )
            path.chmod(0o755 if executable else 0o644)
        else:
            raise RuntimeError(
                f"Native bundle contains a special/hard-linked entry: {path}"
            )


def signed_analysis_inputs(
    bundle: Path, evidence: Path
) -> tuple[dict[str, bytes], dict]:
    """Preserve already signed analysis bytes across the existing finalization stage."""
    lock = analysis_tools.load_lock(target="windows-x86_64")
    provenance = json.loads((evidence / "cppcheck-build.json").read_bytes())
    if (
        provenance.get("sources")
        != {name: p["source"] for name, p in lock["programs"].items()}
        or provenance.get("recipe") != lock["programs"]["cppcheck"]["recipe"]
    ):
        raise RuntimeError(
            "Prepared analysis source/recipe provenance differs from the lock"
        )
    expected = {"analysis/runtime.json"}
    for program in lock["programs"].values():
        expected.add(program["executable"])
        expected.update(program["dependencies"])
        expected.update(leaf["runtime_path"] for leaf in program["selected_files"])
    actual = {
        path.relative_to(bundle).as_posix()
        for path in (bundle / "analysis").rglob("*")
        if path.is_file()
    }
    if actual != expected:
        raise RuntimeError("Prepared signed analysis namespace differs from the lock")
    payload = {}
    for name in sorted(expected):
        path = bundle / name
        if (
            path.is_symlink()
            or path.is_junction()
            or any(
                parent.is_symlink() or parent.is_junction()
                for parent in path.parents
                if parent != bundle and parent.is_relative_to(bundle)
            )
        ):
            raise RuntimeError("Prepared analysis input traverses a reparse entry")
        payload[name] = path.read_bytes()
    if json.loads(payload["analysis/runtime.json"]) != analysis_tools.mapping(lock):
        raise RuntimeError("Prepared signed analysis mapping differs from the lock")
    for program in lock["programs"].values():
        for leaf in program["selected_files"]:
            if leaf["kind"] != "analysis-executable":
                analysis_tools.checked_bytes(payload[leaf["runtime_path"]], leaf)
    return payload, provenance


def load_source_lock() -> dict[str, object]:
    path = ROOT / "release" / "source-lock.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(payload, dict)
        or payload.get("schema") != 1
        or not isinstance(payload.get("agent_workspace"), dict)
        or not isinstance(payload.get("firmware_mcp"), dict)
    ):
        raise RuntimeError("release/source-lock.json is invalid")
    return payload


def validate_external_checkout(
    *,
    label: str,
    source: Path,
    locked: object,
) -> dict[str, str]:
    if not isinstance(locked, dict):
        raise RuntimeError(f"{label} source lock is invalid")
    repository = locked.get("repository")
    branch = locked.get("branch")
    commit = locked.get("commit")
    if (
        not isinstance(repository, str)
        or not repository
        or not isinstance(branch, str)
        or not branch
        or not isinstance(commit, str)
        or len(commit) != 40
    ):
        raise RuntimeError(f"{label} source lock is incomplete")
    if command_output(["git", "status", "--porcelain"], cwd=source):
        raise RuntimeError(f"{label} must be clean before release assembly")
    actual_commit = command_output(["git", "rev-parse", "HEAD"], cwd=source)
    if actual_commit != commit:
        raise RuntimeError(
            f"{label} is at {actual_commit}, but release/source-lock.json requires {commit}"
        )
    actual_branch = command_output(["git", "branch", "--show-current"], cwd=source)
    if actual_branch not in {"", branch}:
        raise RuntimeError(
            f"{label} must be detached at the lock or on {branch}, got {actual_branch}"
        )
    remote = command_output(["git", "remote", "get-url", "origin"], cwd=source)
    normalized_remote = remote.removesuffix(".git").removesuffix("/")
    if not normalized_remote.endswith(f"github.com/{repository}"):
        raise RuntimeError(
            f"{label} origin does not match locked repository {repository}"
        )
    return {"repository": repository, "commit": commit}


def installer_source(production: bool) -> dict[str, str]:
    try:
        commit = command_output(["git", "rev-parse", "HEAD"])
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(
            "the top-level installer workspace must be a Git repository"
        ) from exc
    if production and command_output(["git", "status", "--porcelain"]):
        raise RuntimeError("production builds require a clean installer worktree")
    workflow_commit = os.environ.get("GITHUB_SHA")
    if workflow_commit and workflow_commit != commit:
        raise RuntimeError(
            f"GITHUB_SHA {workflow_commit} does not match installer HEAD {commit}"
        )
    return {
        "repository": "JasonPeng2019/BYO-Installer",
        "commit": commit,
    }


def source_provenance(production: bool) -> dict[str, dict[str, str]]:
    locked = load_source_lock()
    return {
        "installer": installer_source(production),
        "agent_workspace": validate_external_checkout(
            label="AgentWorkspace",
            source=ROOT / "AgentWorkspace",
            locked=locked["agent_workspace"],
        ),
        "firmware_mcp": validate_external_checkout(
            label="Firmware MCP",
            source=ROOT / "Firmware MCP New",
            locked=locked["firmware_mcp"],
        ),
    }


def toolchain_provenance(python: Path, nuitka_report: Path) -> dict[str, str]:
    report = ET.parse(nuitka_report).getroot()
    nuitka_version = report.attrib.get("nuitka_version")
    python_node = report.find("./python")
    python_version = (
        python_node.attrib.get("python_version") if python_node is not None else None
    )
    if not nuitka_version or not python_version:
        raise RuntimeError(
            "Nuitka report does not identify the Python and Nuitka toolchains"
        )
    executable_version = command_output(
        [str(python), "-c", "import platform; print(platform.python_version())"]
    )
    if executable_version != python_version:
        raise RuntimeError(
            f"Nuitka report Python {python_version} does not match builder {executable_version}"
        )
    return {
        "rustc": command_output(["rustc", "--version"]),
        "cargo": command_output(["cargo", "--version"]),
        "python": python_version,
        "nuitka": nuitka_version,
    }


def export_clean_workspace(destination: Path) -> None:
    source = ROOT / "AgentWorkspace"
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    raw_files = subprocess.check_output(["git", "-C", str(source), "ls-files", "-z"])
    for raw in raw_files.split(b"\0"):
        if not raw:
            continue
        relative = Path(os.fsdecode(raw))
        source_file = source / relative
        destination_file = destination / relative
        destination_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_file, destination_file)


def normalize_macos_libusb_install_name(python: Path) -> None:
    """Repair the bundled wheel's host-absolute Mach-O identity for relocation.

    The current libusb-package wheel identifies its own dylib as
    /usr/local/lib/libusb-1.0.0.dylib. Nuitka correctly refuses the resulting
    collision with a Homebrew libusb. A standalone artifact must use a
    relocatable identity.
    """
    if platform.system() != "Darwin":
        return
    site_packages = subprocess.check_output(
        [
            str(python),
            "-c",
            "import pathlib,libusb_package; "
            "print(pathlib.Path(libusb_package.__file__).parent)",
        ],
        text=True,
    ).strip()
    dylib = Path(site_packages) / "libusb-1.0.dylib"
    identity = subprocess.check_output(
        ["otool", "-D", str(dylib)], text=True
    ).splitlines()[-1]
    if identity.strip().startswith("/usr/local/"):
        run(["install_name_tool", "-id", "@rpath/libusb-1.0.dylib", str(dylib)])


def collect_private_symbols(
    bundle: Path,
    launcher: Path,
    nuitka_output: Path,
    nuitka_report: Path,
    *,
    production: bool,
) -> Path:
    symbol_root = ROOT / "release" / "symbols" / bundle.name
    if symbol_root.exists():
        shutil.rmtree(symbol_root)
    symbol_root.mkdir(parents=True)
    shutil.copy2(nuitka_report, symbol_root / nuitka_report.name)
    sidecar = (
        bundle
        / "sidecar"
        / ("byo-mcp-sidecar.exe" if os.name == "nt" else "byo-mcp-sidecar")
    )

    collected: list[Path] = [symbol_root / nuitka_report.name]
    analyzers = (
        [
            bundle / path
            for p in analysis_tools.load_lock()["programs"].values()
            for path in [p["executable"], *p["dependencies"]]
        ]
        if (bundle / "analysis/runtime.json").is_file()
        else []
    )
    transformation_receipt = {"schema": 1, "commands": [], "tools": {}, "files": []}

    def native_symbol_command(argv: list[str]) -> subprocess.CompletedProcess:
        tool = argv[0]
        if tool not in transformation_receipt["tools"]:
            executable = Path(shutil.which(tool) or "").resolve(strict=True)
            if not executable.is_file():
                raise RuntimeError(
                    f"Native symbol collection requires installed {tool}"
                )
            transformation_receipt["tools"][tool] = {
                "path": str(executable),
                "sha256": digest(executable),
            }
        result = subprocess.run(argv, capture_output=True, text=True, check=False)
        transformation_receipt["commands"].append(
            {
                "argv": argv,
                "exit_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        )
        analysis_tools.write_json(
            symbol_root / "transformations.json", transformation_receipt
        )
        return result

    if platform.system() == "Darwin":
        for candidate in (bundle / "byo", sidecar, *analyzers):
            relative = candidate.relative_to(bundle)
            destination = symbol_root / relative.parent / f"{candidate.name}.dSYM"
            destination.parent.mkdir(parents=True, exist_ok=True)
            before = digest(candidate)
            completed = native_symbol_command(
                ["dsymutil", str(candidate), "-o", str(destination)]
            )
            if completed.returncode == 0 and destination.is_dir():
                collected.append(destination)
            elif production and candidate not in analyzers:
                raise RuntimeError(
                    f"failed to preserve dSYM for {candidate.name}: {completed.stderr.strip()}"
                )
            native_symbol_command(
                ["strip", "-S", "-x", str(candidate)]
            ).check_returncode()
            transformation_receipt["files"].append(
                {
                    "path": relative.as_posix(),
                    "before_sha256": before,
                    "after_sha256": digest(candidate),
                }
            )
    elif platform.system() == "Windows":
        pdbs = {
            *launcher.parent.glob("*.pdb"),
            *nuitka_output.rglob("*.pdb"),
        }
        for pdb in sorted(pdbs):
            destination = symbol_root / pdb.name
            if destination.exists() and digest(destination) != digest(pdb):
                raise RuntimeError(f"private symbol filename collision: {pdb.name}")
            shutil.copy2(pdb, destination)
            collected.append(destination)
        if production and len(collected) == 1:
            raise RuntimeError("Windows production build produced no private PDB files")
    elif platform.system() == "Linux":
        for candidate in (bundle / "byo", sidecar, *analyzers):
            relative = candidate.relative_to(bundle)
            destination = symbol_root / relative.parent / f"{candidate.name}.debug"
            destination.parent.mkdir(parents=True, exist_ok=True)
            before = digest(candidate)
            for argv in (
                ["objcopy", "--only-keep-debug", str(candidate), str(destination)],
                ["strip", "--strip-unneeded", str(candidate)],
                ["objcopy", f"--add-gnu-debuglink={destination}", str(candidate)],
            ):
                native_symbol_command(argv).check_returncode()
            transformation_receipt["files"].append(
                {
                    "path": relative.as_posix(),
                    "before_sha256": before,
                    "after_sha256": digest(candidate),
                }
            )
            collected.append(destination)

    if platform.system() in {"Darwin", "Linux"}:
        for tool in tuple(transformation_receipt["tools"]):
            if platform.system() == "Linux" or tool == "dsymutil":
                native_symbol_command([tool, "--version"]).check_returncode()
            # Apple's strip exposes no version flag. Its actual resolved bytes
            # are hashed above rather than inventing a successful version probe.
        analysis_tools.write_json(
            symbol_root / "transformations.json", transformation_receipt
        )
    inventory = []
    for path in sorted(
        candidate for candidate in symbol_root.rglob("*") if candidate.is_file()
    ):
        inventory.append(
            {
                "path": path.relative_to(symbol_root).as_posix(),
                "sha256": digest(path),
                "size": path.stat().st_size,
            }
        )
    (symbol_root / "symbols.json").write_text(
        json.dumps({"schema": 1, "files": inventory}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return symbol_root


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version")
    parser.add_argument("--channel", default="development")
    parser.add_argument("--output", type=Path, default=ROOT / "release" / "dist")
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=ROOT / "release/build",
        help="Owned build scratch directory; use a short Windows path for MSVC/Nuitka",
    )
    parser.add_argument(
        "--analysis-input-dir",
        type=Path,
        default=os.environ.get("BYO_ANALYSIS_INPUT_DIR"),
        help="Directory with target-pinned local analysis archives; Linux also requires gcc-runtime inputs (no downloads)",
    )
    parser.add_argument(
        "--analysis-cmake",
        type=Path,
        help="Existing native CMake executable for the pinned Cppcheck recipe",
    )
    parser.add_argument(
        "--production",
        action="store_true",
        help="Build without development escape hatches and require manifest/platform signing",
    )
    parser.add_argument("--signing-key", type=Path)
    parser.add_argument("--key-id")
    parser.add_argument("--codesign-identity")
    parser.add_argument(
        "--prepare-platform-signing",
        action="store_true",
        help="Assemble a Windows production bundle, then stop before signed metadata",
    )
    parser.add_argument(
        "--platform-signing-complete",
        action="store_true",
        help="Require and verify Windows Authenticode signatures before finalization",
    )
    parser.add_argument(
        "--reuse-launcher",
        action="store_true",
        help="Reuse launcher/target/release/byo(.exe), for protected signing finalization only",
    )
    parser.add_argument(
        "--reuse-sidecar",
        action="store_true",
        help="Reuse an existing successful Nuitka *.dist output while rebuilding the Rust bundle",
    )
    parser.add_argument(
        "--python",
        type=Path,
        default=ROOT
        / "Firmware MCP New"
        / ".venv"
        / ("Scripts/python.exe" if os.name == "nt" else "bin/python"),
    )
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.version = release_version(args.version)
    analysis_target = analysis_tools.host_target()
    analysis_lock = analysis_tools.load_lock(target=analysis_target)
    if args.analysis_input_dir is None:
        raise RuntimeError(
            f"{analysis_target} builds require --analysis-input-dir with the pinned local archives"
        )
    if args.production and args.channel == "development":
        raise RuntimeError("production builds must use a non-development channel")
    if (args.prepare_platform_signing or args.platform_signing_complete) and (
        not args.production or platform.system() != "Windows"
    ):
        raise RuntimeError(
            "platform-signing stages are valid only for Windows production builds"
        )
    if args.prepare_platform_signing and args.platform_signing_complete:
        raise RuntimeError(
            "prepare and finalize platform-signing stages are mutually exclusive"
        )
    if args.reuse_launcher and not args.platform_signing_complete:
        raise RuntimeError(
            "--reuse-launcher is restricted to signed Windows finalization"
        )
    sources = source_provenance(args.production)
    signing: tuple[Path, str, str] | None = (
        signing_configuration(args) if args.production else None
    )
    build = args.build_dir.resolve()
    native_analysis_provenance = None
    native_analysis_stage = build / "native-analysis-stage"
    if platform.system() != "Windows":
        if native_analysis_stage.exists():
            raise RuntimeError(
                "Native analyzer scratch already exists; supply a fresh --build-dir to preserve prior evidence"
            )
        native_analysis_stage.mkdir(parents=True)
        native_analysis_provenance = analysis_native.stage_native(
            native_analysis_stage,
            args.analysis_input_dir.resolve(strict=True),
            build / "analysis-evidence",
            args.analysis_cmake,
            target=analysis_target,
        )
    if platform.system() == "Windows":
        analysis_tools.write_json(
            build / "analysis-evidence/python-build-input.json",
            validate_windows_build_python(
                args.python, ROOT / "Firmware MCP New", args.version
            ),
        )
    pack = build / "workspace.pack"
    report = build / "workspace-classification.json"
    workspace_export = build / "agent-workspace-source"
    export_clean_workspace(workspace_export)
    run(
        [
            sys.executable,
            str(ROOT / "release/scripts/compile_workspace.py"),
            "--source",
            str(workspace_export),
            "--policy",
            str(ROOT / "release/policies/workspace-partition.toml"),
            "--output",
            str(pack),
            "--report",
            str(report),
            "--version",
            args.version,
        ]
    )

    if not args.reuse_launcher:
        cargo = ["cargo", "build", "--release", "--locked"]
        cargo_environment = os.environ.copy()
        if args.production:
            cargo.append("--no-default-features")
            assert signing is not None
            cargo_environment["BYO_RELEASE_PUBLIC_KEYS"] = signing[2]
        cargo_environment["CARGO_ENCODED_RUSTFLAGS"] = remap_encoded_rustflags(
            cargo_environment
        )
        run(cargo, cwd=ROOT / "launcher", env=cargo_environment)
    cargo_target = Path(
        os.environ.get("CARGO_TARGET_DIR", str(ROOT / "launcher/target"))
    )
    if not cargo_target.is_absolute():
        cargo_target = ROOT / "launcher" / cargo_target
    launcher = cargo_target / "release" / ("byo.exe" if os.name == "nt" else "byo")
    if not launcher.is_file():
        raise RuntimeError("native Rust launcher output is missing")
    if platform.system() == "Windows":
        analysis_tools.write_json(
            build / "analysis-evidence/public-launcher-pe-closure.json",
            public_launcher_closure(launcher),
        )

    nuitka_output = build / "nuitka"
    nuitka_report = build / "nuitka-compilation-report.xml"
    nuitka_output.mkdir(parents=True, exist_ok=True)
    mcp = ROOT / "Firmware MCP New"
    if not args.reuse_sidecar:
        for stale_dist in nuitka_output.glob("*.dist"):
            shutil.rmtree(stale_dist)
        normalize_macos_libusb_install_name(args.python)
        run(
            [
                str(args.python),
                "-m",
                "nuitka",
                "--mode=standalone",
                # The user's own build command passes through the sidecar's
                # arguments, and "gcc -c" or "python -m west" is ordinary there.
                # Nuitka's development check refuses any "-c" or "-m" argument;
                # the sidecar's own parser still rejects being started with one.
                "--no-deployment-flag=self-execution",
                *(
                    []
                    if platform.system() == "Windows"
                    else ["--assume-yes-for-downloads"]
                ),
                *(
                    ["--msvc=latest", "--experimental=force-dependencies-pefile"]
                    if platform.system() == "Windows"
                    else []
                ),
                "--disable-cache=ccache",
                f"--report={nuitka_report}",
                "--report-diffable",
                f"--output-dir={nuitka_output}",
                "--output-filename=byo-mcp-sidecar",
                "--include-package=pyocd_debug_mcp",
                "--include-package=pyocd.subcommands",
                "--include-data-files=src/pyocd_debug_mcp/probe_families.json=pyocd_debug_mcp/probe_families.json",
                "src/pyocd_debug_mcp/sidecar.py",
            ],
            cwd=mcp,
            env={
                **os.environ,
                "PYTHONPATH": str(mcp / "src"),
                **(
                    {"PYTHONDONTWRITEBYTECODE": "1"}
                    if platform.system() == "Windows"
                    else {}
                ),
                "NUITKA_CACHE_DIR": str(
                    Path(tempfile.gettempdir()) / "byo-nuitka-cache"
                ),
            },
        )
    dist_candidates = sorted(nuitka_output.glob("*.dist"))
    if len(dist_candidates) != 1:
        raise RuntimeError(
            f"expected one Nuitka standalone directory, got {dist_candidates}"
        )

    bundle = args.output / f"byo-{args.version}-{platform_name()}-{architecture()}"
    signed_analysis = None
    if args.platform_signing_complete:
        signed_analysis = signed_analysis_inputs(bundle, build / "analysis-evidence")
    if bundle.exists():
        shutil.rmtree(bundle)
    (bundle / "sidecar").mkdir(parents=True)
    (bundle / "workflow").mkdir()
    shutil.copy2(launcher, bundle / launcher.name)
    for child in dist_candidates[0].iterdir():
        destination = bundle / "sidecar" / child.name
        if child.is_dir():
            shutil.copytree(child, destination)
        else:
            shutil.copy2(child, destination)
    linux_sidecar_provenance = (
        stage_linux_sidecar_zlib(bundle, build / "analysis-evidence")
        if platform.system() == "Linux"
        else None
    )
    shutil.copy2(pack, bundle / "workflow/workspace.pack")
    analysis_provenance = None
    if platform.system() == "Windows":
        if signed_analysis is not None:
            payload, analysis_provenance = signed_analysis
            for name, data in payload.items():
                path = bundle / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        else:
            analysis_provenance = analysis_tools.stage_windows(
                bundle,
                args.analysis_input_dir.resolve(strict=True),
                build / "analysis-evidence",
                args.analysis_cmake,
            )
        analysis_tools.stage_windows_native(
            bundle,
            args.python,
            nuitka_report,
            build / "analysis-evidence",
            args.platform_signing_complete,
        )
    else:
        analysis_provenance = native_analysis_provenance
        shutil.copytree(native_analysis_stage / "analysis", bundle / "analysis")

    if not nuitka_report.is_file():
        raise RuntimeError(
            "Nuitka compilation report is missing; run a fresh sidecar build"
        )
    if platform.system() == "Darwin":
        analysis_native.thin_macos_bundle(
            bundle, analysis_lock, analysis_provenance, build / "analysis-evidence"
        )
    symbol_root = collect_private_symbols(
        bundle,
        launcher,
        nuitka_output,
        nuitka_report,
        production=args.production,
    )
    if platform.system() != "Windows":
        normalize_bundle_modes(bundle, analysis_lock)

    if args.production:
        if platform.system() == "Darwin":
            if not args.codesign_identity:
                raise RuntimeError(
                    "macOS production builds require --codesign-identity"
                )
            sign_macos_files(bundle, args.codesign_identity)
        elif platform.system() == "Windows":
            if args.prepare_platform_signing:
                print(json.dumps({"prepared_bundle": str(bundle)}, sort_keys=True))
                return 0
            if not args.platform_signing_complete:
                raise RuntimeError(
                    "Windows production assembly requires prepare, protected Authenticode "
                    "signing, and finalization stages"
                )
            powershell = shutil.which("pwsh") or shutil.which("powershell")
            if not powershell:
                raise RuntimeError(
                    "PowerShell is required to verify Authenticode signatures"
                )
            run(
                [
                    powershell,
                    "-NoProfile",
                    "-NonInteractive",
                    "-File",
                    str(ROOT / "release/scripts/verify_authenticode.ps1"),
                    "-Bundle",
                    str(bundle),
                ]
            )

    files = payload_inventory(bundle)
    write_sbom(
        bundle,
        nuitka_report,
        args.version,
        files,
        analysis_provenance,
        linux_sidecar_provenance,
    )
    if os.name != "nt":
        (bundle / "sbom.cdx.json").chmod(0o644)
    toolchains = toolchain_provenance(args.python, nuitka_report)
    sbom_path = bundle / "sbom.cdx.json"
    files.append(
        {
            "path": "sbom.cdx.json",
            "sha256": digest(sbom_path),
            "size": sbom_path.stat().st_size,
            "kind": "metadata",
            "executable": False,
        }
    )
    if analysis_provenance is not None:
        analysis_tools.validate_analysis(
            files,
            lambda name: (bundle / name).read_bytes(),
            json.loads(sbom_path.read_bytes()),
            analysis_lock,
        )
        if platform.system() == "Windows":
            analysis_tools.validate_windows_native(
                files,
                lambda name: (bundle / name).read_bytes(),
                json.loads(sbom_path.read_bytes()),
                not args.production,
            )
            closure = analysis_tools.validate_pe_closure(
                files, lambda name: (bundle / name).read_bytes()
            )
            analysis_tools.write_json(
                build / "analysis-evidence/pe-closure.json", closure
            )
        else:
            closure = native_formats.validate_closure(
                analysis_lock, lambda name: (bundle / name).read_bytes()
            )
            analysis_tools.write_json(
                build / "analysis-evidence/native-closure.json", closure
            )
            bundle_closure = native_formats.validate_bundle_closure(
                files,
                lambda name: (bundle / name).read_bytes(),
                analysis_lock["platform"],
                analysis_lock["architecture"],
            )
            analysis_tools.write_json(
                build / "analysis-evidence/bundle-native-closure.json", bundle_closure
            )
        analysis_tools.write_json(
            build / "analysis-evidence/program-probes.json",
            analysis_tools.probe_programs(bundle, analysis_lock),
        )
        analysis_tools.write_json(
            build / "analysis-evidence/final-analysis.json",
            {
                "target": analysis_target,
                "source": sources,
                "lock_sha256": digest(ROOT / "release/analysis-tools.lock.json"),
                "recipe_output": analysis_provenance.get("recipe_output"),
                "files": [
                    leaf for leaf in files if leaf["path"].startswith("analysis/")
                ],
                "closure": closure,
                "actual_host": analysis_provenance.get("actual_host"),
                "symbol_transformations": (
                    json.loads((symbol_root / "transformations.json").read_bytes())
                    if (symbol_root / "transformations.json").is_file()
                    else None
                ),
            },
        )
    manifest = {
        "schema": 1,
        "product": "byo",
        "version": args.version,
        "channel": args.channel,
        "platform": platform_name(),
        "architecture": architecture(),
        "launcher_protocol": 1,
        "sidecar_protocol": 1,
        "worker_protocol": 1,
        "workflow_protocol": 1,
        "capsule_schema": 1,
        "project_state_schema": 1,
        "development_unsigned": not args.production,
        "source": sources,
        "toolchain": toolchains,
        "files": files,
    }
    (bundle / "release-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    if os.name != "nt":
        (bundle / "release-manifest.json").chmod(0o644)
    if args.production:
        assert signing is not None
        write_manifest_signature(bundle, manifest, signing[0], signing[1])
        if os.name != "nt":
            (bundle / "release-manifest.sig").chmod(0o644)

    sidecar = (
        bundle
        / "sidecar"
        / ("byo-mcp-sidecar.exe" if os.name == "nt" else "byo-mcp-sidecar")
    )
    run(
        [
            str(sidecar),
            "self-test",
            "--runtime-root",
            str(bundle),
            "--launcher-version",
            args.version,
        ],
        env={**os.environ, "BYO_SIDECAR_COMPILED": "1"},
    )

    args.output.mkdir(parents=True, exist_ok=True)
    archive_kind, archive_extension = archive_type()
    archive = args.output / f"{bundle.name}.{archive_extension}"
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    if archive_kind == "zip":
        deterministic_zip(bundle, archive, epoch)
    else:
        deterministic_tar_gz(bundle, archive, epoch)
    import verify_build_output

    verify_build_output.validate_archive(
        archive, archive_kind, bundle.name, manifest, expected_target=analysis_target
    )
    if platform.system() != "Windows":
        needles = verify_build_output.build_leak_needles(
            home=Path.home(),
            user=verify_build_output._current_user(),
            checkout_root=ROOT,
            extra=[],
        )
        if analysis_provenance:
            for command in analysis_provenance.get("commands", []):
                if command["step"] == "configure":
                    argv = command["argv"]
                    for flag in ("-S", "-B"):
                        needles.extend(
                            verify_build_output.build_leak_needles(
                                home=None,
                                user=None,
                                checkout_root=None,
                                extra=[argv[argv.index(flag) + 1]],
                            )
                        )
        findings = verify_build_output.scan_bundle_for_leaks(bundle, needles)
        if findings:
            raise RuntimeError(
                f"Native bundle leaked private build identity: {findings[:10]}"
            )
    checksums = args.output / f"{bundle.name}.sha256"
    checksums.write_text(f"{digest(archive)}  {archive.name}\n", encoding="utf-8")
    if args.production:
        assert signing is not None
        (args.output / f"{archive.name}.sig").write_bytes(
            bytes.fromhex(sign_ed25519(archive.read_bytes(), signing[0]))
        )
    print(
        json.dumps(
            {
                "bundle": str(bundle),
                "archive": str(archive),
                "archive_type": archive_kind,
                "archive_sha256": digest(archive),
                "manifest_sha256": digest(bundle / "release-manifest.json"),
                "private_symbols": str(symbol_root),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
