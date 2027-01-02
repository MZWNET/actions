#!/usr/bin/env python3
import argparse
import json
import os
import re
import subprocess
from pathlib import Path

stage_order = {"dev": 0, "alpha": 1, "beta": 2, "rc": 3}
semver_re = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-(dev|alpha|beta|rc)\.(\d+))?$")
repo_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
prerelease_stage_re = re.compile(r"^(dev|alpha|a|beta|b|rc)(?:\.?(\d+))?(?:[.-].*)?$", re.I)
prerelease_stage_bases = {
    "dev": 100,
    "alpha": 200,
    "a": 200,
    "beta": 300,
    "b": 300,
    "rc": 400,
}


def replace_once(text: str, old: str, new: str, path: Path) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence of anchor in {path}, found {count}: {old!r}")
    return text.replace(old, new, 1)


def semver_key(ver: str):
    match = semver_re.match(ver)
    if not match:
        raise RuntimeError(f"Unsupported version format: {ver}")
    major, minor, patch, stage, num = match.groups()
    if not stage:
        return (int(major), int(minor), int(patch), 1, 0, 0)
    return (int(major), int(minor), int(patch), 0, stage_order[stage], int(num))


def compute_version_code(semver: str, upstream_version_code: int) -> int:
    # Derive VERSION_CODE from Hiddify SemVer so releases sharing an upstream SFA commit stay monotonic
    base_part, sep, pre_part = semver.partition("-")
    parts = base_part.split(".")
    if len(parts) != 3 or not all(part.isascii() and part.isdigit() for part in parts):
        raise RuntimeError(f"Invalid SemVer base triplet: {base_part}")
    major, minor, patch = (int(part) for part in parts)
    if not (0 <= major <= 200 and 0 <= minor <= 99 and 0 <= patch <= 99):
        raise RuntimeError(f"SemVer numbers out of VERSION_CODE range: {semver}")
    if not sep:
        stage_offset = 999
    else:
        stage_match = prerelease_stage_re.match(pre_part)
        if stage_match:
            stage = stage_match.group(1).lower()
            num = int(stage_match.group(2) or 0)
            stage_offset = prerelease_stage_bases[stage] + min(num, 99)
        else:
            num_match = re.search(r"\d+", pre_part)
            num = int(num_match.group(0)) if num_match else 0
            stage_offset = 500 + min(num, 498)
    version_code = major * 10_000_000 + minor * 100_000 + patch * 1_000 + stage_offset
    if not (upstream_version_code < version_code <= 2_147_483_647):
        raise RuntimeError(
            f"Computed VERSION_CODE {version_code} must be in "
            f"({upstream_version_code}, 2147483647] for {semver}"
        )
    return version_code


def select_rev() -> None:
    core_base_version = os.environ["CORE_BASE_VERSION"]
    text = Path("../hiddify-sing-box/experimental/libbox/platform.go").read_text(encoding="utf-8")
    match = re.search(r"type PlatformInterface interface \{(.*?)\n\}", text, re.S)
    if not match:
        raise RuntimeError("PlatformInterface interface not found")
    go_methods = {m.lower() for m in re.findall(r"^\s*([A-Za-z0-9_]+)\s*\(", match.group(1), re.M)}
    # Hiddify adds SystemCertificates on top of upstream SFA; stripped before building libbox.aar
    go_methods.discard("systemcertificates")
    has_ffi = Path("../hiddify-sing-box/experimental/libbox/ffi.json").is_file()
    has_redirect_packet_fd = "RedirectPacketFileDescriptor(" in text
    taildrop_go = Path("../hiddify-sing-box/experimental/libbox/command_types_taildrop.go")
    has_pull_taildrop = taildrop_go.is_file() and "ReadChunk(" in taildrop_go.read_text(encoding="utf-8")

    ignore_overrides = {
        "onstartcommand",
        "onbind",
        "ondestroy",
        "onrevoke",
        "onneighbortableupdated",
    }
    files = [
        "app/src/main/java/io/nekohasekai/sfa/bg/PlatformInterfaceWrapper.kt",
        "app/src/main/java/io/nekohasekai/sfa/bg/VPNService.kt",
        "app/src/main/java/io/nekohasekai/sfa/bg/ProxyService.kt",
    ]
    taildrop_path = "app/src/main/java/io/nekohasekai/sfa/compose/screen/tools/TaildropSendManager.kt"

    cat_file = subprocess.Popen(
        ["git", "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    cat_stdin = cat_file.stdin
    cat_stdout = cat_file.stdout

    def git_show(rev: str, path: str):
        cat_stdin.write(f"{rev}:{path}\n".encode())
        cat_stdin.flush()
        parts = cat_stdout.readline().decode().split()
        if len(parts) != 3:
            return None
        body = cat_stdout.read(int(parts[2]) + 1)
        if parts[1] != "blob":
            return None
        return body[:-1].decode("utf-8")

    revs = subprocess.check_output(["git", "rev-list", "HEAD"], text=True).splitlines()
    fallback_rev = None
    exact_version_rev = None
    try:
        for rev in revs:
            contents = []
            for path in files:
                content = git_show(rev, path)
                if content is None:
                    break
                contents.append(content)
            if len(contents) != len(files):
                if fallback_rev is not None:
                    break
                continue
            wrapper_kt, *_ = contents
            uses_ffi = "InterfaceUpdateListenerRef" in wrapper_kt
            sfa_methods = {
                m.lower()
                for m in re.findall(r"^    override fun ([A-Za-z0-9_]+)\s*\(", "\n".join(contents), re.M)
            } - ignore_overrides
            if uses_ffi != has_ffi or sfa_methods != go_methods:
                if fallback_rev is not None:
                    break
                continue
            if ("redirectPacketFileDescriptor(" in wrapper_kt) != has_redirect_packet_fd:
                continue
            taildrop_kt = git_show(rev, taildrop_path)
            if taildrop_kt is not None and ("fun readChunk(" in taildrop_kt) != has_pull_taildrop:
                continue
            if fallback_rev is None:
                fallback_rev = rev
            ver_props = git_show(rev, "version.properties") or ""
            rev_version = ""
            for line in ver_props.splitlines():
                if line.startswith("VERSION_NAME="):
                    rev_version = line.split("=", 1)[1].strip().removeprefix("v")
                    break
            if rev_version == core_base_version:
                # Post-release commits keep VERSION_NAME until the next bump, so keep walking to the oldest match
                exact_version_rev = rev
            elif exact_version_rev is not None:
                break
    finally:
        cat_stdin.close()
        cat_file.wait()

    matched_rev = exact_version_rev or fallback_rev
    if not matched_rev:
        raise RuntimeError(
            f"No compatible sing-box-for-android revision found (has_ffi={has_ffi}, methods={sorted(go_methods)})"
        )
    print(matched_rev)


def prepare() -> None:
    semver = os.environ["SEMVER"]
    core_base_version = os.environ["CORE_BASE_VERSION"]
    repo = os.environ["REPO"]
    if not repo_re.match(repo):
        raise RuntimeError(f"Invalid repository identifier: {repo}")

    ver_path = Path("version.properties")
    upstream_version_code = None
    sfa_version = ""
    raw_lines = ver_path.read_text(encoding="utf-8").splitlines()
    for line in raw_lines:
        if line.startswith("VERSION_CODE="):
            upstream_version_code = int(line.split("=", 1)[1].strip())
        elif line.startswith("VERSION_NAME="):
            sfa_version = line.split("=", 1)[1].strip().removeprefix("v")
    if upstream_version_code is None:
        raise RuntimeError(f"VERSION_CODE not found in {ver_path}")
    if not sfa_version:
        raise RuntimeError(f"VERSION_NAME not found in {ver_path}")

    # Upstream rebases dev onto main and drops prior prerelease bump commits
    if semver_key(sfa_version) < semver_key(core_base_version):
        sfa_version = core_base_version
    app_version = f"{sfa_version}-hiddify-{semver}"
    version_code = compute_version_code(semver, upstream_version_code)

    ver_lines = []
    for line in raw_lines:
        if line.startswith("VERSION_CODE="):
            ver_lines.append(f"VERSION_CODE={version_code}")
        elif line.startswith("VERSION_NAME="):
            ver_lines.append(f"VERSION_NAME={app_version}")
        else:
            ver_lines.append(line)
    ver_path.write_text("\n".join(ver_lines) + "\n", encoding="utf-8")

    Path("SFA-version-metadata.json").write_text(
        json.dumps({"version_code": version_code, "version_name": app_version}, indent=2) + "\n",
        encoding="utf-8",
    )

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"sfa_version={sfa_version}\napp_version={app_version}\nversion_code={version_code}\n")

    kts = Path("app/build.gradle.kts")
    gradle_file = kts if kts.is_file() else Path("app/build.gradle")
    gradle_text = gradle_file.read_text(encoding="utf-8")
    gradle_text = re.sub(r"\bisUniversalApk\s*=\s*true\b", "isUniversalApk = false", gradle_text)
    gradle_text = re.sub(r"\buniversalApk\s+true\b", "universalApk false", gradle_text)
    gradle_text = gradle_text.replace(
        'include("armeabi-v7a", "arm64-v8a", "x86", "x86_64")',
        'include("arm64-v8a")',
    )
    gradle_text = gradle_text.replace(
        'include "armeabi-v7a", "arm64-v8a", "x86", "x86_64"',
        'include "arm64-v8a"',
    )
    if 'include("arm64-v8a")' not in gradle_text and 'include "arm64-v8a"' not in gradle_text:
        raise RuntimeError(f"Failed to restrict ABI splits to arm64-v8a in {gradle_file}")
    gradle_file.write_text(gradle_text, encoding="utf-8")

    # Opt out of Android 16+ predictive back dispatch so NavHost keeps horizontal slide transitions
    manifest_file = Path("app/src/main/AndroidManifest.xml")
    manifest_text = manifest_file.read_text(encoding="utf-8")
    if "android:enableOnBackInvokedCallback" not in manifest_text:
        manifest_text = re.sub(
            r"(<application\b)",
            r'\1\n        android:enableOnBackInvokedCallback="false"',
            manifest_text,
            count=1,
        )
        manifest_text = re.sub(
            r'(<application\b[^>]*?\btools:targetApi=)"31"',
            r'\1"33"',
            manifest_text,
            count=1,
            flags=re.S,
        )
    if 'android:enableOnBackInvokedCallback="false"' not in manifest_text:
        raise RuntimeError(f"Failed to set enableOnBackInvokedCallback in {manifest_file}")
    manifest_file.write_text(manifest_text, encoding="utf-8")

    checker_path = Path("app/src/github/java/io/nekohasekai/sfa/vendor/GitHubUpdateChecker.kt")
    checker_text = checker_path.read_text(encoding="utf-8")
    checker_text = replace_once(
        checker_text,
        'private const val RELEASES_URL = "https://api.github.com/repos/SagerNet/sing-box/releases"',
        f'private const val RELEASES_URL = "https://api.github.com/repos/{repo}/releases"',
        checker_path,
    )
    checker_text = replace_once(
        checker_text,
        '            request.setURL(\n'
        '                when (track) {\n'
        '                    UpdateTrack.STABLE -> "$RELEASES_URL/latest"\n'
        '                    UpdateTrack.BETA -> "$RELEASES_URL?per_page=3"\n'
        '                },\n'
        '            )',
        # Other workflows share this repo's releases feed, so request the 100-item API max
        '            request.setURL("$RELEASES_URL?per_page=100")',
        checker_path,
    )
    old_select = (
        '        val releases = when (track) {\n'
        '            UpdateTrack.STABLE -> listOf(json.decodeFromString<GitHubRelease>(content))\n'
        '            UpdateTrack.BETA -> json.decodeFromString<List<GitHubRelease>>(content)\n'
        '        }\n'
        '        val release = releases.filter { !it.draft }.reduceOrNull { best, candidate ->\n'
        '            if (compareSemver(candidate.version, best.version)) candidate else best\n'
        '        } ?: return null\n'
        '        if (!compareSemver(release.version, BuildConfig.VERSION_NAME)) {\n'
        '            return null\n'
        '        }\n'
        '        val metadata = downloadMetadata(release) ?: return null\n'
        '\n'
        '        val isLegacy = Build.VERSION.SDK_INT < Build.VERSION_CODES.M\n'
        '        val apkAsset = release.assets.find { asset ->\n'
        '            asset.name.endsWith(".apk") &&\n'
        '                !asset.name.contains("play") &&\n'
        '                asset.name.contains("legacy-android-5") == isLegacy\n'
        '        }\n'
        '\n'
        '        return UpdateInfo(\n'
        '            versionCode = metadata.versionCode,\n'
        '            versionName = release.version,\n'
        '            downloadUrl = apkAsset?.browserDownloadUrl ?: release.htmlUrl,\n'
        '            releaseUrl = release.htmlUrl,\n'
        '            releaseNotes = release.body,\n'
        '            isPrerelease = release.prerelease,\n'
        '            fileSize = apkAsset?.size ?: 0,\n'
        '        )'
    )
    new_select = (
        '        val releases = json.decodeFromString<List<GitHubRelease>>(content)\n'
        '        fun findApkAsset(candidate: GitHubRelease): GitHubAsset? {\n'
        '            for (abi in Build.SUPPORTED_ABIS) {\n'
        '                candidate.assets.find { it.name == "SFA-${candidate.version}-$abi.apk" }?.let { return it }\n'
        '            }\n'
        '            return candidate.assets.find {\n'
        '                it.name == "SFA-${candidate.version}-universal.apk" ||\n'
        '                    it.name == "SFA-${candidate.version}.apk"\n'
        '            }\n'
        '        }\n'
        '        val (release, apkAsset) = releases.mapNotNull { candidate ->\n'
        '            if (candidate.draft ||\n'
        '                !candidate.tagName.startsWith("sfa-v") ||\n'
        '                (track != UpdateTrack.BETA && candidate.prerelease) ||\n'
        '                candidate.assets.none { it.name == METADATA_FILENAME }\n'
        '            ) {\n'
        '                return@mapNotNull null\n'
        '            }\n'
        '            findApkAsset(candidate)?.let { candidate to it }\n'
        '        }.reduceOrNull { best, candidate ->\n'
        '            if (compareSemver(candidate.first.version, best.first.version)) candidate else best\n'
        '        } ?: return null\n'
        '        if (!compareSemver(release.version, BuildConfig.VERSION_NAME)) {\n'
        '            return null\n'
        '        }\n'
        '        val metadata = downloadMetadata(release) ?: return null\n'
        '        if (metadata.versionCode <= BuildConfig.VERSION_CODE) {\n'
        '            return null\n'
        '        }\n'
        '\n'
        '        return UpdateInfo(\n'
        '            versionCode = metadata.versionCode,\n'
        '            versionName = release.version,\n'
        '            downloadUrl = apkAsset.browserDownloadUrl,\n'
        '            releaseUrl = release.htmlUrl,\n'
        '            releaseNotes = release.body,\n'
        '            isPrerelease = release.prerelease,\n'
        '            fileSize = apkAsset.size,\n'
        '        )'
    )
    checker_text = replace_once(checker_text, old_select, new_select, checker_path)
    checker_text = replace_once(
        checker_text,
        'val version: String get() = tagName.removePrefix("v")',
        'val version: String get() = tagName.removePrefix("sfa-v")',
        checker_path,
    )
    checker_path.write_text(checker_text, encoding="utf-8")

    settings_path = Path("app/src/main/java/io/nekohasekai/sfa/database/Settings.kt")
    settings_text = settings_path.read_text(encoding="utf-8")
    settings_text = replace_once(
        settings_text,
        '        val versionName = BuildConfig.VERSION_NAME.lowercase()\n'
        '        if (versionName.contains("-alpha") ||\n'
        '            versionName.contains("-beta") ||\n'
        '            versionName.contains("-rc")\n'
        '        ) {',
        '        val versionName = BuildConfig.VERSION_NAME.substringAfter("-hiddify-", BuildConfig.VERSION_NAME).substringBefore("+")\n'
        '        if (versionName.contains("-")) {',
        settings_path,
    )
    settings_path.write_text(settings_text, encoding="utf-8")

    vendor_path = Path("app/src/other/java/io/nekohasekai/sfa/vendor/Vendor.kt")
    vendor_text = vendor_path.read_text(encoding="utf-8")
    vendor_text = replace_once(vendor_text, "import io.nekohasekai.sfa.Application\n", "", vendor_path)
    vendor_text = replace_once(vendor_text, "import io.nekohasekai.sfa.update.checkFDroidUpdate\n", "", vendor_path)
    vendor_text = replace_once(
        vendor_text,
        "    override val updateSources = listOf(UpdateSource.GITHUB, UpdateSource.FDROID)\n"
        "\n"
        "    override fun checkUpdateAsync(): UpdateInfo? = when (UpdateSource.fromString(Settings.updateSource)) {\n"
        "        UpdateSource.FDROID -> checkFDroidUpdate(Application.application)\n"
        "        UpdateSource.GITHUB -> {\n"
        "            val track = UpdateTrack.fromString(Settings.updateTrack)\n"
        "            GitHubUpdateChecker().use { checker ->\n"
        "                checker.checkUpdate(track, Settings.githubToken)\n"
        "            }\n"
        "        }\n"
        "    }",
        "    override val updateSources = listOf(UpdateSource.GITHUB)\n"
        "\n"
        "    override fun checkUpdateAsync(): UpdateInfo? {\n"
        "        val track = UpdateTrack.fromString(Settings.updateTrack)\n"
        "        return GitHubUpdateChecker().use { checker ->\n"
        "            checker.checkUpdate(track, Settings.githubToken)\n"
        "        }\n"
        "    }",
        vendor_path,
    )
    vendor_path.write_text(vendor_text, encoding="utf-8")

    worker_path = Path("app/src/github/java/io/nekohasekai/sfa/vendor/UpdateWorker.kt")
    worker_text = worker_path.read_text(encoding="utf-8")
    worker_text = replace_once(worker_text, "import io.nekohasekai.sfa.update.UpdateSource\n", "", worker_path)
    worker_text = replace_once(worker_text, "import io.nekohasekai.sfa.update.checkFDroidUpdate\n", "", worker_path)
    worker_text = replace_once(
        worker_text,
        "            val updateInfo = when (UpdateSource.fromString(Settings.updateSource)) {\n"
        "                UpdateSource.FDROID -> checkFDroidUpdate(appContext)\n"
        "                UpdateSource.GITHUB -> {\n"
        "                    val track = UpdateTrack.fromString(Settings.updateTrack)\n"
        "                    GitHubUpdateChecker().use { it.checkUpdate(track, Settings.githubToken) }\n"
        "                }\n"
        "            }",
        "            val track = UpdateTrack.fromString(Settings.updateTrack)\n"
        "            val updateInfo = GitHubUpdateChecker().use { it.checkUpdate(track, Settings.githubToken) }",
        worker_path,
    )
    worker_path.write_text(worker_text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Select and patch sing-box-for-android")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("select-rev")
    subparsers.add_parser("prepare")
    args = parser.parse_args()
    if args.command == "select-rev":
        select_rev()
    elif args.command == "prepare":
        prepare()


if __name__ == "__main__":
    main()
