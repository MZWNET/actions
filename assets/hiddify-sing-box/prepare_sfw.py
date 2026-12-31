#!/usr/bin/env python3
import argparse
import os
import re
import subprocess
from pathlib import Path

stage_order = {"dev": 0, "alpha": 1, "beta": 2, "rc": 3}
semver_re = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-(dev|alpha|beta|rc)\.(\d+))?$")
repo_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
version_tag_re = re.compile(r"<Version>([^<]+)</Version>")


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


def select_rev() -> None:
    core_base_version = os.environ["CORE_BASE_VERSION"]
    libbox_dir = Path("../hiddify-sing-box/experimental/libbox")
    has_unified_vpn = (libbox_dir / "command_types_vpn.go").is_file()
    taildrop_go = libbox_dir / "command_types_taildrop.go"
    has_pull_taildrop = taildrop_go.is_file() and "ReadChunk(" in taildrop_go.read_text(encoding="utf-8")
    has_netbird = any(
        "NetBird" in go_file.read_text(encoding="utf-8")
        for go_file in libbox_dir.glob("*.go")
        if not go_file.name.endswith("_test.go")
    )

    client_reports_go = libbox_dir / "command_client_reports.go"
    if not client_reports_go.is_file():
        raise RuntimeError(
            "hiddify-sing-box revision predates desktop libbox support "
            "(missing experimental/libbox/command_client_reports.go)"
        )
    core_has_report_subtype = "Subtype" in client_reports_go.read_text(encoding="utf-8")

    required_files = [
        "Directory.Build.props",
        "SFW/Tools/Tunnels.cs",
        "SFW/Tools/Taildrop.cs",
        "SFW/Tools/Reports.cs",
    ]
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
            for path in required_files:
                content = git_show(rev, path)
                if content is None:
                    break
                contents.append(content)
            if len(contents) != len(required_files):
                if fallback_rev is not None:
                    break
                continue
            props, tunnels_cs, taildrop_cs, reports_cs = contents
            rev_has_netbird = git_show(rev, "SFW/Tools/NetBird.cs") is not None
            rev_has_pull_taildrop = "SendTaildropFilesAsync(" in taildrop_cs
            rev_has_unified_vpn = "VPNEndpointStatus" in tunnels_cs
            rev_has_report_subtype = "Entry.Subtype" in reports_cs
            if (
                rev_has_netbird != has_netbird
                or rev_has_pull_taildrop != has_pull_taildrop
                or rev_has_unified_vpn != has_unified_vpn
                or (core_has_report_subtype and not rev_has_report_subtype)
            ):
                if fallback_rev is not None:
                    break
                continue
            if fallback_rev is None:
                fallback_rev = rev
            ver_match = version_tag_re.search(props)
            rev_version = ver_match.group(1).strip().removeprefix("v") if ver_match else ""
            if rev_version == core_base_version:
                # Post-release commits keep <Version> until the next bump, so keep walking to the oldest match
                exact_version_rev = rev
            elif exact_version_rev is not None:
                break
    finally:
        cat_stdin.close()
        cat_file.wait()

    matched_rev = exact_version_rev or fallback_rev
    if not matched_rev:
        raise RuntimeError(
            "No compatible sing-box-for-windows revision found "
            f"(has_unified_vpn={has_unified_vpn}, has_pull_taildrop={has_pull_taildrop}, has_netbird={has_netbird})"
        )
    print(matched_rev)


def prepare() -> None:
    semver = os.environ["SEMVER"]
    core_base_version = os.environ["CORE_BASE_VERSION"]
    repo = os.environ["REPO"]
    if not repo_re.match(repo):
        raise RuntimeError(f"Invalid repository identifier: {repo}")

    props_path = Path("Directory.Build.props")
    props_text = props_path.read_text(encoding="utf-8")
    ver_match = version_tag_re.search(props_text)
    if not ver_match:
        raise RuntimeError(f"<Version> not found in {props_path}")
    sfw_version = ver_match.group(1).strip().removeprefix("v")
    if semver_key(sfw_version) < semver_key(core_base_version):
        sfw_version = core_base_version
    app_version = f"{sfw_version}-hiddify-{semver}"
    base_triplet = sfw_version.split("-", 1)[0]
    if not re.match(r"^\d+\.\d+\.\d+$", base_triplet):
        raise RuntimeError(f"Invalid base version triplet: {base_triplet}")
    file_version = f"{base_triplet}.0"

    props_text = replace_once(
        props_text,
        f"<Version>{ver_match.group(1)}</Version>",
        f"<Version>{app_version}</Version>",
        props_path,
    )
    if "wintun.dll" not in props_text:
        cronet_entry = (
            '    <Content Include="$(CronetPath)" Link="libcronet.dll" '
            'CopyToOutputDirectory="PreserveNewest" CopyToPublishDirectory="PreserveNewest" />'
        )
        wintun_entry = (
            '\n    <Content Include="$(NativeRoot)\\wintun.dll" Link="wintun.dll" '
            'CopyToOutputDirectory="PreserveNewest" CopyToPublishDirectory="PreserveNewest" />'
        )
        props_text = replace_once(props_text, cronet_entry, cronet_entry + wintun_entry, props_path)
    props_path.write_text(props_text, encoding="utf-8")

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"sfw_version={sfw_version}\napp_version={app_version}\nfile_version={file_version}\n")

    update_info_path = Path("SFW/Updates/UpdateInfo.cs")
    update_text = update_info_path.read_text(encoding="utf-8")
    update_text = replace_once(
        update_text,
        'private const string Api = "https://api.github.com/repos/SagerNet/sing-box/releases";',
        f'private const string Api = "https://api.github.com/repos/{repo}/releases";',
        update_info_path,
    )
    update_text = replace_once(
        update_text,
        "internal static readonly bool Prerelease = CurrentVersion.Split('+')[0].Contains('-');",
        'internal static readonly bool Prerelease = (CurrentVersion.Split(\'+\')[0] is var v && v.IndexOf("-hiddify-", StringComparison.Ordinal) is var idx and >= 0 ? v[(idx + 9)..] : v).Contains(\'-\');',
        update_info_path,
    )
    update_text = replace_once(
        update_text,
        'using var request = Request(Api + (beta ? "?per_page=3" : "/latest"));',
        # Other workflows share this repo's releases feed (~50+ combined releases), so request the 100-item API max
        'using var request = Request(Api + "?per_page=100");',
        update_info_path,
    )
    update_text = replace_once(
        update_text,
        "var version = tag.StartsWith('v') ? tag[1..] : tag;",
        'if (!tag.StartsWith("sfw-v", StringComparison.Ordinal)) return;\n            var version = tag[5..];',
        update_info_path,
    )
    update_text = replace_once(
        update_text,
        "if (beta)\n        {\n            foreach (var release in body.RootElement.EnumerateArray()) Consider(release);\n        }\n        else Consider(body.RootElement);",
        "foreach (var release in body.RootElement.EnumerateArray()) Consider(release);",
        update_info_path,
    )
    update_info_path.write_text(update_text, encoding="utf-8")

    sign_ps1_path = Path("Sign.ps1")
    sign_text = sign_ps1_path.read_text(encoding="utf-8")
    old_sign = "& $signTool.FullName sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f $certificate @password @args\nexit $LASTEXITCODE"
    new_sign = (
        "$signed = $false\n"
        "foreach ($ts in @('http://timestamp.digicert.com', 'http://timestamp.acs.microsoft.com', 'http://timestamp.sectigo.com')) {\n"
        "    & $signTool.FullName sign /fd SHA256 /tr $ts /td SHA256 /f $certificate @password @args\n"
        "    if ($LASTEXITCODE -eq 0) {\n"
        "        $signed = $true\n"
        "        break\n"
        "    }\n"
        "}\n"
        "if (!$signed) {\n"
        "    & $signTool.FullName sign /fd SHA256 /f $certificate @password @args\n"
        "}\n"
        "exit $LASTEXITCODE"
    )
    sign_text = replace_once(sign_text, old_sign, new_sign, sign_ps1_path)
    sign_ps1_path.write_text(sign_text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Select and patch sing-box-for-windows")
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
