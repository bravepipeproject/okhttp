#!/usr/bin/env python3
# License: GPL_v3
# Author: evermind
# Version: 2.0.0
#
# Changelog:
# - v1.0.0 (20250808):
#   * Initial version
# - v1.1.0 (20250904):
#   * Added options --clean-m2 --overwrite
#   * Added option --custom-tag to override git tag detection
# - v1.1.1 (20260123):
#   * drop {build,settings}.gradle and use {build,settings}.build.kts
#   * only change files if not already updated
#   * also set isFailOnError = false for task Javadoc in build.gradle.kts
# - v1.1.2 (20260525):
#   * adjust to publishReleasePublicationToMavenLocal and mavenGroupId
#     used by NewPipeExtractor extractor/build.gradle.kts upstream
#   * add --custom-task to eg specifiy alternative to
#     publishReleasePublicationToMavenLocal eg.: publishToMavenLocal
# - v2.0.0 (20261218):
#   * generalized: supports Gradle and Maven projects
#   * every project specific value can be overridden on the command line
#     (--build-tool, --version, --group, --projects, --publish-task,
#      --maven-goal, --m2-repo, --output-repo, ...)
#   * Maven mode updates the version in all pom.xml files and runs
#     "mvn install" (or another goal) with an explicit local repository
#   * added --dry-run, --skip-tests, --maven-arg, --maven-profile

"""
Automates version updates and local Maven publishing for multi-module
projects, either Gradle or Maven based.

It was written for BravePipeExtractor (Gradle) and is also used for the
OkHttp 3.12.x KitKat fork (Maven). Published artifacts are collected in a
dedicated local repository so they can be pushed to a custom Maven repo
(see https://github.com/bravepipeproject/maven-repo) instead of relying on
jitpack.io.

Features:
- Detects Gradle (build.gradle.kts) or Maven (pom.xml), override with
  --build-tool.
- Uses --version, --custom-tag or the current Git tag as the version.
- Gradle mode: updates version, root project name and module mavenGroupId,
  and disables Javadoc fail-on-error.
- Maven mode: rewrites the project version in every pom.xml.
- Can publish into an isolated repository (default) or the current
  ~/.m2/repository (--write-to-current-m2), with a backup/restore of the
  existing repository and a tarball of the result in isolated mode.
- Prints the artifacts that were published.

Examples:
  # BravePipeExtractor (Gradle), as used by local-maven.yml
  ./scripts/brave-maven-repo.py --build-tool gradle \
      --version v0.26.3-2.3.7 --group com.github.bravepipeproject \
      --projects extractor --no-tarball --write-to-current-m2

  # OkHttp KitKat fork (Maven)
  ./scripts/brave-maven-repo.py --build-tool maven \
      --version 3.12.13.1-unofficial --group com.github.evermind-zz.okhttp3 \
      --skip-tests --no-tarball --write-to-current-m2 --m2-repo /tmp/okhttp-m2
"""

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from threading import Lock

# Defaults. Every value can be overridden on the command line.
DEFAULT_BUILD_FILE = Path("build.gradle.kts")
DEFAULT_MODULE_BUILD_FILE = Path("extractor/build.gradle.kts")
DEFAULT_SETTINGS_FILE = Path("settings.gradle.kts")
DEFAULT_GRADLE_BIN = "./gradlew"
DEFAULT_MAVEN_BIN = "mvn"
DEFAULT_OUTPUT_REPO = "/tmp/local-maven-publish-repo"
DEFAULT_PROJECTS = ["extractor"]
DEFAULT_PROJECT_GROUP = "com.github.bravepipeproject"
DEFAULT_ROOT_PROJECT_NAME = "BravePipeExtractor"
DEFAULT_PUBLISH_TASK = "publishReleasePublicationToMavenLocal"
DEFAULT_MAVEN_GOAL = "install"
DAEMON_PID_FILE = ".gradle-daemon-pid"

ARGS = None
M2_REPO = Path.home() / ".m2" / "repository"
M2_BACKUP = None
OUTPUT_REPO = Path(DEFAULT_OUTPUT_REPO)

cleanup_lock = Lock()
cleanup_done = False


def log(message):
    print(message, flush=True)


def run(command, cwd=None):
    """Runs a command, printing it first. Returns the exit code."""
    printable = " ".join(str(part) for part in command)
    log(f"▶  {printable}")
    if ARGS and ARGS.dry_run:
        return 0
    return subprocess.run(command, cwd=cwd).returncode


def get_version():
    if ARGS and ARGS.version:
        log(f"🏷  Using version from CLI: {ARGS.version}")
        return ARGS.version
    try:
        return subprocess.check_output(
            ["git", "describe", "--tags", "--abbrev=0"], text=True).strip()
    except subprocess.CalledProcessError:
        raise RuntimeError("❌ Could not determine current Git tag (and no --version provided).")


def detect_build_tool():
    if ARGS.build_tool != "auto":
        return ARGS.build_tool
    if (ARGS.pom_root / "pom.xml").exists():
        return "maven"
    if ARGS.build_file.exists():
        return "gradle"
    raise RuntimeError(
        f"❌ Cannot detect the build tool: no pom.xml in {ARGS.pom_root} and no {ARGS.build_file}.")


def replace_once(path, pattern, replacement, description, required=True):
    content = path.read_text()
    if replacement in content:
        log(f"✔ Already updated {path} with {description}")
        return
    new_content, count = re.subn(pattern, replacement, content, count=1)
    if count == 0:
        if required:
            raise RuntimeError(f"❌ Could not find {description} in {path}")
        log(f"ℹ️  Skipping {description}: not found in {path}")
        return
    if ARGS.dry_run:
        log(f"○ Would update {path} with {description}")
        return
    path.write_text(new_content)
    log(f"✔ Updated {path} with {description}")


def update_gradle_version(version):
    replace_once(ARGS.build_file, r"version\s*=\s*['\"].*?['\"]",
        f'version = "{version}"', f'version "{version}"')


def update_gradle_javadoc():
    replace_once(ARGS.build_file,
        r"(tasks\.withType<Javadoc>\(\)\.configureEach\s*\{\s*)",
        r"\1    isFailOnError = false\n", "isFailOnError = false for Javadoc", required=False)


def update_gradle_settings():
    if not ARGS.settings_file.exists():
        log(f"ℹ️  Skipping missing {ARGS.settings_file}")
        return
    replace_once(ARGS.settings_file, r"(rootProject\.name\s*=\s*)['\"].*?['\"]",
        f'\\1"{ARGS.root_project_name}"',
        f'rootProject.name = "{ARGS.root_project_name}"')


def update_gradle_group():
    if not ARGS.module_build_file.exists():
        log(f"ℹ️  Skipping missing {ARGS.module_build_file}")
        return
    replace_once(ARGS.module_build_file, r"val mavenGroupId\s*=\s*['\"].*?['\"]",
        f'val mavenGroupId = "{ARGS.group}"', f'mavenGroupId = "{ARGS.group}"', required=False)


def read_maven_version(pom_root):
    content = (pom_root / "pom.xml").read_text()
    content_without_parent = re.sub(r"<parent>.*?</parent>", "", content, flags=re.S)
    match = re.search(r"<version>([^<]+)</version>", content_without_parent)
    if not match:
        raise RuntimeError(f"❌ Could not find the project version in {pom_root / 'pom.xml'}")
    return match.group(1)


def update_maven_versions(version):
    pom_root = ARGS.pom_root
    old_version = read_maven_version(pom_root)
    if old_version == version:
        log(f"✔ Already using version {version}")
        return
    old = f"<version>{old_version}</version>"
    new = f"<version>{version}</version>"
    changed = 0
    for pom in sorted(pom_root.rglob("pom.xml")):
        if "target" in pom.parts:
            continue
        content = pom.read_text()
        if old not in content:
            continue
        if not ARGS.dry_run:
            pom.write_text(content.replace(old, new))
        changed += 1
    action = "Would update" if ARGS.dry_run else "Updated"
    log(f"✔ {action} {changed} pom.xml file(s) from {old_version} to {version}")


def start_gradle_daemon():
    if ARGS.dry_run:
        log("○ Would start the Gradle daemon")
        return
    log("⚙️  Starting Gradle daemon...")
    if run([ARGS.gradle_bin, "--daemon", "help"]) != 0:
        raise RuntimeError("❌ Failed to start the Gradle daemon")
    time.sleep(2)

    output = subprocess.check_output([ARGS.gradle_bin, "--status"], text=True)
    daemons = re.findall(r"^\s*PID\s+(\d+)", output, re.MULTILINE)
    if daemons:
        daemon_pid = daemons[-1]
        Path(DAEMON_PID_FILE).write_text(daemon_pid)
        log(f"🟢 Gradle daemon started (PID: {daemon_pid})")
    else:
        log("⚠️  Could not determine Gradle daemon PID.")


def stop_own_gradle_daemon():
    if Path(DAEMON_PID_FILE).exists():
        daemon_pid = Path(DAEMON_PID_FILE).read_text().strip()
        log(f"🛑 Stopping Gradle daemon with PID: {daemon_pid}")
        run([ARGS.gradle_bin, "--stop"])
        Path(DAEMON_PID_FILE).unlink(missing_ok=True)


def backup_m2_repo(clean=False):
    if M2_REPO.exists():
        if clean:
            log(f"⚠️  Deleting existing {M2_REPO}")
            shutil.rmtree(M2_REPO)
        else:
            log(f"📁 Moving existing {M2_REPO} to {M2_BACKUP}")
            shutil.move(str(M2_REPO), str(M2_BACKUP))
    M2_REPO.mkdir(parents=True, exist_ok=True)


def restore_m2_repo():
    if not OUTPUT_REPO.exists():
        log(f"📦 Moving published artifacts to {OUTPUT_REPO}")
        shutil.move(str(M2_REPO), str(OUTPUT_REPO))
    if M2_BACKUP and M2_BACKUP.exists():
        if not M2_REPO.exists():
            log(f"🔄 Restoring original Maven repository from {M2_BACKUP}")
            shutil.move(str(M2_BACKUP), str(M2_REPO))
        else:
            log(f"❌ Error: {M2_REPO} already exists. Cannot restore from {M2_BACKUP}")
    else:
        log("ℹ️  No original Maven repo backup found – skipping restore")


def publish_gradle():
    for project in ARGS.projects:
        log(f"🚀 Publishing {project} ...")
        prefix = f":{project}" if project else ""
        if run([ARGS.gradle_bin, f"{prefix}:{ARGS.publish_task}", "--stacktrace"]) != 0:
            raise RuntimeError(f"❌ Failed to publish {project}")


def publish_maven():
    command = [ARGS.maven_bin, "-B", f"-Dmaven.repo.local={M2_REPO}"]
    for profile in ARGS.maven_profile:
        command.append(f"-P{profile}")
    if ARGS.skip_tests:
        command.append("-DskipTests")
    command.extend(ARGS.maven_arg)
    command.append(ARGS.maven_goal)

    log(f"🚀 Publishing Maven project from {ARGS.pom_root} ...")
    if run(command, cwd=str(ARGS.pom_root)) != 0:
        raise RuntimeError(f"❌ Maven goal {ARGS.maven_goal} failed")


def create_repo_tarball(repo_dir, target_dir):
    if not os.path.isdir(repo_dir):
        raise ValueError(f"Directory not found: {repo_dir}")
    if not os.path.isdir(target_dir):
        raise ValueError(f"Target directory not found: {target_dir}")

    tmp_fd, tmp_tar_path = tempfile.mkstemp(
        suffix=".tar.gz", prefix="repo-snapshot-", dir="/tmp")
    os.close(tmp_fd)
    try:
        with tarfile.open(tmp_tar_path, "w:gz") as tar:
            for item in Path(repo_dir).iterdir():
                tar.add(item, arcname=item.name)
        log(f"📦 Created temporary tarball: {tmp_tar_path}")
        final_path = Path(target_dir) / "repo-snapshot.tar.gz"
        shutil.move(tmp_tar_path, final_path)
        log(f"✅ Moved tarball to: {final_path}")
    except Exception as e:
        if os.path.exists(tmp_tar_path):
            os.remove(tmp_tar_path)
        raise RuntimeError(f"Failed to create tarball: {e}")


def clean_maven_local_metadata():
    """Removes Maven's local bookkeeping files so they aren't committed to the repo."""
    group_dir = M2_REPO.joinpath(*ARGS.group.split("."))
    if ARGS.dry_run or not group_dir.exists():
        return
    removed = 0
    for metadata in group_dir.rglob("_remote.repositories"):
        metadata.unlink()
        removed += 1
    if removed:
        log(f"🧹 Removed {removed} _remote.repositories file(s) from {group_dir}")


def print_published_artifacts():
    group_dir = M2_REPO.joinpath(*ARGS.group.split("."))
    if not group_dir.exists():
        return
    log(f"📚 Published artifacts in {group_dir}:")
    for artifact in sorted(group_dir.rglob("*")):
        if artifact.is_file() and artifact.suffix in (".jar", ".pom", ".aar", ".module"):
            log(f"   {artifact.relative_to(M2_REPO)}")


def cleanup_and_exit(signum=None, frame=None):
    global cleanup_done
    with cleanup_lock:
        if cleanup_done:
            return
        cleanup_done = True

        log(f"\n⚠️  Caught signal {signum}. Cleaning up safely...")
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

        try:
            restore_m2_repo()
            if not (ARGS and ARGS.no_tarball):
                create_repo_tarball(OUTPUT_REPO, OUTPUT_REPO)
        except Exception as e:
            log(f"❗ Failed to restore Maven repo: {e}")

        if ARGS and ARGS.build_tool == "gradle":
            try:
                stop_own_gradle_daemon()
            except Exception as e:
                log(f"❗ Failed to stop Gradle daemon: {e}")

        log("🧹 Cleanup complete. Exiting.")
        sys.exit(1 if signum else 0)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Publish a Gradle or Maven project into a local Maven repository.")

    common = parser.add_argument_group("common")
    common.add_argument("--build-tool", choices=["auto", "gradle", "maven"], default="auto",
        help="Build tool to use (default: auto-detect)")
    common.add_argument("--version", "--custom-tag", dest="version", type=str,
        help="Version/tag to publish instead of detecting it from git")
    common.add_argument("--group", type=str, default=DEFAULT_PROJECT_GROUP,
        help=f"Maven group id (default: {DEFAULT_PROJECT_GROUP})")
    common.add_argument("--m2-repo", type=Path, default=Path.home() / ".m2" / "repository",
        help="Maven local repository to publish into (default: ~/.m2/repository)")
    common.add_argument("--output-repo", type=Path, default=Path(DEFAULT_OUTPUT_REPO),
        help=f"Where isolated publishing results are moved (default: {DEFAULT_OUTPUT_REPO})")
    common.add_argument("--write-to-current-m2", action="store_true",
        help="Write artifacts directly to --m2-repo (no backup/restore)")
    common.add_argument("--clean-m2", action="store_true",
        help="Delete the existing repository before publishing")
    common.add_argument("--no-tarball", action="store_true",
        help="Do not create a tarball of the published Maven repository")
    common.add_argument("--no-version-update", action="store_true",
        help="Only publish; do not rewrite version/group in build files")
    common.add_argument("--dry-run", action="store_true",
        help="Print the commands instead of running them")

    gradle = parser.add_argument_group("gradle")
    gradle.add_argument("--gradle-bin", type=str, default=DEFAULT_GRADLE_BIN,
        help=f"Gradle executable (default: {DEFAULT_GRADLE_BIN})")
    gradle.add_argument("--build-file", type=Path, default=DEFAULT_BUILD_FILE,
        help=f"Root Gradle build file (default: {DEFAULT_BUILD_FILE})")
    gradle.add_argument("--settings-file", type=Path, default=DEFAULT_SETTINGS_FILE,
        help=f"Gradle settings file (default: {DEFAULT_SETTINGS_FILE})")
    gradle.add_argument("--module-build-file", type=Path, default=DEFAULT_MODULE_BUILD_FILE,
        help=f"Module Gradle build file (default: {DEFAULT_MODULE_BUILD_FILE})")
    gradle.add_argument("--projects", type=lambda s: [p for p in s.split(",") if p],
        default=list(DEFAULT_PROJECTS),
        help=f"Comma separated Gradle subprojects (default: {','.join(DEFAULT_PROJECTS)})")
    gradle.add_argument("--publish-task", "--custom-task", dest="publish_task", type=str,
        default=DEFAULT_PUBLISH_TASK,
        help=f"Gradle publish task (default: {DEFAULT_PUBLISH_TASK})")
    gradle.add_argument("--root-project-name", type=str, default=DEFAULT_ROOT_PROJECT_NAME,
        help=f"Gradle root project name (default: {DEFAULT_ROOT_PROJECT_NAME})")

    maven = parser.add_argument_group("maven")
    maven.add_argument("--maven-bin", type=str, default=DEFAULT_MAVEN_BIN,
        help=f"Maven executable (default: {DEFAULT_MAVEN_BIN})")
    maven.add_argument("--maven-goal", type=str, default=DEFAULT_MAVEN_GOAL,
        help=f"Maven goal to run (default: {DEFAULT_MAVEN_GOAL})")
    maven.add_argument("--maven-arg", action="append", default=[],
        help="Extra Maven argument, can be repeated (e.g. --maven-arg -Dcheckstyle.skip)")
    maven.add_argument("--maven-profile", action="append", default=[],
        help="Maven profile to activate, can be repeated")
    maven.add_argument("--skip-tests", action="store_true",
        help="Pass -DskipTests to Maven")
    maven.add_argument("--pom-root", type=Path, default=Path("."),
        help="Directory of the root pom.xml (default: current directory)")

    return parser.parse_args()


def main():
    global ARGS, M2_REPO, M2_BACKUP, OUTPUT_REPO
    ARGS = parse_args()
    ARGS.pom_root = ARGS.pom_root.expanduser().resolve()
    M2_REPO = ARGS.m2_repo.expanduser().resolve()
    OUTPUT_REPO = ARGS.output_repo.expanduser().resolve()
    M2_BACKUP = Path.home() / f".m2/repository.bak.{int(time.time())}"

    ARGS.build_tool = detect_build_tool()
    log(f"🛠  Build tool: {ARGS.build_tool}")

    if ARGS.build_tool == "gradle" and M2_REPO != Path.home() / ".m2" / "repository":
        log(f"⚠️  Gradle always publishes to ~/.m2/repository; ignoring --m2-repo {M2_REPO}")

    if not ARGS.write_to_current_m2 and M2_REPO != Path.home() / ".m2" / "repository":
        log(f"ℹ️  Using custom repository {M2_REPO} in isolated mode")

    if not ARGS.write_to_current_m2 and OUTPUT_REPO.exists():
        if ARGS.clean_m2:
            log(f"⚠️  Removing old {OUTPUT_REPO}")
            shutil.rmtree(OUTPUT_REPO)
        else:
            log(f"📦 {OUTPUT_REPO} already exists – remove it or use --clean-m2")
            return 1

    try:
        version = get_version()
        log(f"🏷  Using version: {version}")

        if not ARGS.no_version_update:
            if ARGS.build_tool == "gradle":
                update_gradle_version(version)
                update_gradle_javadoc()
                update_gradle_settings()
                update_gradle_group()
            else:
                update_maven_versions(version)

        if ARGS.write_to_current_m2:
            log(f"📝 Writing directly into {M2_REPO}")
            if not ARGS.dry_run:
                M2_REPO.mkdir(parents=True, exist_ok=True)
        elif not ARGS.dry_run:
            backup_m2_repo(clean=ARGS.clean_m2)

        if ARGS.build_tool == "gradle":
            start_gradle_daemon()
            publish_gradle()
        else:
            publish_maven()

        clean_maven_local_metadata()
        print_published_artifacts()
    finally:
        if ARGS.dry_run:
            pass
        elif not ARGS.write_to_current_m2:
            cleanup_and_exit()
        elif ARGS.build_tool == "gradle":
            try:
                stop_own_gradle_daemon()
            except Exception as e:
                log(f"❗ Failed to stop Gradle daemon: {e}")
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGINT, cleanup_and_exit)
    signal.signal(signal.SIGTERM, cleanup_and_exit)
    sys.exit(main())
