#!/usr/bin/env python3
"""Which git branches are finished, left dangling, or still in use. Read-only: it deletes nothing.

    python3 .claude/skills/repo-organise/scripts/branch_check.py [--stale-days 14] [--base master]

MERGED  everything on it is already in the base branch: safe to delete
STALE   has its own commits, none newer than --stale-days: keep, merge or drop (your call)
ACTIVE  has its own recent commits
A branch just created, with no commits yet, also reads as MERGED; the current branch is never listed.
"""
import argparse
import subprocess
import sys
import time


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True).stdout.strip()


def classify(repo=".", base="master", stale_days=14, now=None):
    """[(state, branch, is_remote, last_commit_date)] for every branch but the base and the current one."""
    now = now or time.time()
    current = git(repo, "branch", "--show-current")
    remotes = git(repo, "remote").split()
    # Compare with the remote's base when there is one: a local base can be behind
    ref = f"origin/{base}" if "origin" in remotes and git(repo, "branch", "-r", "--list", f"origin/{base}") else base
    skip = {base, current, f"origin/{base}", "origin", "origin/HEAD"}
    rows = []
    for namespace, remote in (("refs/heads", False), ("refs/remotes/origin", True)):
        listing = git(repo, "for-each-ref", "--format=%(refname:short)|%(committerdate:unix)|%(committerdate:short)",
                      namespace)
        for line in listing.splitlines():
            name, stamp, day = line.split("|")
            if name in skip:
                continue
            # "+" marks a commit whose change is not in the base, so a squash or rebase merge counts as merged
            unmerged = any(l.startswith("+") for l in git(repo, "cherry", ref, name).splitlines())
            state = "MERGED" if not unmerged else "STALE" if now - int(stamp) > stale_days * 86400 else "ACTIVE"
            rows.append((state, name, remote, day))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--stale-days", type=int, default=14)
    parser.add_argument("--base", default="master")
    args = parser.parse_args(argv)
    try:
        rows = classify(".", args.base, args.stale_days)
    except (subprocess.CalledProcessError, OSError) as error:
        print(f"branch check NOT ASSESSED: {error}", file=sys.stderr)
        return 2
    for state in ("MERGED", "STALE", "ACTIVE"):
        for _, name, remote, day in (row for row in rows if row[0] == state):
            print(f"{state:7} {'remote' if remote else 'local ':6} {day}  {name}")
    counts = {state: sum(row[0] == state for row in rows) for state in ("MERGED", "STALE", "ACTIVE")}
    print(f"branches: {counts['MERGED']} merged (safe to delete), {counts['STALE']} stale, {counts['ACTIVE']} active")
    local = [name for state, name, remote, _ in rows if state == "MERGED" and not remote]
    far = [name.removeprefix("origin/") for state, name, remote, _ in rows if state == "MERGED" and remote]
    if local:
        print("to delete locally (after approval):  git branch -d " + " ".join(local))
    if far:
        print("to delete on origin (after approval): git push origin --delete " + " ".join(far))
    return 0


if __name__ == "__main__":
    sys.exit(main())
