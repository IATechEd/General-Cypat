#!/usr/bin/env bash
# shellcheck shell=bash
#
# lint.sh - static checks for shell scripts in this repository
#
# Usage:
#   hooks/lint.sh              check all tracked shell scripts
#   hooks/lint.sh --staged     check only files staged for commit
#   hooks/lint.sh --fix        auto-fix trailing whitespace and missing EOF newlines
#   hooks/lint.sh --strict     treat shellcheck findings as failures
#
# Failures (always block):       bash syntax errors, whitespace issues
# Advisories (block only with --strict): shellcheck findings
#
# Exit codes:
#   0  checks passed
#   1  a failure was found
#   2  usage error

set -u

MODE="all"
STRICT=0
FIX=0

for arg in "$@"; do
	case "$arg" in
		--staged) MODE="staged" ;;
		--strict) STRICT=1 ;;
		--fix)    FIX=1 ;;
		-h|--help)
			sed -n '2,20p' "$0"
			exit 0
			;;
		*)
			printf 'lint.sh: unknown option: %s\n' "$arg" >&2
			exit 2
			;;
	esac
done

is_bash_file() {
	case "$1" in
		*.sh|*.bash|*.rc) return 0 ;;
	esac
	head -n1 "$1" 2>/dev/null | grep -qE '^#!.*\bbash\b'
}

if [[ "$MODE" == "staged" ]]; then
	mapfile -t candidates < <(git diff --cached --name-only --diff-filter=ACM)
else
	mapfile -t candidates < <(git ls-files)
fi

files=()
for file in "${candidates[@]}"; do
	[[ -f "$file" ]] || continue
	if is_bash_file "$file"; then
		files+=("$file")
	fi
done

failures=0
findings=0

for file in "${files[@]}"; do
	if ! bash -n "$file"; then
		printf '[FAIL] syntax error: %s\n' "$file"
		failures=$((failures + 1))
	fi
done

for file in "${files[@]}"; do
	if matches=$(grep -nE '[[:blank:]]+$' "$file"); then
		if (( FIX )); then
			sed -i 's/[[:blank:]]\+$//' "$file"
			git add -- "$file"
			printf '[FIXED] trailing whitespace: %s\n' "$file"
		else
			printf '[FAIL] trailing whitespace: %s\n' "$file"
			printf '%s\n' "$matches" | sed 's/^/    /'
			failures=$((failures + 1))
		fi
	fi
	if [[ -s "$file" && -n "$(tail -c 1 "$file")" ]]; then
		if (( FIX )); then
			printf '\n' >>"$file"
			git add -- "$file"
			printf '[FIXED] missing newline at end of file: %s\n' "$file"
		else
			printf '[FAIL] missing newline at end of file: %s\n' "$file"
			failures=$((failures + 1))
		fi
	fi
done

if command -v shellcheck >/dev/null 2>&1; then
	for file in "${files[@]}"; do
		if ! shellcheck "$file"; then
			if (( STRICT )); then
				printf '[FAIL] shellcheck: %s\n' "$file"
				failures=$((failures + 1))
			else
				printf '[WARN] shellcheck findings in: %s (run hooks/lint.sh --strict to enforce)\n' "$file"
				findings=$((findings + 1))
			fi
		fi
	done
else
	printf '[INFO] shellcheck not installed; skipping lint (install via: apt-get install shellcheck)\n'
fi

printf '\n'
if (( failures > 0 )); then
	printf '[lint] %d failure(s) found; aborting\n' "$failures"
	exit 1
fi

if [[ ${#files[@]} -eq 0 ]]; then
	printf '[lint] no shell scripts to check\n'
elif (( findings > 0 )); then
	printf '[lint] %d file(s) checked, %d advisory finding(s)\n' "${#files[@]}" "$findings"
else
	printf '[lint] %d file(s) checked, all good\n' "${#files[@]}"
fi
exit 0
