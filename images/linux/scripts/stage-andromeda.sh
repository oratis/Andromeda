#!/bin/sh
# Stage every Andromeda file in the 00 §3.1 install layout under a DESTDIR
# (T12 §4.4). The Linux images run it in their payload stage; T15 reuses it for
# the FreeBSD package.
#
#   stage-andromeda.sh --profile cli --arch amd64|arm64 --stage <dir> --src <dir> --dest <dir>
#                      [--form container|vm] [--strict]
#
#   --stage   directory holding the built binaries (andromeda, andromedad,
#             andromeda-sandbox, andromeda-init), e.g. target/release, and
#             third-party/rust.html, their crates' licence notice (rust-licenses.py)
#   --src     repository root, or a copy with the same relative paths
#   --dest    DESTDIR; created if missing
#   --strict  fail when a piece is missing instead of only reporting it
#
# image.json (T12 §4.6) reads ANDROMEDA_VERSION, GIT_SHA, BUILD_ID and
# SOURCE_DATE_EPOCH from the environment, and DEBIAN_SNAPSHOT, NODE_VERSION and
# LISA_TAG when the image has them (null otherwise).
#
# Everything staged is read-only content: directories 0755, files 0644,
# executables 0755, the configuration directory 0750. Ownership is the
# caller's (root in the image build); the configuration directory's group is
# set by whoever installs the tree (the image's last RUN, the T15 package
# manifest), because the build stage has no `andromeda` group.
#
# A piece that is missing is reported by name and skipped, or fails the run
# with --strict, as in the image build. Without it a tree can be staged while
# other work items are still open (a new profile or platform, T12-9, T15).
set -eu

die() {
    echo "stage-andromeda: $*" >&2
    exit 2
}
usage() {
    sed -n '6,7p' "$0" >&2
    exit 2
}

profile='' arch='' stage='' src='' dest='' form=container strict=0
while [ $# -gt 0 ]; do
    case "$1" in
        --profile) [ $# -ge 2 ] || usage; profile=$2; shift 2 ;;
        --arch) [ $# -ge 2 ] || usage; arch=$2; shift 2 ;;
        --stage) [ $# -ge 2 ] || usage; stage=$2; shift 2 ;;
        --src) [ $# -ge 2 ] || usage; src=$2; shift 2 ;;
        --dest) [ $# -ge 2 ] || usage; dest=$2; shift 2 ;;
        --form) [ $# -ge 2 ] || usage; form=$2; shift 2 ;;
        --strict) strict=1; shift ;;
        *) usage ;;
    esac
done
case "$profile" in
    cli) ;;
    gui) die "profile gui is not staged yet (T12-9)" ;;
    *) die "unknown profile '$profile'" ;;
esac
case "$arch" in amd64 | arm64) ;; *) die "unknown architecture '$arch'" ;; esac
case "$form" in container | vm) ;; *) die "unknown form '$form'" ;; esac
if [ -z "$stage" ] || [ ! -d "$stage" ]; then die "--stage must name a directory"; fi
if [ -z "$src" ] || [ ! -d "$src" ]; then die "--src must name a directory"; fi
[ -n "$dest" ] || die "--dest is required"

# Install layout: the Linux prefixes of andromeda_core::Paths (00 §3.1). Every
# path below is built from these, so another platform (T15) changes only this block.
prefix=/usr
sysconfdir=/etc
bindir=$prefix/bin
libdir=$prefix/lib/andromeda
confdir=$sysconfdir/andromeda
docdir=$prefix/share/doc/andromeda
datadir=$prefix/share

pending=''
npending=0
missing() { # <what is missing> <where it comes from>
    echo "stage-andromeda: pending: $1 ($2)" >&2
    pending="$pending${pending:+, }$1"
    npending=$((npending + 1))
}

dir() { install -d -m 0755 "$dest$1"; }

file() { # <source> <installed path> <mode>
    install -d -m 0755 "$dest$(dirname "$2")"
    install -m "$3" "$1" "$dest$2"
}

# Copy a tree: directories 0755, files 0644, or 0755 when executable in the source.
tree() { # <source dir> <installed dir>
    odd=$(cd "$1" && find . ! -type d ! -type f -print | head -n 1)
    [ -z "$odd" ] || die "$1/${odd#./}: only directories and regular files are staged"
    (cd "$1" && find . -type d) | while IFS= read -r d; do
        install -d -m 0755 "$dest$2/${d#./}"
    done
    (cd "$1" && find . -type f) | while IFS= read -r f; do
        mode=0644
        [ ! -x "$1/$f" ] || mode=0755
        install -m "$mode" "$1/$f" "$dest$2/${f#./}"
    done
}

check() { # <value> <extended regex> <name>
    printf '%s\n' "$1" | grep -Eqx "$2" || die "$3='$1' is not valid"
}
json() { # quoted value, or null when empty (values are validated, nothing to escape)
    if [ -n "$1" ]; then printf '"%s"' "$1"; else printf null; fi
}

install -d -m 0755 "$dest"

# Binaries (T04, T06, T10).
for bin in andromeda andromedad andromeda-sandbox andromeda-init; do
    if [ -f "$stage/$bin" ]; then
        file "$stage/$bin" "$bindir/$bin" 0755
    else
        case "$bin" in
            andromeda-init) owner=T04-7 ;;
            andromeda-sandbox) owner=T06 ;;
            andromedad) owner=T04 ;;
            *) owner=T10 ;;
        esac
        missing "$bindir/$bin" "$owner: no $bin binary in $stage"
    fi
done

# Ring 0 data (T02, T05, T06).
policy=$src/crates/andromeda-policy/builtin
file "$policy/builtin.toml" "$libdir/policy/builtin.toml" 0644
file "$src/crates/andromeda-gateway/builtin/providers.toml" "$libdir/providers/builtin.toml" 0644
dir "$libdir/sandbox/profiles"
for profile_file in "$src"/crates/andromeda-executor/profiles/*.toml; do
    [ -f "$profile_file" ] || die "no sandbox profiles in $src/crates/andromeda-executor/profiles"
    file "$profile_file" "$libdir/sandbox/profiles/$(basename "$profile_file")" 0644
done

# Factory scaffolding: the harness tree (T08-1) plus T02's five policy files.
harness=$src/crates/andromeda-harness/defaults
if [ -d "$harness" ]; then
    [ ! -e "$harness/policy" ] || die "$harness/policy: the factory policy files come from $policy/defaults (T02)"
    tree "$harness" "$libdir/defaults/harness"
else
    missing "$libdir/defaults/harness" "T08-1: no crates/andromeda-harness/defaults"
fi
tree "$policy/defaults" "$libdir/defaults/harness/policy"
tree "$src/integrations/lisa/plugin" "$libdir/defaults/lisa-plugin"
# The system skills (T11 §4.4.5): the binary writes them into LISA_HOME
# (P3, compiled in from the same files), and the drift scan (T08-13)
# counts skills/andromeda-* as factory content only where this copy has
# them. Without it a scan deletes what P3 just wrote. P3 writes exactly one
# SKILL.md per skill and removes anything else, so this copy holds exactly
# that too: any other entry (a dotfile, a second file, a non-andromeda-*
# folder) would be drift reverted at every start (#370 review).
skills=$src/integrations/lisa/skills
entries=$(cd "$skills" && find . -mindepth 1 -maxdepth 1 -print)
[ -n "$entries" ] || die "$skills: no system skills"
# One entry per line, never globbed: a name with a space or a `*` is one
# entry, refused below.
old_ifs=$IFS
IFS='
'
set -f
for entry in $entries; do
    IFS=$old_ifs
    name=${entry#./}
    case "$name" in
        andromeda-*) ;;
        *) die "$skills/$name: system skills are folders named andromeda-* (T11 §4.4.5)" ;;
    esac
    if ! { [ -d "$skills/$name" ] && [ ! -L "$skills/$name" ]; }; then
        die "$skills/$name: a system skill is a folder"
    fi
    inside=$(cd "$skills/$name" && find . -mindepth 1 -print)
    if ! { [ "$inside" = ./SKILL.md ] && [ -f "$skills/$name/SKILL.md" ] && [ ! -L "$skills/$name/SKILL.md" ]; }; then
        die "$skills/$name: a system skill holds exactly one regular SKILL.md, as P3 writes it"
    fi
done
set +f
IFS=$old_ifs
tree "$skills" "$libdir/defaults/lisa-plugin/system-skills"

# LISA execution shims (T11 §4.8.1): first on LISA's PATH, so a call that the
# CLI cannot route fails instead of running the real program unsupervised.
for shim in bwrap git gh npm npx pnpm yarn; do
    dir "$libdir/lisa-shim/bin"
    printf '#!/bin/sh\nexec %s/andromeda lisa-shim %s -- "$@"\n' "$bindir" "$shim" \
        > "$dest$libdir/lisa-shim/bin/$shim"
    chmod 0755 "$dest$libdir/lisa-shim/bin/$shim"
done

# Subcommands of the staged CLI that other work items still owe. A missing CLI
# was reported above; one built for another host cannot be asked.
cli=$stage/andromeda
probe() { "$cli" "$@" > /dev/null 2>&1; }
if [ ! -x "$cli" ]; then
    :
elif ! probe --version; then
    missing "CLI probes" "$cli does not run here; lisa-shim and completions unchecked"
else
    probe lisa-shim --help || missing "andromeda lisa-shim" "T11-9: the shims above exit with a usage error until it lands"
    if probe completions bash; then
        for shell in bash zsh fish; do
            case "$shell" in
                bash) to=$datadir/bash-completion/completions/andromeda ;;
                zsh) to=$datadir/zsh/vendor-completions/_andromeda ;;
                fish) to=$datadir/fish/vendor_completions.d/andromeda.fish ;;
            esac
            install -d -m 0755 "$dest$(dirname "$to")"
            "$cli" completions "$shell" > "$dest$to"
            chmod 0644 "$dest$to"
        done
    else
        missing "shell completions" "T10-19: andromeda completions bash|zsh|fish"
    fi
fi

# Footprint budgets (F06 §3.10), deployment configuration (T04 §4.2), licence.
file "$src/tests/footprint/budgets.toml" "$libdir/footprint/budgets.toml" 0644
install -d -m 0750 "$dest$confdir"
install -m 0644 "$src/images/linux/config/andromedad.$profile.toml" "$dest$confdir/andromedad.toml"
file "$src/LICENSE" "$docdir/LICENSE" 0644
# The licence notice of the crates linked into the binaries (T12 §4.13). The
# notices of Node and the npm packages come with their own layer in the image.
if [ -f "$stage/third-party/rust.html" ]; then
    file "$stage/third-party/rust.html" "$docdir/third-party/rust.html" 0644
else
    missing "$docdir/third-party/rust.html" "no third-party/rust.html in $stage; images/linux/scripts/rust-licenses.py writes it"
fi

# image.json (T12 §4.6): F06's `image` field and F07's image-change check read it.
version=${ANDROMEDA_VERSION:-}
commit=${GIT_SHA:-}
build_id=${BUILD_ID:-}
epoch=${SOURCE_DATE_EPOCH:-}
snapshot=${DEBIAN_SNAPSHOT:-}
node=${NODE_VERSION:-}
lisa_tag=${LISA_TAG:-}
check "$version" '[0-9A-Za-z.+~-]+' ANDROMEDA_VERSION
check "$commit" '[0-9a-f]{40}(-dirty)?|unknown' GIT_SHA
check "$build_id" '[0-9a-f]{16}|unknown' BUILD_ID
check "$epoch" '[0-9]+' SOURCE_DATE_EPOCH
check "$snapshot" '([0-9]{8}T[0-9]{6}Z)?' DEBIAN_SNAPSHOT
check "$node" '([0-9]+\.[0-9]+\.[0-9]+)?' NODE_VERSION
check "$lisa_tag" '(v[0-9]+\.[0-9]+\.[0-9]+)?' LISA_TAG
built_at=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$epoch" +%Y-%m-%dT%H:%M:%SZ)
{
    printf '{"schema":1,"version":"%s","commit":"%s","build_id":"%s",' "$version" "$commit" "$build_id"
    printf '"profile":"%s","arch":"%s","form":"%s",' "$profile" "$arch" "$form"
    printf '"debian_snapshot":%s,"node_version":%s,"lisa_tag":%s,' \
        "$(json "$snapshot")" "$(json "$node")" "$(json "$lisa_tag")"
    printf '"built_at":"%s"}\n' "$built_at"
} > "$dest$libdir/image.json"
chmod 0644 "$dest$libdir/image.json"

count=$(find "$dest" -type f | wc -l | tr -d ' ')
echo "stage-andromeda: staged $count files for $profile/$arch into $dest"
if [ "$npending" -gt 0 ]; then
    echo "stage-andromeda: $npending pieces pending: $pending" >&2
    [ "$strict" = 0 ] || exit 1
fi
