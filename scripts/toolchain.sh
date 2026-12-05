#!/bin/sh
# Build-time guest program. The target keeps its original APT sources.
set -eu
umask 022
export LANG=C LC_ALL=C DEBIAN_FRONTEND=noninteractive SOURCE_DATE_EPOCH=1795252544
snapshot=http://snapshot.debian.org/archive/debian/20261122T000000Z
release=bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870
apt_work=/tmp/nethost-toolchain-apt

snapshot_apt() {
    apt-get -o Dir::Etc::sourcelist="$apt_work/snapshot.list" -o Dir::Etc::sourceparts=- \
        -o Dir::State::lists="$apt_work/lists" -o Acquire::Languages=none -o Acquire::Retries=3 \
        -o Dpkg::Use-Pty=0 "$@"
}

update() {
    mkdir -p "$apt_work/lists/partial"
    printf 'deb [check-valid-until=no signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] %s/ trixie main\n' \
        "$snapshot" > "$apt_work/snapshot.list"
    snapshot_apt -o APT::Update::Error-Mode=any update
    set -- "$apt_work"/lists/*_InRelease
    test "$#" -eq 1
    printf '%s  %s\n' "$release" "$1" | sha256sum --check -
}

if [ "$1" = install ]; then
    arch=$2
    test "$(dpkg --print-architecture)" = "$arch"
    update
    snapshot_apt install -y --no-install-recommends build-essential=12.12
    test -z "$(dpkg --audit)"
    snapshot_apt check
    cd "$apt_work"
    printf '#include <stdio.h>\nint main(void) { return puts("C works") < 0; }\n' > hello.c
    printf '#include <iostream>\nint main() { std::cout << "C++ works"; }\n' > hello.cpp
    printf 'all: c cpp\nc: hello.c\n\t$(CC) -std=c17 -Wall -Werror -o c hello.c\ncpp: hello.cpp\n\t$(CXX) -std=c++17 -Wall -Werror -o cpp hello.cpp\n' > Makefile
    make
    test "$(./c)" = "C works"
    test "$(./cpp)" = "C++ works"
    printf 'C and C++ compiled and ran on %s\n' "$arch"
    # The host computes a content/metadata delta against the exact base layers.
    # Exclude runtime mounts, apt caches and install-time logs from both sides.
    cd /
    tar --numeric-owner --sort=name --one-file-system \
        --exclude=./dev --exclude=./proc --exclude=./sys --exclude=./tmp --exclude=./run \
        --exclude=./nethost-build --exclude=./etc/hostname --exclude=./etc/hosts --exclude=./etc/resolv.conf \
        --exclude=./.dockerenv --exclude=./.containerenv --exclude=./var/log --exclude=./var/cache/apt \
        --exclude=./var/cache/ldconfig --exclude=./var/lib/apt/lists -cf "/nethost-build/$arch.tar" .
    exit
fi

# Apple Container gives each invocation a separate Linux VM. Register QEMU only
# in that VM; the Docker backend uses the runner's configured target platforms.
test "$1" = emulate
shift
update
snapshot_apt install -y --no-install-recommends qemu-user qemu-user-binfmt
mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
native=$(dpkg --print-architecture)
for arch in "$@"; do
    case "$arch" in
        amd64) emulator=x86_64;; arm64) emulator=aarch64;; armhf) emulator=arm;;
        ppc64el) emulator=ppc64le;; s390x) emulator=s390x;; riscv64) emulator=riscv64;;
        *) exit 1;;
    esac
    if [ "$arch" != "$native" ]; then
        cat "/usr/share/qemu/binfmt.d/qemu-$emulator.conf" >/proc/sys/fs/binfmt_misc/register
    fi
    target=$(mktemp -d)
    while read -r layer; do tar --numeric-owner -xf "/layout/blobs/sha256/$layer" -C "$target"; done < "/nethost-build/$arch.layers"
    mkdir -p "$target/nethost-build"
    mount --bind /nethost-build "$target/nethost-build"
    mount --bind /dev "$target/dev"
    mount -t proc proc "$target/proc"
    cp -L /etc/resolv.conf "$target/etc/resolv.conf"
    chroot "$target" /bin/sh /nethost-build/toolchain.sh install "$arch"
    umount "$target/proc" "$target/dev" "$target/nethost-build"
    rm -rf "$target"
done
