#!/bin/sh
# Run as the command of a fresh development container with its default entrypoint.
set -eu
[ "$(cat /proc/1/comm)" = tini ]
[ -z "$(dpkg --audit)" ]
for package in bash apt dpkg gcc g++ make libc6-dev tini; do
    [ "$(dpkg-query -W -f='${db:Status-Status}' "$package")" = installed ]
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > sum.c <<'C'
#include <stdint.h>
int32_t sum(int32_t a, int32_t b) { return a + b; }
C
cat > test.cpp <<'CPP'
#include <cstdint>
#include <vector>
extern "C" std::int32_t sum(std::int32_t, std::int32_t);
int main() {
    const std::vector<std::int32_t> values{19, 23};
    return sum(values.at(0), values.at(1)) == 42 ? 0 : 1;
}
CPP
cat > Makefile <<'MK'
.PHONY: test
test: sum-test
	./sum-test
sum.o: sum.c
	gcc -std=c11 -Wall -Werror -c $< -o $@
sum-test: test.cpp sum.o
	g++ -std=c++17 -Wall -Werror $^ -o $@
MK
make test
apt-get check >/dev/null
printf 'C/C++ compile, link and test passed on %s\n' "$(dpkg --print-architecture)"
