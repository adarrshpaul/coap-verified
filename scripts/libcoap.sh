#!/bin/sh
# Builds libcoap one time and prints its folder.
set -eu
cd "$(dirname "$0")/.."

# libcoap 4.3.5b. The commit is fixed, so that each computer compares with the same code.
commit=851533c3cf63d16984d370ce39d586ecb3694971
source=$PWD/fuzz/target/libcoap-$commit
prefix=$source/install
if [ ! -f "$prefix/lib/libcoap-3.a" ]; then
    rm -rf "$source"
    git init -q "$source"
    git -C "$source" fetch -q --depth 1 https://github.com/obgm/libcoap "$commit"
    git -C "$source" checkout -q FETCH_HEAD
    cmake -S "$source" -B "$source/build" -DCMAKE_BUILD_TYPE=Release -DENABLE_DTLS=OFF \
        -DENABLE_DOCS=OFF -DENABLE_EXAMPLES=OFF -DCMAKE_INSTALL_LIBDIR=lib \
        -DCMAKE_INSTALL_PREFIX="$prefix" > /dev/null
    cmake --build "$source/build" -j 4 --target install > /dev/null
fi
echo "$prefix"
