#!/bin/sh
# Build and test fail2banlint with only a JDK (17 or newer). Output: fail2banlint.jar
set -e
cd "$(dirname "$0")"
BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"

rm -rf build
"${BIN}javac" --release 17 -encoding UTF-8 -d build/test src/fail2banlint/*.java test/fail2banlint/*.java
"${BIN}java" -ea -cp build/test fail2banlint.Tests

"${BIN}javac" --release 17 -encoding UTF-8 -d build/classes src/fail2banlint/*.java
"${BIN}jar" --create --file fail2banlint.jar --main-class fail2banlint.Main -C build/classes .
echo "built fail2banlint.jar"
