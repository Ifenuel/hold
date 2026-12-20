#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
JDK="${JAVA_HOME:?Set JAVA_HOME to a JDK 17 folder}"
rm -rf build/test && mkdir -p build/test
"$JDK/bin/javac" -d build/test java/online/eagleeye/holdphone/ScamText.java java/online/eagleeye/holdphone/LinkCheck.java java/online/eagleeye/holdphone/PdfReport.java tools/ScamTextTest.java tools/LinkCheckTest.java tools/PdfReportTest.java
"$JDK/bin/java" -cp build/test ScamTextTest
"$JDK/bin/java" -cp build/test LinkCheckTest
"$JDK/bin/java" -cp build/test PdfReportTest
