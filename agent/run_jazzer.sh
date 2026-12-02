#!/usr/bin/env bash
# Jazzer JVM Fuzzer Launcher
jazzer --cp=. --target_class=. -runs=20 -max_total_time=5
