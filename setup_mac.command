#!/bin/bash
cd "$(dirname "$0")/agents/scan_engine"
bash ./proton-scan.sh "$@"
