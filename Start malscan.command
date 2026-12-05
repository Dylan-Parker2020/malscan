#!/bin/bash
# Double-click to open malscan in your browser.
cd "$(dirname "$0")" || exit 1
python3 -m malscan gui
