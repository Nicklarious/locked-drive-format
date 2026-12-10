#!/bin/bash
cd "$(dirname "$0")"
echo "Locked Drive Format"
echo
/usr/local/bin/python3 ./locked-drive-format.py list
echo
echo "Nothing is erased until you run format with matching --disk and --yes-erase-this-disk."
echo
read -r -p "Press Return to close. "
