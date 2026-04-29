#!/bin/bash

# Start mitmproxy in dump mode (headless proxy) and log to file
mitmdump -w /app/log.txt &

# Give the proxy a brief moment to start up
sleep 2

# Run the python script with the passed URL argument
python3 main.py "$@"
