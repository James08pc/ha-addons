#!/bin/sh
# Restarts after the daily certificate reload, and after a crash.
while true; do python -u /app/server.py; sleep 5; done
