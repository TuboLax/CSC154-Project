#!/bin/bash

# Use qdbus6 if on Plasma 6, otherwise fall back to qdbus
QDBUS=$(command -v qdbus6 || command -v qdbus-qt6 || command -v qdbus)

# 1. Start Konsole with the 1x3 "Clients" layout (creates Sessions 1, 2, 3)
konsole --layout ./clients-layout.json &
PID=$!

SERVICE="org.kde.konsole-$PID"

# Wait for Konsole's D-Bus interface to initialize
until "$QDBUS" "$SERVICE" >/dev/null 2>&1; do
    sleep 0.1
done
sleep 0.3

# 2. Name the 3 panes in the "Clients" tab
"$QDBUS" "$SERVICE" /Sessions/1 setTitle 0 "Alice"
"$QDBUS" "$SERVICE" /Sessions/1 setTitle 1 "Alice"

"$QDBUS" "$SERVICE" /Sessions/2 setTitle 0 "Bob"
"$QDBUS" "$SERVICE" /Sessions/2 setTitle 1 "Bob"

"$QDBUS" "$SERVICE" /Sessions/3 setTitle 0 "Carol"
"$QDBUS" "$SERVICE" /Sessions/3 setTitle 1 "Carol"

# 3. Create the "Server" tab inside the SAME window (creates Session 4)
"$QDBUS" "$SERVICE" /Windows/1 newSession >/dev/null
sleep 0.2

"$QDBUS" "$SERVICE" /Sessions/4 setTitle 0 "Server"
"$QDBUS" "$SERVICE" /Sessions/4 setTitle 1 "Server"

sleep 0.5

# 4. Run startup commands in each pane/tab
"$QDBUS" "$SERVICE" /Sessions/4 runCommand "cd ../.. && python -m src.server --malicious"
sleep 0.1
"$QDBUS" "$SERVICE" /Sessions/4 runCommand "3"
sleep 0.5

"$QDBUS" "$SERVICE" /Sessions/1 runCommand "cd ../.. && python -m src.client"
"$QDBUS" "$SERVICE" /Sessions/2 runCommand "cd ../.. && python -m src.client"
"$QDBUS" "$SERVICE" /Sessions/3 runCommand "cd ../.. && python -m src.client"

sleep 0.1
"$QDBUS" "$SERVICE" /Sessions/1 runCommand "Alice"
"$QDBUS" "$SERVICE" /Sessions/2 runCommand "Bob"
"$QDBUS" "$SERVICE" /Sessions/3 runCommand "Carol"

sleep 0.1
"$QDBUS" "$SERVICE" /Sessions/1 runCommand "alicepass"
"$QDBUS" "$SERVICE" /Sessions/2 runCommand "bobpass"
"$QDBUS" "$SERVICE" /Sessions/3 runCommand "carolpass"

wait "$PID"
./clean.sh
